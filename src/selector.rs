//! Automatic AirVPN server selection ("fastest and nearest").
//!
//! Candidates are usable WireGuard servers (valid entry IPs, not flagged as
//! closed). They are ranked by measured RTT when the `ping` binary is
//! available; otherwise a load heuristic is used (fewest current users, then
//! highest AirVPN base score). Probing is bounded in time, runs without a
//! shell and never requires root.

use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use wait_timeout::ChildExt;

use crate::airvpn::Manifest;
use crate::error::{Error, Result};
use crate::{tr, trf};

/// Number of servers probed for latency, after the load-heuristic shortlist.
pub const PROBE_SHORTLIST: usize = 12;
/// Hard bound for a single `ping` subprocess.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectionReason {
    /// Lowest measured RTT among the probed shortlist.
    Latency,
    /// Load heuristic (probing unavailable or no answer).
    Load,
}

#[derive(Clone, Debug)]
pub struct Selection {
    pub server: String,
    pub country_code: String,
    pub location: String,
    pub latency_ms: Option<f64>,
    pub reason: SelectionReason,
}

/// RTT prober, mocked in tests.
pub trait Prober: Sync {
    /// Returns the average RTT in milliseconds, or `None` on failure.
    fn probe(&self, ip: IpAddr) -> Option<f64>;
    /// Whether probing can be attempted at all (e.g. `ping` exists).
    fn available(&self) -> bool;
}

/// ICMP prober based on the system `ping` binary (no shell, numeric IPs only).
pub struct PingProber;

impl PingProber {
    fn ping_path() -> Option<PathBuf> {
        let path = std::env::var_os("PATH")?;
        std::env::split_paths(&path)
            .map(|dir| dir.join("ping"))
            .find(|candidate| candidate.is_file())
    }
}

impl Prober for PingProber {
    fn available(&self) -> bool {
        Self::ping_path().is_some()
    }

    fn probe(&self, ip: IpAddr) -> Option<f64> {
        let ping = Self::ping_path()?;
        let mut child = Command::new(ping)
            .args(["-c", "3", "-W", "2", "-n"])
            .arg(ip.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        match child.wait_timeout(PROBE_TIMEOUT).ok()? {
            Some(status) if status.success() => {}
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
        let output = child.wait_with_output().ok()?;
        parse_ping_average(&String::from_utf8_lossy(&output.stdout))
    }
}

/// Extracts the average RTT from `ping` output, e.g.
/// `rtt min/avg/max/mdev = 48.431/48.431/48.431/0.000 ms`.
fn parse_ping_average(output: &str) -> Option<f64> {
    let line = output.lines().find(|line| line.contains("min/avg/max"))?;
    let values = line.split('=').nth(1)?.trim();
    let average = values.split('/').nth(1)?;
    average.split_whitespace().next()?.parse().ok()
}

/// Orders candidates by the load heuristic: fewest users first (unknown
/// last), then highest base score, then name for determinism.
fn load_rank<'a>(servers: &[&'a crate::airvpn::Server]) -> Vec<&'a crate::airvpn::Server> {
    let mut ranked = servers.to_vec();
    ranked.sort_by(|a, b| {
        a.users
            .unwrap_or(u64::MAX)
            .cmp(&b.users.unwrap_or(u64::MAX))
            .then_with(|| {
                b.scorebase
                    .unwrap_or(i64::MIN)
                    .cmp(&a.scorebase.unwrap_or(i64::MIN))
            })
            .then_with(|| a.name.cmp(&b.name))
    });
    ranked
}

/// Selects the best server, optionally restricted to a country code.
pub fn select_best(
    manifest: &Manifest,
    country: Option<&str>,
    prober: &dyn Prober,
) -> Result<Selection> {
    let country = country.map(|code| code.to_ascii_lowercase());
    let usable: Vec<&crate::airvpn::Server> = manifest
        .servers
        .iter()
        .filter(|server| {
            server.entry_error.is_none()
                && server.warning_closed.is_empty()
                && !server.ips_entry.is_empty()
                // Issue #12: the first entry IP is what gets probed — never
                // shortlist (or probe) an endpoint that the profile
                // validation would refuse anyway (loopback, private,
                // link-local, multicast, unspecified or mapped addresses).
                && !crate::airvpn::is_dangerous_endpoint(server.ips_entry[0])
                && country
                    .as_ref()
                    .is_none_or(|code| server.country_code.eq_ignore_ascii_case(code))
        })
        .collect();
    if usable.is_empty() {
        return Err(Error::AirVpn(match &country {
            Some(code) => trf!("no usable server found for country '{0}'", code),
            None => tr!("no usable server found in the manifest").into_owned(),
        }));
    }

    let ranked = load_rank(&usable);
    let shortlist = &ranked[..ranked.len().min(PROBE_SHORTLIST)];

    if prober.available() {
        // Probe concurrently; each probe is individually bounded by
        // PROBE_TIMEOUT, so the whole selection stays time-bounded.
        let (sender, receiver) = std::sync::mpsc::channel::<(String, IpAddr, Option<f64>)>();
        std::thread::scope(|scope| {
            for server in shortlist {
                let sender = sender.clone();
                let name = server.name.clone();
                let ip = server.ips_entry[0];
                scope.spawn(move || {
                    let latency = prober.probe(ip);
                    let _ = sender.send((name, ip, latency));
                });
            }
        });
        drop(sender);
        let mut best: Option<(String, IpAddr, f64)> = None;
        for (name, ip, latency) in receiver.iter() {
            tracing::debug!(server = %name, %ip, latency_ms = latency, "latency probe finished");
            if let Some(latency) = latency {
                if best
                    .as_ref()
                    .is_none_or(|(_, _, best_latency)| latency < *best_latency)
                {
                    best = Some((name, ip, latency));
                }
            }
        }
        if let Some((name, _, latency)) = best {
            let server = manifest
                .server(&name)
                .expect("probed server comes from the manifest");
            tracing::info!(server = %name, latency_ms = latency, "server selected by latency");
            return Ok(Selection {
                server: name,
                country_code: server.country_code.clone(),
                location: server.location.clone(),
                latency_ms: Some(latency),
                reason: SelectionReason::Latency,
            });
        }
        tracing::info!("all latency probes failed, falling back to load heuristic");
    } else {
        tracing::info!("ping binary not found, using load heuristic");
    }

    let server = ranked[0];
    Ok(Selection {
        server: server.name.clone(),
        country_code: server.country_code.clone(),
        location: server.location.clone(),
        latency_ms: None,
        reason: SelectionReason::Load,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;
    use crate::airvpn::{Mode, Server};

    struct FakeProber {
        available: bool,
        latencies: Mutex<HashMap<IpAddr, Option<f64>>>,
    }

    impl Prober for FakeProber {
        fn probe(&self, ip: IpAddr) -> Option<f64> {
            *self.latencies.lock().unwrap().get(&ip).unwrap_or(&None)
        }

        fn available(&self) -> bool {
            self.available
        }
    }

    fn server(
        name: &str,
        country: &str,
        ip: &str,
        users: Option<u64>,
        scorebase: Option<i64>,
    ) -> Server {
        Server {
            name: name.to_string(),
            country_code: country.to_string(),
            location: format!("{name} city"),
            ips_entry: vec![ip.parse().unwrap()],
            entry_error: None,
            support_ipv4: Some(true),
            support_ipv6: None,
            warning_closed: String::new(),
            users,
            scorebase,
        }
    }

    fn make_manifest(servers: Vec<Server>) -> Manifest {
        Manifest {
            time: 0,
            next_update: i64::MAX,
            force_reauth_ts: 0,
            auth_rsa_modulus: None,
            auth_rsa_exponent: None,
            servers,
            modes: vec![Mode {
                kind: "wireguard".into(),
                protocol: "UDP".into(),
                port: 1637,
                entry_index: 0,
            }],
        }
    }

    #[test]
    fn picks_lowest_latency_among_shortlist() {
        let manifest = make_manifest(vec![
            server("Alpha", "ch", "192.0.2.1", Some(5), Some(1000)),
            server("Beta", "ch", "192.0.2.2", Some(1), Some(1000)),
            server("Gamma", "de", "192.0.2.3", Some(0), Some(1000)),
        ]);
        let prober = FakeProber {
            available: true,
            latencies: Mutex::new(HashMap::from([
                ("192.0.2.1".parse().unwrap(), Some(50.0)),
                ("192.0.2.2".parse().unwrap(), Some(20.0)),
                ("192.0.2.3".parse().unwrap(), Some(5.0)),
            ])),
        };
        let selection = select_best(&manifest, None, &prober).expect("selection");
        assert_eq!(selection.server, "Gamma");
        assert_eq!(selection.reason, SelectionReason::Latency);
        assert_eq!(selection.latency_ms, Some(5.0));
    }

    #[test]
    fn country_filter_restricts_candidates() {
        let manifest = make_manifest(vec![
            server("Alpha", "ch", "192.0.2.1", Some(5), Some(1000)),
            server("Gamma", "de", "192.0.2.3", Some(0), Some(1000)),
        ]);
        let prober = FakeProber {
            available: false,
            latencies: Mutex::new(HashMap::new()),
        };
        let selection = select_best(&manifest, Some("CH"), &prober).expect("selection");
        assert_eq!(selection.server, "Alpha");
        assert_eq!(selection.reason, SelectionReason::Load);
        assert!(select_best(&manifest, Some("fr"), &prober).is_err());
    }

    #[test]
    fn load_heuristic_prefers_fewest_users_then_scorebase() {
        let manifest = make_manifest(vec![
            server("Alpha", "ch", "192.0.2.1", Some(5), Some(1000)),
            server("Beta", "ch", "192.0.2.2", Some(5), Some(2000)),
            server("Gamma", "ch", "192.0.2.3", Some(1), Some(1)),
        ]);
        let prober = FakeProber {
            available: false,
            latencies: Mutex::new(HashMap::new()),
        };
        // Fewest users wins first.
        assert_eq!(
            select_best(&manifest, None, &prober).unwrap().server,
            "Gamma"
        );
        let other = make_manifest(vec![
            server("Alpha", "ch", "192.0.2.1", Some(5), Some(1000)),
            server("Beta", "ch", "192.0.2.2", Some(5), Some(2000)),
        ]);
        // Same users: highest scorebase wins.
        assert_eq!(select_best(&other, None, &prober).unwrap().server, "Beta");
    }

    #[test]
    fn unusable_servers_are_excluded() {
        let mut closed = server("Closed", "ch", "192.0.2.1", Some(0), Some(1));
        closed.warning_closed = "maintenance".into();
        let mut broken = server("Broken", "ch", "192.0.2.2", Some(0), Some(1));
        broken.entry_error = Some("invalid ip".into());
        let mut empty = server("Empty", "ch", "192.0.2.3", Some(0), Some(1));
        empty.ips_entry.clear();
        let manifest = make_manifest(vec![
            closed,
            broken,
            empty,
            server("Good", "ch", "192.0.2.4", Some(9), Some(1)),
        ]);
        let prober = FakeProber {
            available: false,
            latencies: Mutex::new(HashMap::new()),
        };
        assert_eq!(
            select_best(&manifest, None, &prober).unwrap().server,
            "Good"
        );
    }

    #[test]
    fn failed_probes_fall_back_to_load_heuristic() {
        let manifest = make_manifest(vec![
            server("Alpha", "ch", "192.0.2.1", Some(5), Some(1000)),
            server("Beta", "ch", "192.0.2.2", Some(1), Some(1000)),
        ]);
        let prober = FakeProber {
            available: true,
            latencies: Mutex::new(HashMap::new()),
        };
        let selection = select_best(&manifest, None, &prober).expect("selection");
        assert_eq!(selection.server, "Beta");
        assert_eq!(selection.reason, SelectionReason::Load);
        assert_eq!(selection.latency_ms, None);
    }

    #[test]
    fn parses_iputils_and_busybox_ping_output() {
        assert_eq!(
            parse_ping_average("rtt min/avg/max/mdev = 48.431/45.102/50.000/1.000 ms"),
            Some(45.102)
        );
        assert_eq!(
            parse_ping_average("round-trip min/avg/max/stddev = 1.1/2.2/3.3/0.4 ms"),
            Some(2.2)
        );
        assert_eq!(parse_ping_average("no statistics here"), None);
    }

    /// Records every probed address so tests can assert that no dangerous
    /// endpoint ever reaches the prober (issue #12).
    struct RecordingProber {
        probed: Mutex<Vec<IpAddr>>,
    }

    impl Prober for RecordingProber {
        fn probe(&self, ip: IpAddr) -> Option<f64> {
            self.probed.lock().unwrap().push(ip);
            Some(1.0)
        }

        fn available(&self) -> bool {
            true
        }
    }

    #[test]
    fn dangerous_endpoints_are_never_probed_or_shortlisted() {
        // Issue #12: loopback, private, link-local, multicast, unspecified
        // and IPv4-mapped candidates must be excluded before any probe.
        let manifest = make_manifest(vec![
            server("Loopback4", "ch", "127.0.0.1", Some(0), Some(9999)),
            server("Private", "ch", "10.0.0.5", Some(0), Some(9999)),
            server("LinkLocal", "ch", "169.254.1.1", Some(0), Some(9999)),
            server("Multicast", "ch", "224.0.0.1", Some(0), Some(9999)),
            server("Unspecified", "ch", "0.0.0.0", Some(0), Some(9999)),
            server("Loopback6", "ch", "::1", Some(0), Some(9999)),
            server("UniqueLocal", "ch", "fd00::1", Some(0), Some(9999)),
            server("Mapped", "ch", "::ffff:192.0.2.1", Some(0), Some(9999)),
            server("Legit", "ch", "192.0.2.10", Some(5), Some(1000)),
        ]);
        let prober = RecordingProber {
            probed: Mutex::new(Vec::new()),
        };
        let selection = select_best(&manifest, None, &prober).expect("selection");
        assert_eq!(selection.server, "Legit");
        let probed = prober.probed.lock().unwrap();
        assert_eq!(probed.len(), 1, "only the legitimate candidate is probed");
        assert!(!crate::airvpn::is_dangerous_endpoint(probed[0]));
    }

    #[test]
    fn all_dangerous_candidates_yield_no_usable_server() {
        let manifest = make_manifest(vec![
            server("Loopback4", "ch", "127.0.0.1", Some(0), Some(1)),
            server("Private", "ch", "192.168.1.1", Some(0), Some(1)),
        ]);
        let prober = RecordingProber {
            probed: Mutex::new(Vec::new()),
        };
        assert!(select_best(&manifest, None, &prober).is_err());
        assert!(prober.probed.lock().unwrap().is_empty());
    }
}
