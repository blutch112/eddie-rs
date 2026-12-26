use std::fs;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::error::{Error, Result};
use crate::helper::ebpf::{BpfAttachment, BpfOps, SysBpf, APP_FW_MARK, MAX_APPS, SPLIT_FW_MARK};
use crate::helper::system::{current_uid, CommandOutput, CommandRunner, MemoryFile, Program};
use crate::profile::{
    comm_key, WireGuardProfile, COMM_LEN, ROUTE_TABLE, RULE_PRIORITY, SPLIT_RULE_PRIORITY_MAIN,
    SPLIT_RULE_PRIORITY_UNREACHABLE,
};
use crate::INTERFACE_NAME;
use crate::{tr, trf};

const NFT_TABLE: &str = "eddie_rs";
const NFT_CHAIN: &str = "output";
/// NAT chain redirecting uplink DNS queries to the tunnel DNS servers in
/// full-tunnel mode (see configure_nftables).
const NFT_NAT_CHAIN: &str = "dns_nat";
const MAX_STATE_BYTES: u64 = 64 * 1024;
const HANDSHAKE_TIMEOUT_SECS: u64 = 200;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ActiveState {
    interface_created: bool,
    firewall: bool,
    dns: bool,
    /// An eBPF application-marking program is attached to the root cgroup.
    /// Cleanup detaches it through the descriptors kept in memory; after a
    /// helper restart those are gone and the attachment stays (inert
    /// without the fwmark rule; the next app-mode attach fails closed
    /// instead of replacing it blindly — issue #6).
    #[serde(default)]
    ebpf: bool,
    routes: Vec<RouteState>,
    rules: Vec<RuleState>,
    degraded: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RouteState {
    network: IpNet,
    #[serde(default = "tunnel_device")]
    dev: String,
    /// Gateway for pinned host routes (uplink DNS servers reached through
    /// a router); None for plain device routes (tunnel routes, connected
    /// LAN subnets, connected DNS servers).
    #[serde(default)]
    via: Option<String>,
}

fn tunnel_device() -> String {
    INTERFACE_NAME.to_string()
}

/// A directly-connected subnet discovered by the root helper itself
/// (`ip route show table main scope link`). The unprivileged client never
/// supplies these prefixes, so it cannot inject arbitrary routes.
#[derive(Clone, Debug)]
struct LanRoute {
    network: IpNet,
    dev: String,
}

/// resolv.conf(5) file applications use for DNS resolution. In application
/// mode the helper pins the non-loopback servers listed there outside the
/// tunnel, so marked processes can still resolve names.
const RESOLV_CONF: &str = "/etc/resolv.conf";
/// Maximum size of the resolv.conf file read by the helper.
const MAX_RESOLV_CONF_BYTES: u64 = 64 * 1024;
/// Maximum number of uplink DNS servers pinned outside the tunnel.
const MAX_DNS_SERVERS: usize = 8;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RuleState {
    ipv6: bool,
    /// false: full-tunnel diversion (`not fwmark 0xca6c lookup <table>`);
    /// true: application mode (`fwmark 0xca6d lookup <table>`), so cleanup
    /// reconstructs the exact delete command.
    #[serde(default)]
    app_mark: bool,
    /// Inverse split mode (`connect --split`): this entry stands for the
    /// excluded-application rule pair of the family — `fwmark 0xca6e lookup
    /// main` at priority 32760 plus the fail-closed `fwmark 0xca6e
    /// unreachable` at priority 32761. Cleanup deletes both. Mutually
    /// exclusive with `app_mark`.
    #[serde(default)]
    split: bool,
}

/// Validated application selection for one marking mode. The client only
/// states an intent (process names); the root helper re-validates every
/// name before arming the eBPF marking program.
struct ValidatedSelection {
    comms: Vec<[u8; COMM_LEN]>,
}

impl ValidatedSelection {
    fn new(names: &[String], command_hint: &str) -> Result<Self> {
        if names.is_empty() {
            return Err(Error::Helper(trf!(
                "the application list is empty; select applications with '{0}'",
                command_hint
            )));
        }
        if names.len() > MAX_APPS {
            return Err(Error::Helper(trf!(
                "too many applications ({0} > {1})",
                names.len(),
                MAX_APPS
            )));
        }
        let mut comms: Vec<[u8; COMM_LEN]> = Vec::new();
        for name in names {
            if !crate::profile::valid_app_name(name) {
                return Err(Error::Helper(trf!(
                    "invalid application name '{0}': use letters, digits, '.', '_', '-' or '+'",
                    name
                )));
            }
            let key = comm_key(name);
            if !comms.contains(&key) {
                comms.push(key);
            }
        }
        Ok(Self { comms })
    }
}

/// The tunnel mode requested by the client, validated helper-side. The
/// client is unprivileged: every refusal is re-enforced here before any
/// system call.
enum TunnelMode {
    /// Full tunnel: all traffic through the VPN.
    Full,
    /// `connect --apps`: only the selected applications use the VPN.
    Apps(ValidatedSelection),
    /// `connect --split`: all traffic uses the VPN except the excluded
    /// applications, which stay on the direct connection.
    Split(ValidatedSelection),
}

impl TunnelMode {
    fn new(
        apps: &Option<Vec<String>>,
        split: &Option<Vec<String>>,
        kill_switch: bool,
        keep_lan: bool,
    ) -> Result<Self> {
        if apps.is_some() && split.is_some() {
            return Err(Error::Helper(
                tr!("--apps and --split are mutually exclusive").into_owned(),
            ));
        }
        if let Some(names) = apps {
            if kill_switch {
                return Err(Error::Helper(
                    tr!("--apps cannot be combined with --kill-switch: the Network Lock would block the direct traffic of unselected applications").into_owned(),
                ));
            }
            if keep_lan {
                return Err(Error::Helper(
                    tr!("--apps cannot be combined with --keep-lan: unselected applications already use the direct connection").into_owned(),
                ));
            }
            return Ok(Self::Apps(ValidatedSelection::new(names, "eddie-rs apps")?));
        }
        if let Some(names) = split {
            if kill_switch {
                return Err(Error::Helper(
                    tr!("--split cannot be combined with --kill-switch: the Network Lock would block the direct traffic of excluded applications").into_owned(),
                ));
            }
            // --keep-lan remains meaningful in split mode: the LAN subnets
            // stay outside the tunnel for the tunneled traffic too.
            return Ok(Self::Split(ValidatedSelection::new(
                names,
                "eddie-rs split",
            )?));
        }
        Ok(Self::Full)
    }

    fn is_split(&self) -> bool {
        matches!(self, Self::Split(_))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatusInfo {
    pub interface_present: bool,
    pub handshake_recent: bool,
    pub degraded: bool,
    pub detail: Option<String>,
}

pub struct WireGuardManager<R> {
    runner: R,
    state_path: PathBuf,
    bpf: Box<dyn BpfOps>,
    /// Single dedicated UID from `helper.toml` (`allowed_uids`), patched
    /// into the eBPF marking program so only processes of the allowed user
    /// can be marked (issue #6).
    allowed_uid: u32,
    /// Live eBPF attachment of the current app-mode session, if any. The
    /// descriptors cannot be journaled to disk: after a helper restart the
    /// attachment is gone from memory while the cgroup attachment persists
    /// (inert without the fwmark rule; the next attach fails closed with a
    /// clear error instead of overriding it blindly — issue #6).
    attachment: Mutex<Option<BpfAttachment>>,
    /// resolv.conf(5) path used for uplink DNS discovery in application
    /// mode (overridable in tests).
    resolv_conf: PathBuf,
}

impl<R: CommandRunner> WireGuardManager<R> {
    pub fn new(runner: R, state_path: PathBuf, allowed_uid: u32) -> Result<Self> {
        Ok(Self {
            runner,
            state_path,
            bpf: Box::new(SysBpf),
            allowed_uid,
            attachment: Mutex::new(None),
            resolv_conf: PathBuf::from(RESOLV_CONF),
        })
    }

    /// Constructor with an explicit bpf backend (unit tests use a fake that
    /// performs no syscall).
    pub fn with_bpf(
        runner: R,
        state_path: PathBuf,
        bpf: Box<dyn BpfOps>,
        allowed_uid: u32,
    ) -> Result<Self> {
        Ok(Self {
            runner,
            state_path,
            bpf,
            allowed_uid,
            attachment: Mutex::new(None),
            resolv_conf: PathBuf::from(RESOLV_CONF),
        })
    }

    /// Test-only builder overriding the resolv.conf path.
    #[cfg(test)]
    fn with_resolv_conf(mut self, path: PathBuf) -> Self {
        self.resolv_conf = path;
        self
    }

    pub fn apply(&self, profile: &WireGuardProfile, kill_switch: bool) -> Result<String> {
        self.apply_with_options(profile, kill_switch, false, &None, &None)
    }

    pub fn apply_with_options(
        &self,
        profile: &WireGuardProfile,
        kill_switch: bool,
        keep_lan: bool,
        apps: &Option<Vec<String>>,
        split: &Option<Vec<String>>,
    ) -> Result<String> {
        profile.validate()?;
        let mode = TunnelMode::new(apps, split, kill_switch, keep_lan)?;
        if self.read_state()?.is_some() {
            return Err(Error::Helper(
                tr!("a tunnel is already registered; disconnect is required before any new application")
                    .into_owned(),
            ));
        }
        self.preflight(kill_switch, mode.is_split())?;

        let mut state = ActiveState::default();
        self.write_state(Some(&state))?;
        let result = self
            .apply_inner(profile, kill_switch, keep_lan, &mode, &mut state)
            .and_then(|_| {
                state.degraded = false;
                self.write_state(Some(&state))
            });

        if let Err(error) = result {
            let rollback = self.cleanup_state(&state);
            let state_result = match &rollback {
                Ok(()) => self.write_state(None),
                Err(_) => {
                    state.degraded = true;
                    self.write_state(Some(&state))
                }
            };
            let mut messages = vec![error.to_string()];
            if let Err(rollback) = rollback {
                messages.push(trf!("incomplete rollback: {0}", rollback));
            }
            if let Err(state_error) = state_result {
                messages.push(trf!("state persistence: {0}", state_error));
            }
            messages.push(tr!("run disconnect again to reconcile the state").into_owned());
            return Err(Error::Helper(messages.join(" ; ")));
        }
        Ok(trf!(
            "WireGuard connection established on {0}",
            INTERFACE_NAME
        ))
    }

    pub fn remove(&self) -> Result<String> {
        let Some(state) = self.read_state()? else {
            return Ok(tr!("no tunnel managed by this helper").into_owned());
        };
        let cleanup = self.cleanup_state(&state);
        let state_result = match &cleanup {
            Ok(()) => self.write_state(None),
            Err(_) => {
                let mut degraded = state.clone();
                degraded.degraded = true;
                self.write_state(Some(&degraded))
            }
        };
        if cleanup.is_ok() && state_result.is_ok() {
            return Ok(trf!(
                "interface {0} and associated resources removed",
                INTERFACE_NAME
            ));
        }
        let mut messages = Vec::new();
        if let Err(error) = cleanup {
            messages.push(trf!("incomplete cleanup: {0}", error));
        }
        if let Err(error) = state_result {
            messages.push(trf!("state persistence: {0}", error));
        }
        messages.push(tr!("run disconnect again to reconcile the state").into_owned());
        Err(Error::Helper(messages.join(" ; ")))
    }

    pub fn status(&self) -> Result<StatusInfo> {
        let state = self.read_state()?;
        let has_resources = state.as_ref().is_some_and(|state| {
            state.interface_created
                || state.firewall
                || state.dns
                || state.ebpf
                || !state.routes.is_empty()
                || !state.rules.is_empty()
        });
        let state_degraded = state.as_ref().is_some_and(|state| state.degraded);
        let interface_present = self.interface_exists()?;
        if !interface_present {
            let degraded = state_degraded || has_resources;
            return Ok(StatusInfo {
                interface_present: false,
                handshake_recent: false,
                degraded,
                detail: degraded.then(|| tr!("residual resources to clean up").into_owned()),
            });
        }
        if state.is_none() {
            return Ok(StatusInfo {
                interface_present: true,
                handshake_recent: false,
                degraded: true,
                detail: Some(tr!("interface present but not managed by this helper").into_owned()),
            });
        }

        let output = self.runner.run(
            Program::Wg,
            &strings(&["show", INTERFACE_NAME, "latest-handshakes"]),
            None,
        )?;
        if !output.success() {
            return Ok(StatusInfo {
                interface_present: true,
                handshake_recent: false,
                degraded: true,
                detail: Some(tr!("cannot read the WireGuard handshake").into_owned()),
            });
        }
        let latest = latest_handshake(&output.stdout);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let handshake_recent = latest.is_some_and(|timestamp| {
            timestamp > 0 && now.saturating_sub(timestamp) <= HANDSHAKE_TIMEOUT_SECS
        });
        let detail = match latest {
            Some(timestamp) if timestamp > 0 => Some(trf!(
                "last handshake {0} s ago",
                now.saturating_sub(timestamp)
            )),
            _ => Some(tr!("no handshake received").into_owned()),
        };
        Ok(StatusInfo {
            interface_present: true,
            handshake_recent,
            degraded: state_degraded,
            detail,
        })
    }

    fn apply_inner(
        &self,
        profile: &WireGuardProfile,
        kill_switch: bool,
        keep_lan: bool,
        mode: &TunnelMode,
        state: &mut ActiveState,
    ) -> Result<()> {
        // Discovered by the root helper before any firewall or route change.
        let lan_routes = if keep_lan {
            self.connected_lan_routes()?
        } else {
            Vec::new()
        };
        // Full-tunnel and split modes only: applications reading
        // resolv.conf(5) directly query the uplink DNS servers, which the
        // diversion rule sends into the tunnel where they never answer.
        // Redirect those queries to the tunnel DNS servers (see
        // configure_nftables). Application mode keeps DNS on the direct
        // connection by design.
        let uplink_dns = if matches!(mode, TunnelMode::Apps(_)) {
            Vec::new()
        } else {
            self.discover_dns_servers()
        };
        if kill_switch || !uplink_dns.is_empty() {
            if self.nft_table_exists()? {
                return Err(Error::Helper(
                    tr!("the nftables eddie_rs table already exists; refusing to replace it")
                        .into_owned(),
                ));
            }
            state.firewall = true;
            self.write_state(Some(state))?;
            self.configure_nftables(
                profile,
                &lan_routes,
                kill_switch,
                &uplink_dns,
                mode.is_split(),
            )?;
        }

        state.interface_created = true;
        self.write_state(Some(state))?;
        self.run_checked(
            Program::Ip,
            &strings(&["link", "add", "dev", INTERFACE_NAME, "type", "wireguard"]),
        )?;

        for address in &profile.addresses {
            self.run_checked(
                Program::Ip,
                &strings(&[
                    "address",
                    "add",
                    &address.to_string(),
                    "dev",
                    INTERFACE_NAME,
                ]),
            )?;
        }
        if let Some(mtu) = profile.mtu {
            self.run_checked(
                Program::Ip,
                &strings(&[
                    "link",
                    "set",
                    "dev",
                    INTERFACE_NAME,
                    "mtu",
                    &mtu.to_string(),
                ]),
            )?;
        }

        // to_wg_config returns a zeroizing buffer: the configuration
        // carrying the private key is erased once wg has read the memfd.
        let config = profile.to_wg_config();
        let memory = MemoryFile::new(config.as_bytes())?;
        self.run_checked(
            Program::Wg,
            &strings(&["setconf", INTERFACE_NAME, &memory.path()]),
        )?;
        drop(memory);

        self.run_checked(
            Program::Ip,
            &strings(&["link", "set", "dev", INTERFACE_NAME, "up"]),
        )?;
        self.configure_routes(profile, &lan_routes, mode, state)?;
        if keep_lan {
            self.configure_lan_routes(&lan_routes, state)?;
        }
        match mode {
            TunnelMode::Apps(selection) => {
                // Keep the uplink DNS servers reachable directly for marked
                // processes: their queries would otherwise be diverted into
                // the tunnel, where the direct resolver is unreachable.
                self.configure_dns_pins(state)?;
                // Application mode: arm the eBPF marking program last, after
                // the tunnel routes exist, so intermediate states fail closed
                // towards the tunnel. DNS is deliberately left on the direct
                // connection: the system resolver is not a selected
                // application.
                self.arm_marking(&selection.comms, APP_FW_MARK, state)?;
            }
            TunnelMode::Split(selection) => {
                // Split mode is a full tunnel for everything else: the DNS
                // of the tunnel applies to all resolution through the system
                // resolver, like in full-tunnel mode.
                self.configure_dns(profile, state)?;
                // Arm the eBPF marking program last, after the exclude rules
                // and the tunnel routes exist, so intermediate states fail
                // closed towards the tunnel.
                self.arm_marking(&selection.comms, SPLIT_FW_MARK, state)?;
            }
            TunnelMode::Full => {
                self.configure_dns(profile, state)?;
            }
        }
        Ok(())
    }

    /// Arms the eBPF marking program for the current session. The flag is
    /// journaled before the attach so a helper crash leaves a recorded
    /// state; a gracefully returned attach error means no program was
    /// attached (attach is the last fallible step), so the flag is cleared
    /// again to let the rollback skip the detach — a detach failure must
    /// never block the rest of the cleanup.
    ///
    /// Issue #6: the attach itself verifies with BPF_PROG_QUERY that the
    /// root cgroup socket-creation slot is empty and fails closed if any
    /// program (foreign or stale) is already attached — nothing is ever
    /// replaced blindly. Defensive path: if a previous attachment is somehow
    /// still live in memory (unreachable in the current flow — `apply`
    /// refuses while a tunnel is registered and cleanup always takes the
    /// attachment), it is detached through its kept descriptor first.
    fn arm_marking(
        &self,
        comms: &[[u8; COMM_LEN]],
        mark: u32,
        state: &mut ActiveState,
    ) -> Result<()> {
        state.ebpf = true;
        self.write_state(Some(state))?;
        let previous = self
            .attachment
            .lock()
            .map_err(|_| Error::Helper(tr!("application marking lock poisoned").into_owned()))?
            .take();
        if let Some(previous) = previous {
            if let Err(error) = self.bpf.detach_marking(&previous) {
                *self.attachment.lock().map_err(|_| {
                    Error::Helper(tr!("application marking lock poisoned").into_owned())
                })? = Some(previous);
                state.ebpf = false;
                self.write_state(Some(state))?;
                return Err(error);
            }
        }
        match self.bpf.attach_marking(comms, mark, self.allowed_uid) {
            Ok(attachment) => {
                *self.attachment.lock().map_err(|_| {
                    Error::Helper(tr!("application marking lock poisoned").into_owned())
                })? = Some(attachment);
            }
            Err(error) => {
                state.ebpf = false;
                self.write_state(Some(state))?;
                return Err(error);
            }
        }
        Ok(())
    }

    fn configure_routes(
        &self,
        profile: &WireGuardProfile,
        lan_routes: &[LanRoute],
        mode: &TunnelMode,
        state: &mut ActiveState,
    ) -> Result<()> {
        for ipv6 in [false, true] {
            let needed = profile
                .peer
                .allowed_ips
                .iter()
                .any(|network| network.addr().is_ipv6() == ipv6);
            if !needed {
                continue;
            }
            if mode.is_split() {
                // Inverse split tunnel: excluded applications (mark
                // 0xca6e) are looked up in the main table at a higher
                // priority than the tunnel diversion rule, with a
                // fail-closed `unreachable` companion so a failed
                // main-table lookup never falls through into the tunnel.
                // One journaled entry stands for the pair.
                state.rules.push(RuleState {
                    ipv6,
                    app_mark: false,
                    split: true,
                });
                self.write_state(Some(state))?;
                self.run_checked(Program::Ip, &split_main_rule_args(ipv6, "add"))?;
                self.run_checked(Program::Ip, &split_unreachable_rule_args(ipv6, "add"))?;
            }
            state.rules.push(RuleState {
                ipv6,
                app_mark: matches!(mode, TunnelMode::Apps(_)),
                split: false,
            });
            self.write_state(Some(state))?;
            let args = if matches!(mode, TunnelMode::Apps(_)) {
                app_rule_args(ipv6, "add")
            } else {
                policy_rule_args(ipv6, "add")
            };
            self.run_checked(Program::Ip, &args)?;
        }

        for network in &profile.peer.allowed_ips {
            // keep-lan wins on an exact prefix match: adding both routes for
            // the same prefix in the dedicated table would conflict, and the
            // directly-connected subnet must stay outside the tunnel.
            if lan_routes.iter().any(|route| route.network == *network) {
                continue;
            }
            state.routes.push(RouteState {
                network: *network,
                dev: tunnel_device(),
                via: None,
            });
            self.write_state(Some(state))?;
            self.run_checked(
                Program::Ip,
                &route_args(network, INTERFACE_NAME, None, "add"),
            )?;
        }
        Ok(())
    }

    /// Enumerates directly-connected subnets from the main table. Only the
    /// root helper performs this discovery; the client supplies no prefix.
    fn connected_lan_routes(&self) -> Result<Vec<LanRoute>> {
        const MAX_LAN_ROUTES: usize = 64;
        let mut routes: Vec<LanRoute> = Vec::new();
        for ipv6 in [false, true] {
            let mut args = Vec::new();
            if ipv6 {
                args.push("-6".into());
            }
            args.extend(strings(&[
                "-o", "route", "show", "table", "main", "scope", "link",
            ]));
            let output = self.runner.run(Program::Ip, &args, None)?;
            if !output.success() {
                return Err(command_error_args(Program::Ip, &args, &output));
            }
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let Some(route) = parse_connected_route(line) else {
                    continue;
                };
                if route.dev == INTERFACE_NAME {
                    continue;
                }
                if !routes
                    .iter()
                    .any(|existing| existing.network == route.network && existing.dev == route.dev)
                {
                    routes.push(route);
                }
            }
        }
        if routes.len() > MAX_LAN_ROUTES {
            return Err(Error::Helper(trf!(
                "too many connected subnets ({0} > {1}); keep-lan refused",
                routes.len(),
                MAX_LAN_ROUTES
            )));
        }
        Ok(routes)
    }

    fn configure_lan_routes(&self, routes: &[LanRoute], state: &mut ActiveState) -> Result<()> {
        for route in routes {
            state.routes.push(RouteState {
                network: route.network,
                dev: route.dev.clone(),
                via: None,
            });
            self.write_state(Some(state))?;
            self.run_checked(
                Program::Ip,
                &route_args(&route.network, &route.dev, None, "add"),
            )?;
        }
        Ok(())
    }

    /// Pins the uplink DNS servers outside the tunnel in application mode.
    ///
    /// A marked process creates its DNS query socket with the application
    /// mark, so a query sent to a non-loopback resolver would be diverted
    /// into the tunnel, where the direct resolver is unreachable. Each
    /// server listed in resolv.conf(5) gets a host route in the dedicated
    /// table via its main-table device (and gateway when there is one),
    /// exactly like keep-lan pins connected subnets. Loopback resolvers
    /// (the systemd-resolved stub) need no pin: the local table (priority
    /// 0) already wins over the fwmark rule.
    ///
    /// Discovery is best effort per server: an unreadable or untrusted
    /// resolv.conf, or a server whose main-table route cannot be resolved,
    /// only skips that server (logged); journal and route-add failures
    /// propagate like every other tunnel resource.
    fn configure_dns_pins(&self, state: &mut ActiveState) -> Result<()> {
        for server in self.discover_dns_servers() {
            let Some((dev, via)) = self.resolve_dns_route(server) else {
                continue;
            };
            let network = IpNet::from(server);
            state.routes.push(RouteState {
                network,
                dev: dev.clone(),
                via: via.clone(),
            });
            self.write_state(Some(state))?;
            self.run_checked(
                Program::Ip,
                &route_args(&network, &dev, via.as_deref(), "add"),
            )?;
        }
        Ok(())
    }

    /// Reads the DNS servers applications will actually use, from
    /// resolv.conf(5). Best effort: an unreadable, too large or untrusted
    /// file yields no server.
    fn discover_dns_servers(&self) -> Vec<IpAddr> {
        let path = &self.resolv_conf;
        // Issue #9: open the file exactly once — the metadata checks and the
        // read below all apply to the same opened descriptor, closing the
        // time-of-check/time-of-use window between a metadata() call and a
        // later read_to_string() re-open. Symlinks are still followed (the
        // systemd-resolved stub is a legitimate symlink): every check below
        // applies to the final opened file.
        use std::io::Read as _;
        let file = match fs::File::open(path) {
            Ok(file) => file,
            Err(error) => {
                tracing::warn!(%error, path = %path.display(), "cannot open resolv.conf; DNS pinning skipped");
                return Vec::new();
            }
        };
        let Ok(metadata) = file.metadata() else {
            return Vec::new();
        };
        // The file must not be writable by group or others: otherwise any
        // local user could pin an arbitrary address outside the tunnel for
        // marked processes. Root-owned and systemd-resolve-owned files
        // (mode 0644) pass; the parsed values are validated IP addresses
        // used as inert route arguments.
        if metadata.mode() & 0o022 != 0 {
            tracing::warn!(
                path = %path.display(),
                "refusing to pin DNS servers from a group/other-writable resolv.conf"
            );
            return Vec::new();
        }
        // Issue #9: ownership validation. The file must be owned by root, by
        // the helper's effective uid, or by the systemd-resolve(d) system
        // account that legitimately manages the resolver configuration on
        // systemd-resolved systems (e.g. Debian's /etc/resolv.conf symlink
        // targets /run/systemd/resolve/resolv.conf, owned by systemd-resolve;
        // refusing it broke DNS pins in application mode on such systems).
        // Any other owner — in particular a regular user account — is
        // refused: a user-owned resolv.conf could pin arbitrary addresses
        // outside the tunnel for marked processes. The helper refuses to
        // start unless it runs as root, so in production the root/current-uid
        // arms are identical to root-only ownership; they also let the tests
        // run unprivileged.
        if !resolv_conf_owner_trusted(metadata.uid()) {
            tracing::warn!(
                path = %path.display(),
                uid = metadata.uid(),
                "refusing to pin DNS servers from a resolv.conf owned by an untrusted account"
            );
            return Vec::new();
        }
        if metadata.len() > MAX_RESOLV_CONF_BYTES {
            tracing::warn!(path = %path.display(), "resolv.conf too large; DNS pinning skipped");
            return Vec::new();
        }
        // Bounded read from the same descriptor that was checked above.
        let mut content = String::new();
        match file
            .take(MAX_RESOLV_CONF_BYTES + 1)
            .read_to_string(&mut content)
        {
            Ok(_) if content.len() as u64 <= MAX_RESOLV_CONF_BYTES => parse_resolv_conf(&content),
            Ok(_) => {
                tracing::warn!(path = %path.display(), "resolv.conf grew while reading; DNS pinning skipped");
                Vec::new()
            }
            Err(error) => {
                tracing::warn!(%error, path = %path.display(), "cannot read resolv.conf; DNS pinning skipped");
                Vec::new()
            }
        }
    }

    /// Resolves the main-table route of a DNS server: returns the device
    /// and the optional gateway, or None when the server needs no pin
    /// (loopback, local, tunnel interface) or the route cannot be parsed.
    fn resolve_dns_route(&self, server: IpAddr) -> Option<(String, Option<String>)> {
        let mut args = Vec::new();
        if server.is_ipv6() {
            args.push("-6".into());
        }
        args.extend(strings(&["route", "get", &server.to_string()]));
        let output = match self.runner.run(Program::Ip, &args, None) {
            Ok(output) if output.success() => output,
            _ => {
                tracing::warn!(%server, "cannot resolve the main-table route of a DNS server; pin skipped");
                return None;
            }
        };
        let line = String::from_utf8_lossy(&output.stdout);
        let (dev, via) = parse_route_get(&line)?;
        if dev == INTERFACE_NAME || dev == "lo" {
            return None;
        }
        Some((dev, via))
    }

    fn configure_dns(&self, profile: &WireGuardProfile, state: &mut ActiveState) -> Result<()> {
        state.dns = true;
        self.write_state(Some(state))?;
        let mut args = strings(&["dns", INTERFACE_NAME]);
        args.extend(profile.dns.iter().map(ToString::to_string));
        self.run_checked(Program::Resolvectl, &args)?;
        self.run_checked(
            Program::Resolvectl,
            &strings(&["domain", INTERFACE_NAME, "~."]),
        )
    }

    /// Builds the nftables table in a single atomic transaction:
    /// - the Network Lock filter chain (kill-switch only): policy drop, with
    ///   loopback, tunnel, WireGuard endpoint and preserved LAN allowed;
    /// - the dns_nat chain (full-tunnel and split modes with uplink-mode
    ///   resolv.conf only): redirects DNS queries addressed to the uplink
    ///   resolvers to the tunnel DNS servers. Applications reading
    ///   resolv.conf(5) directly would otherwise send those queries into the
    ///   tunnel, where the uplink resolvers never answer. The redirect keeps
    ///   DNS inside the tunnel (no leak to the uplink resolver) and modifies
    ///   no file, so the helper sandbox (ProtectSystem=strict) stays intact.
    ///   conntrack rewrites the replies back to the original resolver address.
    ///   In split mode the redirect carries a `meta mark != 0xca6e` guard:
    ///   the sockets of excluded applications keep their mark, and their
    ///   direct DNS queries must neither be redirected into the tunnel nor
    ///   mis-routed (a redirected query would skip the tunnel table because
    ///   of the mark and leak towards the uplink gateway).
    ///
    /// All addresses come from the validated profile or from the
    /// trust-checked resolv.conf parse: they are inert rule data.
    fn configure_nftables(
        &self,
        profile: &WireGuardProfile,
        lan_routes: &[LanRoute],
        kill_switch: bool,
        uplink_dns: &[IpAddr],
        split: bool,
    ) -> Result<()> {
        // One tunnel DNS server per address family for the redirect.
        let tunnel_dns_v4 = profile.dns.iter().find(|ip| ip.is_ipv4());
        let tunnel_dns_v6 = profile.dns.iter().find(|ip| ip.is_ipv6());
        let mut nat_rules = String::new();
        for server in uplink_dns {
            let (family, tunnel_dns) = if server.is_ipv4() {
                ("ip", tunnel_dns_v4)
            } else {
                ("ip6", tunnel_dns_v6)
            };
            let Some(tunnel_dns) = tunnel_dns else {
                // No tunnel DNS of this family: leave those queries alone
                // rather than redirecting them to a wrong-family address.
                continue;
            };
            // In split mode, never redirect the queries of excluded
            // applications (mark 0xca6e): they resolve directly.
            let mark_guard = if split {
                format!(" meta mark != {SPLIT_FW_MARK:#x}")
            } else {
                String::new()
            };
            for protocol in ["udp", "tcp"] {
                nat_rules.push_str(&format!(
                    "  {family} daddr {server}{mark_guard} {protocol} dport 53 dnat to {tunnel_dns}\n"
                ));
            }
        }
        let nat_chain = if nat_rules.is_empty() {
            String::new()
        } else {
            format!(
                " chain {NFT_NAT_CHAIN} {{\n  type nat hook output priority -100; policy accept;\n{nat_rules} }}\n"
            )
        };
        let filter_chain = if kill_switch {
            let family = if profile.peer.endpoint.is_ipv4() {
                "ip"
            } else {
                "ip6"
            };
            // With keep-lan, directly-connected subnets discovered by the
            // root helper are also allowed outside the tunnel; nothing else is.
            let mut lan_rules = String::new();
            for route in lan_routes {
                let family = if route.network.addr().is_ipv6() {
                    "ip6"
                } else {
                    "ip"
                };
                lan_rules.push_str(&format!(
                    "  oifname != \"{INTERFACE_NAME}\" {family} daddr {} accept\n",
                    route.network
                ));
            }
            format!(
                " chain {NFT_CHAIN} {{\n  type filter hook output priority 0; policy drop;\n  oifname == \"lo\" accept\n  oifname == \"{INTERFACE_NAME}\" accept\n  oifname != \"{INTERFACE_NAME}\" meta mark == 0xca6c {family} daddr {} udp dport {} accept\n{lan_rules} }}\n",
                profile.peer.endpoint.ip(),
                profile.peer.endpoint.port()
            )
        } else {
            String::new()
        };
        let ruleset = format!("table inet {NFT_TABLE} {{\n{nat_chain}{filter_chain}}}\n");
        self.run_checked_input(Program::Nft, &strings(&["-f", "-"]), ruleset.as_bytes())
    }

    fn preflight(&self, kill_switch: bool, split: bool) -> Result<()> {
        if self.interface_exists()? {
            return Err(Error::Helper(trf!(
                "interface {0} already exists; refusing to replace an unregistered resource",
                INTERFACE_NAME
            )));
        }
        let mut rule_preferences = vec![RULE_PRIORITY];
        if split {
            // The inverse split tunnel adds its exclude rules at dedicated
            // priorities; they must be free like the diversion priority.
            rule_preferences.push(SPLIT_RULE_PRIORITY_MAIN);
            rule_preferences.push(SPLIT_RULE_PRIORITY_UNREACHABLE);
        }
        for preference in rule_preferences {
            for args in [
                strings(&["rule", "show", "pref", &preference.to_string()]),
                strings(&["-6", "rule", "show", "pref", &preference.to_string()]),
            ] {
                let output = self.runner.run(Program::Ip, &args, None)?;
                if !output.success() {
                    if is_not_found(&output) {
                        continue;
                    }
                    return Err(command_error_args(Program::Ip, &args, &output));
                }
                if output.stdout.iter().any(|byte| !byte.is_ascii_whitespace()) {
                    return Err(Error::Helper(
                        tr!("reserved rules or routes already exist; no automatic cleanup of an unknown resource")
                            .into_owned(),
                    ));
                }
            }
        }
        for args in [
            strings(&["route", "show", "table", &ROUTE_TABLE.to_string()]),
            strings(&["-6", "route", "show", "table", &ROUTE_TABLE.to_string()]),
        ] {
            let output = self.runner.run(Program::Ip, &args, None)?;
            if !output.success() {
                if is_not_found(&output) {
                    continue;
                }
                return Err(command_error_args(Program::Ip, &args, &output));
            }
            if output.stdout.iter().any(|byte| !byte.is_ascii_whitespace()) {
                return Err(Error::Helper(
                    tr!("reserved rules or routes already exist; no automatic cleanup of an unknown resource")
                        .into_owned(),
                ));
            }
        }
        if kill_switch && self.nft_table_exists()? {
            return Err(Error::Helper(
                tr!("the nftables eddie_rs table already exists; refusing to replace it")
                    .into_owned(),
            ));
        }
        Ok(())
    }

    fn cleanup_state(&self, state: &ActiveState) -> Result<()> {
        let mut first_error = None;
        if state.dns {
            self.cleanup_command(
                Program::Resolvectl,
                strings(&["revert", INTERFACE_NAME]),
                &mut first_error,
            );
        }
        for route in state.routes.iter().rev() {
            self.cleanup_command(
                Program::Ip,
                route_args(&route.network, &route.dev, route.via.as_deref(), "del"),
                &mut first_error,
            );
        }
        for rule in state.rules.iter().rev() {
            if rule.split {
                // One journaled entry stands for the exclude rule pair:
                // delete the fail-closed companion first, then the main
                // lookup rule.
                self.cleanup_command(
                    Program::Ip,
                    split_unreachable_rule_args(rule.ipv6, "del"),
                    &mut first_error,
                );
                self.cleanup_command(
                    Program::Ip,
                    split_main_rule_args(rule.ipv6, "del"),
                    &mut first_error,
                );
                continue;
            }
            let args = if rule.app_mark {
                app_rule_args(rule.ipv6, "del")
            } else {
                policy_rule_args(rule.ipv6, "del")
            };
            self.cleanup_command(Program::Ip, args, &mut first_error);
        }

        // Detach the application marking program. Done before the link
        // removal so a failure keeps the fail-closed tunnel state. When the
        // helper was restarted since the connect, the descriptors are gone
        // from memory: the cgroup attachment then persists but is inert (no
        // fwmark rule references the mark once the rules below are removed)
        // and the next app-mode attach fails closed with a clear error
        // instead of replacing it blindly (issue #6), so cleanup proceeds
        // with a warning instead of blocking.
        if first_error.is_none() && state.ebpf {
            let attachment = self
                .attachment
                .lock()
                .map_err(|_| Error::Helper(tr!("application marking lock poisoned").into_owned()))
                .ok()
                .and_then(|mut guard| guard.take());
            match attachment {
                Some(attachment) => {
                    if let Err(error) = self.bpf.detach_marking(&attachment) {
                        first_error = Some(error);
                    }
                }
                None => {
                    tracing::warn!(
                        "application marking program could not be detached (helper was restarted); it is inert without the fwmark rule and the next app-mode connect will fail closed until it is detached manually (for example with bpftool) or cleared by a reboot"
                    );
                }
            }
        }

        // As long as a critical step has failed, we keep the link and the Network Lock:
        // a degraded fail-closed state is better than a silent return to the normal network.
        if first_error.is_none() && state.interface_created {
            match self.interface_exists() {
                Ok(true) => match self.interface_is_wireguard() {
                    Ok(true) => self.cleanup_command(
                        Program::Ip,
                        strings(&["link", "del", "dev", INTERFACE_NAME]),
                        &mut first_error,
                    ),
                    Ok(false) => {
                        first_error = Some(Error::Helper(
                            tr!("refusing to delete an interface that is no longer a WireGuard device")
                                .into_owned(),
                        ));
                    }
                    Err(error) => first_error = Some(error),
                },
                Ok(false) => {}
                Err(error) => first_error = Some(error),
            }
        }
        if first_error.is_none() && state.firewall {
            self.cleanup_command(
                Program::Nft,
                strings(&["delete", "table", "inet", NFT_TABLE]),
                &mut first_error,
            );
        }

        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn cleanup_command(
        &self,
        program: Program,
        args: Vec<String>,
        first_error: &mut Option<Error>,
    ) {
        match self.runner.run(program, &args, None) {
            Ok(output) if output.success() || is_not_found(&output) => {}
            Ok(output) => {
                if first_error.is_none() {
                    *first_error = Some(command_error(program, &output));
                }
            }
            Err(error) => {
                if first_error.is_none() {
                    *first_error = Some(error);
                }
            }
        }
    }

    fn interface_exists(&self) -> Result<bool> {
        let output = self.runner.run(
            Program::Ip,
            &strings(&["link", "show", "dev", INTERFACE_NAME]),
            None,
        )?;
        if output.success() {
            Ok(true)
        } else if is_not_found(&output) {
            Ok(false)
        } else {
            Err(command_error(Program::Ip, &output))
        }
    }

    fn interface_is_wireguard(&self) -> Result<bool> {
        let output = self
            .runner
            .run(Program::Wg, &strings(&["show", "interfaces"]), None)?;
        if !output.success() {
            return Err(command_error(Program::Wg, &output));
        }
        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line.trim() == INTERFACE_NAME))
    }

    fn nft_table_exists(&self) -> Result<bool> {
        let output = self.runner.run(
            Program::Nft,
            &strings(&["list", "table", "inet", NFT_TABLE]),
            None,
        )?;
        if output.success() {
            Ok(true)
        } else if is_not_found(&output) {
            Ok(false)
        } else {
            Err(command_error(Program::Nft, &output))
        }
    }

    fn run_checked(&self, program: Program, args: &[String]) -> Result<()> {
        let output = self.runner.run(program, args, None)?;
        if output.success() {
            Ok(())
        } else {
            Err(command_error_args(program, args, &output))
        }
    }

    fn run_checked_input(&self, program: Program, args: &[String], input: &[u8]) -> Result<()> {
        let output = self.runner.run(program, args, Some(input))?;
        if output.success() {
            Ok(())
        } else {
            Err(command_error_args(program, args, &output))
        }
    }

    fn read_state(&self) -> Result<Option<ActiveState>> {
        let file = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&self.state_path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(Error::Io(error)),
        };
        let metadata = file.metadata()?;
        // Root or effective uid, like validate_root_ancestors(): identical
        // to root-only ownership in production (the helper always runs as
        // root there), and it lets the unit tests run unprivileged.
        if (metadata.uid() != 0 && metadata.uid() != current_uid())
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(Error::Helper(
                tr!("invalid state file: must be owned by root or the current user with mode 0600")
                    .into_owned(),
            ));
        }
        if metadata.len() > MAX_STATE_BYTES {
            return Err(Error::Helper(tr!("root state too large").into_owned()));
        }
        let mut bytes = Vec::new();
        file.take(MAX_STATE_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_STATE_BYTES as usize {
            return Err(Error::Helper(tr!("root state too large").into_owned()));
        }
        Ok(Some(serde_json::from_slice(&bytes)?))
    }

    fn write_state(&self, state: Option<&ActiveState>) -> Result<()> {
        match state {
            Some(state) => {
                let parent = self.state_path.parent().ok_or_else(|| {
                    Error::Helper(tr!("state parent directory missing").into_owned())
                })?;
                let mut file = NamedTempFile::new_in(parent)?;
                file.as_file()
                    .set_permissions(fs::Permissions::from_mode(0o600))?;
                let payload = serde_json::to_vec(state)?;
                file.write_all(&payload)?;
                file.flush()?;
                file.persist(&self.state_path).map_err(|error| {
                    Error::Helper(trf!("cannot persist state: {0}", error.error))
                })?;
                Ok(())
            }
            None => match fs::remove_file(&self.state_path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(Error::Io(error)),
            },
        }
    }
}

fn policy_rule_args(ipv6: bool, operation: &str) -> Vec<String> {
    let mut args = Vec::new();
    if ipv6 {
        args.push("-6".into());
    }
    args.extend(strings(&[
        "rule",
        operation,
        "pref",
        &RULE_PRIORITY.to_string(),
        "not",
        "from",
        "all",
        "fwmark",
        "0xca6c",
        "lookup",
        &ROUTE_TABLE.to_string(),
    ]));
    args
}

/// Application mode diversion: only traffic marked by the eBPF program
/// (sockets of selected applications) is looked up in the tunnel table;
/// everything else falls through to the main table (direct connection).
fn app_rule_args(ipv6: bool, operation: &str) -> Vec<String> {
    let mut args = Vec::new();
    if ipv6 {
        args.push("-6".into());
    }
    args.extend(strings(&[
        "rule",
        operation,
        "pref",
        &RULE_PRIORITY.to_string(),
        "fwmark",
        &format!("{APP_FW_MARK:#x}"),
        "lookup",
        &ROUTE_TABLE.to_string(),
    ]));
    args
}

/// Inverse split mode, first exclude rule: traffic marked by the eBPF
/// program (sockets of excluded applications) is looked up in the **main**
/// table at a higher priority than the tunnel diversion rule, so it keeps
/// the direct connection. Priorities are ordered so this rule is evaluated
/// before [`RULE_PRIORITY`].
fn split_main_rule_args(ipv6: bool, operation: &str) -> Vec<String> {
    let mut args = Vec::new();
    if ipv6 {
        args.push("-6".into());
    }
    args.extend(strings(&[
        "rule",
        operation,
        "pref",
        &SPLIT_RULE_PRIORITY_MAIN.to_string(),
        "fwmark",
        &format!("{SPLIT_FW_MARK:#x}"),
        "lookup",
        "main",
    ]));
    args
}

/// Inverse split mode, fail-closed companion of [`split_main_rule_args`]:
/// when the main-table lookup of marked traffic fails (no direct route),
/// the answer is `unreachable` instead of falling through to the tunnel
/// diversion rule — an excluded application must never leak into the VPN.
/// Evaluated after [`split_main_rule_args`] (higher priority number) and
/// before the tunnel diversion rule.
fn split_unreachable_rule_args(ipv6: bool, operation: &str) -> Vec<String> {
    let mut args = Vec::new();
    if ipv6 {
        args.push("-6".into());
    }
    args.extend(strings(&[
        "rule",
        operation,
        "pref",
        &SPLIT_RULE_PRIORITY_UNREACHABLE.to_string(),
        "fwmark",
        &format!("{SPLIT_FW_MARK:#x}"),
        "unreachable",
    ]));
    args
}

fn route_args(network: &IpNet, dev: &str, via: Option<&str>, operation: &str) -> Vec<String> {
    let mut args = Vec::new();
    if network.addr().is_ipv6() {
        args.push("-6".into());
    }
    args.extend(strings(&["route", operation, &network.to_string()]));
    if let Some(via) = via {
        args.extend(strings(&["via", via]));
    }
    args.extend(strings(&["dev", dev, "table", &ROUTE_TABLE.to_string()]));
    args
}

/// Validates a kernel device name (alphanumeric, `_`, `-`, `.`, 64 chars
/// maximum). Arguments stay inert data: no shell is involved anywhere.
fn valid_device_name(dev: &str) -> bool {
    !dev.is_empty()
        && dev.len() <= 64
        && dev
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Returns whether a resolv.conf owner uid is trusted for DNS pinning:
/// root, the helper's effective uid, or the systemd-resolve(d) system
/// account that manages the resolver configuration on systemd-resolved
/// systems. Any other owner — in particular a regular user account — is
/// refused (issue #9): a user-owned resolv.conf could pin arbitrary
/// addresses outside the tunnel for marked processes.
fn resolv_conf_owner_trusted(uid: u32) -> bool {
    if uid == 0 || uid == current_uid() {
        return true;
    }
    match owner_account_name(uid) {
        Some(name) => name == "systemd-resolve" || name == "systemd-resolved",
        None => false,
    }
}

/// Looks up the login name of a uid in the account database, or None when
/// the uid has no account.
fn owner_account_name(uid: u32) -> Option<String> {
    // SAFETY: getpwuid_r is the reentrant getpwuid variant; `pwd` and
    // `result` are valid out-pointers and `buf` is valid for `buflen`
    // bytes. On success `result` is non-null and pw_name is a
    // NUL-terminated string stored in `buf`.
    unsafe {
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let mut buf = vec![0u8; 4096];
        let rc = libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut result,
        );
        if rc != 0 || result.is_null() {
            return None;
        }
        Some(
            std::ffi::CStr::from_ptr(pwd.pw_name)
                .to_string_lossy()
                .into_owned(),
        )
    }
}

/// Parses the nameserver lines of a resolv.conf(5) file. Loopback,
/// unspecified and multicast servers are skipped: loopback resolvers (the
/// systemd-resolved stub) are already reached through the local table
/// (priority 0), before any fwmark rule. Comments (`#` and `;`) and
/// invalid lines are ignored; the list is deduplicated and capped.
fn parse_resolv_conf(content: &str) -> Vec<IpAddr> {
    let mut servers: Vec<IpAddr> = Vec::new();
    for line in content.lines() {
        let line = line.split(['#', ';']).next().unwrap_or("");
        let mut tokens = line.split_whitespace();
        if tokens.next() != Some("nameserver") {
            continue;
        }
        let Some(ip) = tokens.next().and_then(|token| token.parse::<IpAddr>().ok()) else {
            continue;
        };
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            continue;
        }
        if !servers.contains(&ip) {
            servers.push(ip);
        }
        if servers.len() >= MAX_DNS_SERVERS {
            break;
        }
    }
    servers
}

/// Parses the first line of an `ip route get <addr>` output. Returns the
/// device and the optional gateway, or None for non-unicast results
/// (local, blackhole, unreachable…), malformed output or invalid device
/// names.
fn parse_route_get(output: &str) -> Option<(String, Option<String>)> {
    let line = output.lines().next()?;
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let first = tokens.first()?;
    // The first token must be the queried address; keyword results
    // (local, blackhole, unreachable, prohibit, throw, nat, broadcast)
    // are rejected by the address parse below.
    first.parse::<IpAddr>().ok()?;
    let dev_index = tokens.iter().position(|token| *token == "dev")?;
    let dev = tokens.get(dev_index + 1)?;
    if !valid_device_name(dev) {
        return None;
    }
    let via = tokens
        .iter()
        .position(|token| *token == "via")
        .and_then(|index| tokens.get(index + 1))
        .and_then(|value| value.parse::<IpAddr>().ok())
        .map(|ip| ip.to_string());
    Some(((*dev).to_string(), via))
}

/// Parses one line of `ip -o route show table main scope link`.
/// Returns None for anything that is not a plain unicast prefix with a
/// simple kernel device name (no shell is involved, but arguments must
/// remain inert data).
fn parse_connected_route(line: &str) -> Option<LanRoute> {
    let mut tokens = line.split_whitespace();
    let network = tokens.next()?.parse::<IpNet>().ok()?;
    let tokens: Vec<&str> = tokens.collect();
    let dev_index = tokens.iter().position(|token| *token == "dev")?;
    let dev = tokens.get(dev_index + 1)?;
    if !valid_device_name(dev) {
        return None;
    }
    Some(LanRoute {
        network,
        dev: (*dev).to_string(),
    })
}

fn latest_handshake(bytes: &[u8]) -> Option<u64> {
    String::from_utf8_lossy(bytes)
        .lines()
        .filter_map(|line| line.split_whitespace().last())
        .filter_map(|value| value.parse::<u64>().ok())
        .max()
}

fn command_error_args(program: Program, args: &[String], output: &CommandOutput) -> Error {
    Error::Helper(trf!(
        "command {0} {1} failed (code {2})",
        program.name(),
        format!("{args:?}"),
        output
            .code
            .map(|code| code.to_string())
            .unwrap_or_else(|| tr!("unknown").into_owned())
    ))
}

fn command_error(program: Program, output: &CommandOutput) -> Error {
    Error::Helper(trf!(
        "command {0} failed (code {1})",
        program.name(),
        output
            .code
            .map(|code| code.to_string())
            .unwrap_or_else(|| tr!("unknown").into_owned())
    ))
}

fn is_not_found(output: &CommandOutput) -> bool {
    let message = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
    ["no such", "not found", "does not exist", "cannot find"]
        .iter()
        .any(|needle| message.contains(needle))
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_string()).collect()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine as _;

    use super::*;
    use crate::profile;

    /// Dedicated UID used by the test managers; the eBPF attach must
    /// receive exactly this value (issue #6).
    const TEST_ALLOWED_UID: u32 = 1000;

    #[derive(Debug, Clone)]
    struct Call {
        program: Program,
        args: Vec<String>,
        input: Option<Vec<u8>>,
    }

    #[derive(Clone)]
    struct Failure {
        program: Program,
        prefix: Vec<String>,
    }

    #[derive(Default)]
    struct FakeRunner {
        calls: Mutex<Vec<Call>>,
        failures: Mutex<Vec<Failure>>,
        active: AtomicBool,
        handshake: Mutex<Option<u64>>,
        lan_output: Mutex<Vec<u8>>,
        route_get_output: Mutex<Vec<u8>>,
    }

    impl FakeRunner {
        fn fail_on(&self, program: Program, prefix: &[&str]) {
            self.failures.lock().expect("failures").push(Failure {
                program,
                prefix: strings(prefix),
            });
        }

        fn calls(&self) -> Vec<Call> {
            self.calls.lock().expect("calls").clone()
        }
    }

    impl CommandRunner for FakeRunner {
        fn run(
            &self,
            program: Program,
            args: &[String],
            input: Option<&[u8]>,
        ) -> Result<CommandOutput> {
            self.calls.lock().expect("calls").push(Call {
                program,
                args: args.to_vec(),
                input: input.map(<[u8]>::to_vec),
            });
            let mut failures = self.failures.lock().expect("failures");
            if let Some(index) = failures
                .iter()
                .position(|failure| failure.program == program && args.starts_with(&failure.prefix))
            {
                failures.remove(index);
                return Ok(CommandOutput::failure(1));
            }
            drop(failures);

            if program == Program::Ip && args.starts_with(&strings(&["link", "show"])) {
                return Ok(if self.active.load(Ordering::SeqCst) {
                    CommandOutput::successful()
                } else {
                    CommandOutput {
                        code: Some(1),
                        stdout: Vec::new(),
                        stderr: b"Device does not exist".to_vec(),
                    }
                });
            }
            if program == Program::Nft && args.starts_with(&strings(&["list", "table"])) {
                return Ok(CommandOutput {
                    code: Some(1),
                    stdout: Vec::new(),
                    stderr: b"No such file or directory".to_vec(),
                });
            }
            if program == Program::Ip
                && args.contains(&"route".into())
                && args.contains(&"get".into())
            {
                return Ok(CommandOutput {
                    code: Some(0),
                    stdout: self.route_get_output.lock().expect("route_get").clone(),
                    stderr: Vec::new(),
                });
            }
            if program == Program::Ip
                && args.contains(&"route".into())
                && args.contains(&"show".into())
                && args.contains(&"main".into())
            {
                return Ok(CommandOutput {
                    code: Some(0),
                    stdout: self.lan_output.lock().expect("lan").clone(),
                    stderr: Vec::new(),
                });
            }
            if program == Program::Ip
                && args.contains(&"route".into())
                && args.contains(&"show".into())
                && args.contains(&"table".into())
            {
                return Ok(CommandOutput {
                    code: Some(2),
                    stdout: Vec::new(),
                    stderr: b"FIB table does not exist".to_vec(),
                });
            }
            if program == Program::Ip && args.starts_with(&strings(&["link", "add"])) {
                self.active.store(true, Ordering::SeqCst);
            }
            if program == Program::Ip && args.starts_with(&strings(&["link", "del"])) {
                self.active.store(false, Ordering::SeqCst);
            }
            if program == Program::Wg && args.starts_with(&strings(&["show", "interfaces"])) {
                return Ok(CommandOutput {
                    code: Some(0),
                    stdout: if self.active.load(Ordering::SeqCst) {
                        format!("{INTERFACE_NAME}\n").into_bytes()
                    } else {
                        Vec::new()
                    },
                    stderr: Vec::new(),
                });
            }
            if program == Program::Wg && args.starts_with(&strings(&["show", INTERFACE_NAME])) {
                let handshake = *self.handshake.lock().expect("handshake");
                return Ok(CommandOutput {
                    code: Some(0),
                    stdout: handshake
                        .map(|timestamp| format!("peer\t{timestamp}\n").into_bytes())
                        .unwrap_or_default(),
                    stderr: Vec::new(),
                });
            }
            Ok(CommandOutput::successful())
        }
    }

    fn manager(runner: FakeRunner) -> (tempfile::TempDir, WireGuardManager<FakeRunner>) {
        let directory = tempfile::tempdir().expect("tempdir");
        let manager = WireGuardManager::new(
            runner,
            directory.path().join("state.json"),
            TEST_ALLOWED_UID,
        )
        .expect("manager");
        // Hermetic default: a loopback-stub resolv.conf inside the temp
        // directory, so full-tunnel applies never touch the host's real
        // /etc/resolv.conf. Tests exercising the rewrite override it with
        // with_resolv_conf.
        let resolv = directory.path().join("resolv.conf");
        std::fs::write(&resolv, "nameserver 127.0.0.53\n").expect("resolv.conf");
        let manager = manager.with_resolv_conf(resolv);
        (directory, manager)
    }

    fn valid_profile(allowed_ips: &str) -> WireGuardProfile {
        let input = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.66.66.2/32\nDNS = 10.66.66.1\nMTU = 1420\n[Peer]\nPublicKey = {}\nAllowedIPs = {allowed_ips}\nEndpoint = 192.0.2.10:51820\n",
            BASE64.encode([1_u8; 32]),
            BASE64.encode([2_u8; 32])
        );
        profile::parse(&input).expect("valid profile")
    }

    #[test]
    fn apply_uses_atomic_firewall_memfd_and_dedicated_routes() {
        let (directory, manager) = manager(FakeRunner::default());
        manager
            .apply(&valid_profile("0.0.0.0/0, ::/0"), true)
            .expect("apply");
        let calls = manager.runner.calls();
        let firewall = calls
            .iter()
            .find(|call| call.program == Program::Nft && call.args == strings(&["-f", "-"]))
            .expect("nft transaction");
        let input = String::from_utf8(firewall.input.clone().expect("input")).expect("UTF-8");
        assert!(input.contains("policy drop"));
        assert!(input.contains("meta mark == 0xca6c"));
        assert!(input.contains("udp dport 51820"));
        assert!(calls.iter().any(|call| call.program == Program::Wg
            && call.args.starts_with(&strings(&["setconf"]))
            && call
                .args
                .last()
                .is_some_and(|path| path.starts_with("/proc/self/fd/"))));
        assert!(directory.path().join("state.json").exists());
    }

    #[test]
    fn all_routes_stay_in_dedicated_table_even_for_split_default() {
        let (_directory, manager) = manager(FakeRunner::default());
        manager
            .apply(
                &valid_profile("0.0.0.0/1, 128.0.0.0/1, 192.0.2.10/32, ::/0"),
                false,
            )
            .expect("apply");
        let calls = manager.runner.calls();
        let routes: Vec<&Call> = calls
            .iter()
            .filter(|call| call.program == Program::Ip && call.args.contains(&"route".into()))
            .filter(|call| call.args.contains(&"add".into()))
            .collect();
        assert!(!routes.is_empty());
        for route in routes {
            assert!(route.args.contains(&"table".into()));
            assert!(route.args.contains(&ROUTE_TABLE.to_string()));
            assert!(!route.args.contains(&"replace".into()));
        }
    }

    #[test]
    fn rollback_success_clears_state() {
        let (directory, manager) = manager(FakeRunner::default());
        manager.runner.fail_on(Program::Wg, &["setconf"]);
        assert!(manager.apply(&valid_profile("0.0.0.0/0"), false).is_err());
        assert!(!directory.path().join("state.json").exists());
        assert!(manager
            .runner
            .calls()
            .iter()
            .any(|call| call.args.starts_with(&strings(&["link", "del"]))));
    }

    #[test]
    fn rollback_failure_preserves_degraded_state() {
        let (directory, manager) = manager(FakeRunner::default());
        manager.runner.fail_on(Program::Wg, &["setconf"]);
        manager.runner.fail_on(Program::Nft, &["delete", "table"]);
        let error = manager
            .apply(&valid_profile("0.0.0.0/0"), true)
            .expect_err("double failure");
        assert!(error.to_string().contains("incomplete rollback"));
        assert!(directory.path().join("state.json").exists());
        assert!(manager.status().expect("status").degraded);
    }

    #[test]
    fn critical_cleanup_failure_keeps_interface_and_firewall() {
        let (directory, manager) = manager(FakeRunner::default());
        manager.runner.fail_on(Program::Resolvectl, &["dns"]);
        manager.runner.fail_on(Program::Ip, &["route", "del"]);
        let error = manager
            .apply(&valid_profile("0.0.0.0/0"), true)
            .expect_err("apply and cleanup failures");
        assert!(error.to_string().contains("incomplete rollback"));
        let calls = manager.runner.calls();
        assert!(!calls
            .iter()
            .any(|call| call.args.starts_with(&strings(&["link", "del"]))));
        assert!(!calls.iter().any(|call| call.program == Program::Nft
            && call.args.starts_with(&strings(&["delete", "table"]))));
        assert!(directory.path().join("state.json").exists());
    }

    #[test]
    fn preexisting_interface_is_never_deleted() {
        let (_directory, manager) = manager(FakeRunner::default());
        manager.runner.active.store(true, Ordering::SeqCst);
        assert!(manager.apply(&valid_profile("0.0.0.0/0"), false).is_err());
        assert!(!manager
            .runner
            .calls()
            .iter()
            .any(|call| call.args.starts_with(&strings(&["link", "del"]))));
    }

    #[test]
    fn remove_is_idempotent_and_never_flushes_a_table() {
        let (directory, manager) = manager(FakeRunner::default());
        manager.remove().expect("empty remove");
        manager
            .apply(&valid_profile("0.0.0.0/0, ::/0"), true)
            .expect("apply");
        manager.remove().expect("remove");
        manager.remove().expect("second remove");
        assert!(!directory.path().join("state.json").exists());
        assert!(!manager
            .runner
            .calls()
            .iter()
            .any(|call| call.args.contains(&"flush".into())));
    }

    #[test]
    fn missing_interface_with_recorded_resources_is_degraded() {
        let (_directory, manager) = manager(FakeRunner::default());
        manager
            .apply(&valid_profile("0.0.0.0/0"), true)
            .expect("apply");
        manager.runner.active.store(false, Ordering::SeqCst);
        let status = manager.status().expect("status");
        assert!(!status.interface_present);
        assert!(status.degraded);
    }

    #[test]
    fn unknown_error_is_not_treated_as_not_found() {
        let output = CommandOutput {
            code: Some(1),
            stdout: Vec::new(),
            stderr: b"Unknown error".to_vec(),
        };
        assert!(!is_not_found(&output));
    }

    #[test]
    fn status_distinguishes_interface_and_recent_handshake() {
        let (_directory, manager) = manager(FakeRunner::default());
        manager
            .apply(&valid_profile("0.0.0.0/0"), false)
            .expect("apply");
        let status = manager.status().expect("status without handshake");
        assert!(status.interface_present);
        assert!(!status.handshake_recent);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_secs();
        *manager.runner.handshake.lock().expect("handshake") = Some(now);
        assert!(manager.status().expect("status handshake").handshake_recent);
    }

    #[test]
    fn parse_connected_route_accepts_only_simple_kernel_routes() {
        let route = parse_connected_route(
            "192.168.122.0/24 dev enp1s0 proto dhcp scope link src 192.168.122.6 metric 100",
        )
        .expect("route LAN");
        assert_eq!(route.network.to_string(), "192.168.122.0/24");
        assert_eq!(route.dev, "enp1s0");

        let v6 = parse_connected_route("fe80::/64 dev enp1s0 proto kernel metric 256 scope link")
            .expect("route IPv6");
        assert!(v6.network.addr().is_ipv6());

        // Default route, missing device, inert-looking but invalid device names.
        assert!(parse_connected_route("default via 192.168.122.1 dev enp1s0").is_none());
        assert!(parse_connected_route("192.168.122.0/24 proto dhcp scope link").is_none());
        assert!(parse_connected_route("10.0.0.0/24 dev eth0;reboot scope link").is_none());
        assert!(parse_connected_route("10.0.0.0/24 dev eth0$(id) scope link").is_none());
        assert!(parse_connected_route("not-a-prefix dev eth0 scope link").is_none());
    }

    #[test]
    fn keep_lan_adds_connected_subnets_with_their_physical_device() {
        let (directory, manager) = manager(FakeRunner::default());
        *manager.runner.lan_output.lock().expect("lan") = b"192.168.122.0/24 dev enp1s0 proto dhcp scope link src 192.168.122.6 metric 100\nfe80::/64 dev enp1s0 proto kernel metric 256 scope link\n".to_vec();

        manager
            .apply_with_options(&valid_profile("0.0.0.0/0, ::/0"), false, true, &None, &None)
            .expect("apply keep-lan");
        let calls = manager.runner.calls();
        assert!(calls.iter().any(|call| call.program == Program::Ip
            && call.args
                == strings(&[
                    "route",
                    "add",
                    "192.168.122.0/24",
                    "dev",
                    "enp1s0",
                    "table",
                    &ROUTE_TABLE.to_string()
                ])));
        // The same output is returned for both families: duplicates are removed.
        let lan_adds = calls
            .iter()
            .filter(|call| {
                call.args.contains(&"enp1s0".into()) && call.args.contains(&"add".into())
            })
            .count();
        assert_eq!(lan_adds, 2, "one IPv4 route and one IPv6 route");

        let state = std::fs::read_to_string(directory.path().join("state.json")).expect("state");
        assert!(state.contains("enp1s0"));

        manager.remove().expect("remove");
        let calls = manager.runner.calls();
        assert!(calls.iter().any(|call| call.args
            == strings(&[
                "route",
                "del",
                "192.168.122.0/24",
                "dev",
                "enp1s0",
                "table",
                &ROUTE_TABLE.to_string()
            ])));
    }

    #[test]
    fn keep_lan_with_kill_switch_allows_only_discovered_subnets() {
        let (_directory, manager) = manager(FakeRunner::default());
        *manager.runner.lan_output.lock().expect("lan") =
            b"192.168.122.0/24 dev enp1s0 proto dhcp scope link src 192.168.122.6\n".to_vec();
        manager
            .apply_with_options(&valid_profile("0.0.0.0/0"), true, true, &None, &None)
            .expect("apply keep-lan + kill-switch");
        let calls = manager.runner.calls();
        let firewall = calls
            .iter()
            .find(|call| call.program == Program::Nft && call.args == strings(&["-f", "-"]))
            .expect("nft transaction");
        let input = String::from_utf8(firewall.input.clone().expect("input")).expect("UTF-8");
        assert!(input.contains("policy drop"));
        assert!(input.contains("ip daddr 192.168.122.0/24 accept"));
        assert!(input.contains("udp dport 51820 accept"));
    }

    #[test]
    fn keep_lan_wins_over_an_identical_allowed_ip() {
        let (_directory, manager) = manager(FakeRunner::default());
        *manager.runner.lan_output.lock().expect("lan") =
            b"198.51.100.0/24 dev lo proto kernel scope link src 198.51.100.1\n".to_vec();
        manager
            .apply_with_options(
                &valid_profile("0.0.0.0/0, 198.51.100.0/24"),
                false,
                true,
                &None,
                &None,
            )
            .expect("apply keep-lan with identical prefix");
        let calls = manager.runner.calls();
        // No tunnel route for the exact LAN prefix, only the LAN route.
        assert!(!calls.iter().any(|call| call.args
            == strings(&[
                "route",
                "add",
                "198.51.100.0/24",
                "dev",
                INTERFACE_NAME,
                "table",
                &ROUTE_TABLE.to_string()
            ])));
        assert!(calls.iter().any(|call| call.args
            == strings(&[
                "route",
                "add",
                "198.51.100.0/24",
                "dev",
                "lo",
                "table",
                &ROUTE_TABLE.to_string()
            ])));
        // The default route still goes through the tunnel.
        assert!(calls.iter().any(|call| call.args
            == strings(&[
                "route",
                "add",
                "0.0.0.0/0",
                "dev",
                INTERFACE_NAME,
                "table",
                &ROUTE_TABLE.to_string()
            ])));
    }

    #[test]
    fn keep_lan_disabled_by_default_changes_nothing() {
        let (_directory, manager) = manager(FakeRunner::default());
        *manager.runner.lan_output.lock().expect("lan") =
            b"192.168.122.0/24 dev enp1s0 proto dhcp scope link\n".to_vec();
        manager
            .apply(&valid_profile("0.0.0.0/0"), false)
            .expect("apply without keep-lan");
        assert!(!manager
            .runner
            .calls()
            .iter()
            .any(|call| call.args.contains(&"enp1s0".into())));
        // The discovery command itself is not even issued.
        assert!(!manager
            .runner
            .calls()
            .iter()
            .any(|call| call.args.contains(&"main".into())));
    }

    /// Fake bpf backend: records calls, performs no syscall.
    #[derive(Default)]
    struct FakeBpf {
        #[allow(clippy::type_complexity)]
        attached: Mutex<Vec<(Vec<[u8; COMM_LEN]>, u32, u32)>>,
        detaches: Mutex<usize>,
        fail_attach: Mutex<bool>,
    }

    impl BpfOps for FakeBpf {
        fn attach_marking(
            &self,
            comms: &[[u8; COMM_LEN]],
            mark: u32,
            uid: u32,
        ) -> Result<BpfAttachment> {
            if *self.fail_attach.lock().expect("fail_attach") {
                return Err(Error::Helper("bpf unavailable".into()));
            }
            self.attached
                .lock()
                .expect("attached")
                .push((comms.to_vec(), mark, uid));
            Ok(BpfAttachment::fake())
        }

        fn detach_marking(&self, _attachment: &BpfAttachment) -> Result<()> {
            *self.detaches.lock().expect("detaches") += 1;
            Ok(())
        }
    }

    fn manager_with_bpf(
        runner: FakeRunner,
    ) -> (
        tempfile::TempDir,
        WireGuardManager<FakeRunner>,
        std::sync::Arc<FakeBpf>,
    ) {
        let directory = tempfile::tempdir().expect("tempdir");
        let bpf = std::sync::Arc::new(FakeBpf::default());
        let manager = WireGuardManager::with_bpf(
            runner,
            directory.path().join("state.json"),
            Box::new(FakeBpfHandle(bpf.clone())),
            TEST_ALLOWED_UID,
        )
        .expect("manager");
        // Hermetic default, like manager(): loopback-stub resolv.conf in
        // the temp directory.
        let resolv = directory.path().join("resolv.conf");
        std::fs::write(&resolv, "nameserver 127.0.0.53\n").expect("resolv.conf");
        let manager = manager.with_resolv_conf(resolv);
        (directory, manager, bpf)
    }

    /// Shareable handle so tests can inspect the fake after moving it into
    /// the manager.
    struct FakeBpfHandle(std::sync::Arc<FakeBpf>);

    impl BpfOps for FakeBpfHandle {
        fn attach_marking(
            &self,
            comms: &[[u8; COMM_LEN]],
            mark: u32,
            uid: u32,
        ) -> Result<BpfAttachment> {
            self.0.attach_marking(comms, mark, uid)
        }

        fn detach_marking(&self, attachment: &BpfAttachment) -> Result<()> {
            self.0.detach_marking(attachment)
        }
    }

    fn rule_adds(calls: &[Call]) -> Vec<&Call> {
        calls
            .iter()
            .filter(|call| {
                call.program == Program::Ip
                    && call.args.contains(&"rule".into())
                    && call.args.contains(&"add".into())
            })
            .collect()
    }

    #[test]
    fn app_mode_uses_fwmark_diversion_skips_dns_and_arms_ebpf() {
        let (directory, manager, bpf) = manager_with_bpf(FakeRunner::default());
        let apps = Some(vec!["firefox".to_string(), "chromium".to_string()]);
        manager
            .apply_with_options(
                &valid_profile("0.0.0.0/0, ::/0"),
                false,
                false,
                &apps,
                &None,
            )
            .expect("apply app mode");
        let calls = manager.runner.calls();

        // Diversion rule matches the application mark, not the full-tunnel
        // "not fwmark 0xca6c" shape.
        let rules = rule_adds(&calls);
        assert!(!rules.is_empty());
        for rule in &rules {
            assert!(rule.args.contains(&"fwmark".into()));
            assert!(rule.args.contains(&format!("{APP_FW_MARK:#x}")));
            assert!(!rule.args.contains(&"not".into()));
        }
        // Full-tunnel routes still land in the dedicated table.
        assert!(calls.iter().any(|call| {
            call.program == Program::Ip
                && call.args.contains(&"route".into())
                && call.args.contains(&"0.0.0.0/0".into())
                && call.args.contains(&ROUTE_TABLE.to_string())
        }));
        // DNS is left on the direct connection.
        assert!(!calls.iter().any(|call| call.program == Program::Resolvectl));
        // The eBPF program was armed with the truncated comm keys.
        let attached = bpf.attached.lock().expect("attached");
        assert_eq!(attached.len(), 1);
        assert_eq!(attached[0].0.len(), 2);
        assert_eq!(attached[0].1, APP_FW_MARK);
        // Issue #6: the dedicated UID is passed to the attach.
        assert_eq!(attached[0].2, TEST_ALLOWED_UID);
        assert_eq!(&attached[0].0[0][..7], b"firefox");
        assert_eq!(&attached[0].0[1][..8], b"chromium");
        // State records the eBPF attachment for cleanup.
        let state = std::fs::read_to_string(directory.path().join("state.json")).expect("state");
        assert!(state.contains("\"ebpf\":true"));

        // Disconnect detaches the program and deletes the app-shaped rule.
        manager.remove().expect("remove");
        assert!(*bpf.detaches.lock().expect("detaches") >= 1);
        let calls = manager.runner.calls();
        assert!(calls.iter().any(|call| {
            call.args.contains(&"rule".into())
                && call.args.contains(&"del".into())
                && call.args.contains(&format!("{APP_FW_MARK:#x}"))
        }));
    }

    #[test]
    fn app_mode_refuses_kill_switch_keep_lan_and_bad_lists_before_any_call() {
        let (_directory, manager, bpf) = manager_with_bpf(FakeRunner::default());
        let profile = valid_profile("0.0.0.0/0");
        let apps = Some(vec!["firefox".to_string()]);
        assert!(manager
            .apply_with_options(&profile, true, false, &apps, &None)
            .is_err());
        assert!(manager
            .apply_with_options(&profile, false, true, &apps, &None)
            .is_err());
        let empty = Some(vec![]);
        assert!(manager
            .apply_with_options(&profile, false, false, &empty, &None)
            .is_err());
        let invalid = Some(vec!["fire fox".to_string()]);
        assert!(manager
            .apply_with_options(&profile, false, false, &invalid, &None)
            .is_err());
        let too_many = Some(
            (0..MAX_APPS + 1)
                .map(|i| format!("app{i}"))
                .collect::<Vec<_>>(),
        );
        assert!(manager
            .apply_with_options(&profile, false, false, &too_many, &None)
            .is_err());
        // Refusals happen before preflight: no system call, no bpf attach.
        assert!(manager.runner.calls().is_empty());
        assert!(bpf.attached.lock().expect("attached").is_empty());
    }

    #[test]
    fn app_mode_attach_failure_rolls_back_without_detaching() {
        let (directory, manager, bpf) = manager_with_bpf(FakeRunner::default());
        *bpf.fail_attach.lock().expect("fail_attach") = true;
        let apps = Some(vec!["firefox".to_string()]);
        let error = manager
            .apply_with_options(&valid_profile("0.0.0.0/0"), false, false, &apps, &None)
            .expect_err("an attach failure must abort the apply");
        let message = error.to_string();
        assert!(
            !message.contains("incomplete rollback"),
            "rollback should have been complete: {message}"
        );
        // No program was attached: the rollback must not attempt a detach,
        // which could fail in restricted environments and block the cleanup.
        assert_eq!(*bpf.detaches.lock().expect("detaches"), 0);
        // The diversion rule is rolled back.
        let calls = manager.runner.calls();
        assert!(calls.iter().any(|call| {
            call.args.contains(&"rule".into())
                && call.args.contains(&"del".into())
                && call.args.contains(&format!("{APP_FW_MARK:#x}"))
        }));
        // The journaled state is cleared so a later connect is possible.
        assert!(!directory.path().join("state.json").exists());
    }

    #[test]
    fn app_mode_truncates_long_names_to_the_comm_limit() {
        let (_directory, manager, bpf) = manager_with_bpf(FakeRunner::default());
        let long_name = "a-very-long-application-name".to_string(); // > 15 chars
        let apps = Some(vec![long_name]);
        manager
            .apply_with_options(&valid_profile("0.0.0.0/0"), false, false, &apps, &None)
            .expect("apply");
        let attached = bpf.attached.lock().expect("attached");
        assert_eq!(attached.len(), 1);
        let key = &attached[0].0[0];
        // 15 usable characters, NUL-padded.
        assert_eq!(&key[..15], b"a-very-long-app");
        assert_eq!(key[15], 0);
    }

    #[test]
    fn split_mode_adds_exclude_rules_diversion_and_arms_ebpf() {
        let (directory, manager, bpf) = manager_with_bpf(FakeRunner::default());
        let split = Some(vec!["firefox".to_string(), "chromium".to_string()]);
        manager
            .apply_with_options(
                &valid_profile("0.0.0.0/0, ::/0"),
                false,
                false,
                &None,
                &split,
            )
            .expect("apply split mode");
        let calls = manager.runner.calls();

        // Both families get the exclude pair (main lookup + fail-closed
        // unreachable) and the full-tunnel diversion rule.
        for ipv6 in [false, true] {
            for args in [
                split_main_rule_args(ipv6, "add"),
                split_unreachable_rule_args(ipv6, "add"),
                policy_rule_args(ipv6, "add"),
            ] {
                assert!(
                    calls
                        .iter()
                        .any(|call| call.program == Program::Ip && call.args == args),
                    "missing rule add: {args:?}"
                );
            }
        }
        // No application-mode diversion rule.
        assert!(!calls
            .iter()
            .any(|call| call.args == app_rule_args(false, "add")));
        // Split mode is a full tunnel for everything else: the tunnel DNS
        // is configured through resolvectl, unlike application mode.
        assert!(calls.iter().any(|call| {
            call.program == Program::Resolvectl && call.args.contains(&"dns".into())
        }));
        // The eBPF program was armed with the split mark and the comm keys.
        let attached = bpf.attached.lock().expect("attached");
        assert_eq!(attached.len(), 1);
        assert_eq!(attached[0].1, SPLIT_FW_MARK);
        // Issue #6: the dedicated UID is passed to the attach.
        assert_eq!(attached[0].2, TEST_ALLOWED_UID);
        assert_eq!(attached[0].0.len(), 2);
        assert_eq!(&attached[0].0[0][..7], b"firefox");
        // State records the eBPF attachment and the split rule entries.
        let state = std::fs::read_to_string(directory.path().join("state.json")).expect("state");
        assert!(state.contains("\"ebpf\":true"));
        assert!(state.contains("\"split\":true"));

        // Disconnect detaches the program and deletes every rule of the
        // session, both exclude rules included.
        manager.remove().expect("remove");
        assert!(*bpf.detaches.lock().expect("detaches") >= 1);
        let calls = manager.runner.calls();
        for ipv6 in [false, true] {
            for args in [
                split_main_rule_args(ipv6, "del"),
                split_unreachable_rule_args(ipv6, "del"),
                policy_rule_args(ipv6, "del"),
            ] {
                assert!(
                    calls
                        .iter()
                        .any(|call| call.program == Program::Ip && call.args == args),
                    "missing rule del: {args:?}"
                );
            }
        }
    }

    #[test]
    fn split_mode_refuses_kill_switch_apps_and_bad_lists_before_any_call() {
        let (_directory, manager, bpf) = manager_with_bpf(FakeRunner::default());
        let profile = valid_profile("0.0.0.0/0");
        let split = Some(vec!["firefox".to_string()]);
        let apps = Some(vec!["chromium".to_string()]);
        // --split with --kill-switch: the Network Lock would block the
        // direct traffic of excluded applications.
        assert!(manager
            .apply_with_options(&profile, true, false, &None, &split)
            .is_err());
        // --split with --apps: mutually exclusive.
        assert!(manager
            .apply_with_options(&profile, false, false, &apps, &split)
            .is_err());
        let empty = Some(vec![]);
        assert!(manager
            .apply_with_options(&profile, false, false, &None, &empty)
            .is_err());
        let invalid = Some(vec!["fire fox".to_string()]);
        assert!(manager
            .apply_with_options(&profile, false, false, &None, &invalid)
            .is_err());
        let too_many = Some(
            (0..MAX_APPS + 1)
                .map(|i| format!("app{i}"))
                .collect::<Vec<_>>(),
        );
        assert!(manager
            .apply_with_options(&profile, false, false, &None, &too_many)
            .is_err());
        // Refusals happen before preflight: no system call, no bpf attach.
        assert!(manager.runner.calls().is_empty());
        assert!(bpf.attached.lock().expect("attached").is_empty());

        // --keep-lan remains allowed in split mode (the LAN stays outside
        // the tunnel for the tunneled traffic too).
        let (_directory, manager, _bpf) = manager_with_bpf(FakeRunner::default());
        manager
            .apply_with_options(&profile, false, true, &None, &split)
            .expect("split + keep-lan is allowed");
    }

    #[test]
    fn split_mode_attach_failure_rolls_back_without_detaching() {
        let (directory, manager, bpf) = manager_with_bpf(FakeRunner::default());
        *bpf.fail_attach.lock().expect("fail_attach") = true;
        let split = Some(vec!["firefox".to_string()]);
        let error = manager
            .apply_with_options(&valid_profile("0.0.0.0/0"), false, false, &None, &split)
            .expect_err("an attach failure must abort the apply");
        let message = error.to_string();
        assert!(
            !message.contains("incomplete rollback"),
            "rollback should have been complete: {message}"
        );
        assert_eq!(*bpf.detaches.lock().expect("detaches"), 0);
        // Both exclude rules and the diversion rule are rolled back.
        let calls = manager.runner.calls();
        for args in [
            split_main_rule_args(false, "del"),
            split_unreachable_rule_args(false, "del"),
            policy_rule_args(false, "del"),
        ] {
            assert!(
                calls
                    .iter()
                    .any(|call| call.program == Program::Ip && call.args == args),
                "missing rollback rule del: {args:?}"
            );
        }
        assert!(!directory.path().join("state.json").exists());
    }

    #[test]
    fn split_mode_dns_redirect_guards_the_excluded_mark() {
        // Uplink-mode resolv.conf: the dns_nat redirect exists in split
        // mode (tunneled applications still resolve through the tunnel)
        // but never catches the marked sockets of excluded applications.
        let (directory, split_manager, _bpf) = manager_with_bpf(FakeRunner::default());
        let resolv = directory.path().join("resolv.conf");
        std::fs::write(&resolv, "nameserver 10.0.2.3\nnameserver fec0::3\n").expect("resolv.conf");
        let split_manager = split_manager.with_resolv_conf(resolv);
        let split = Some(vec!["firefox".to_string()]);

        split_manager
            .apply_with_options(&dual_stack_dns_profile(), false, false, &None, &split)
            .expect("apply split mode");
        let input = nft_input(&split_manager);
        assert!(
            input.contains("ip daddr 10.0.2.3 meta mark != 0xca6e udp dport 53 dnat to 10.66.66.1")
        );
        assert!(
            input.contains("ip6 daddr fec0::3 meta mark != 0xca6e udp dport 53 dnat to fd00::1")
        );

        // Full-tunnel mode with the same fixture keeps the unguarded
        // redirect (no marked sockets exist there).
        let (directory, full_manager) = manager(FakeRunner::default());
        let resolv = directory.path().join("resolv.conf");
        std::fs::write(&resolv, "nameserver 10.0.2.3\n").expect("resolv.conf");
        let full_manager = full_manager.with_resolv_conf(resolv);
        full_manager
            .apply(&dual_stack_dns_profile(), false)
            .expect("apply full tunnel");
        let input = nft_input(&full_manager);
        assert!(input.contains("ip daddr 10.0.2.3 udp dport 53 dnat to 10.66.66.1"));
        assert!(!input.contains("meta mark !="));
    }

    #[test]
    fn legacy_state_without_split_field_still_deserializes() {
        // A state journaled by 0.4.x (no "split" key on rules) must still
        // be readable after an upgrade so disconnect can reconcile it.
        let legacy = br#"{
            "interface_created": true,
            "firewall": false,
            "dns": true,
            "ebpf": true,
            "routes": [],
            "rules": [
                {"ipv6": false, "app_mark": true},
                {"ipv6": true, "app_mark": false}
            ],
            "degraded": false
        }"#;
        let state: ActiveState = serde_json::from_slice(legacy).expect("legacy state");
        assert!(state.ebpf);
        assert_eq!(state.rules.len(), 2);
        assert!(state.rules[0].app_mark);
        assert!(!state.rules[0].split);
        assert!(!state.rules[1].app_mark);
        assert!(!state.rules[1].split);
        // Round-trip keeps the new field explicit.
        let serialized = serde_json::to_string(&state).expect("serialize");
        assert!(serialized.contains("\"split\":false"));
    }

    #[test]
    fn parse_resolv_conf_skips_loopback_comments_and_invalid_lines() {
        let content = "\
# comment
nameserver 127.0.0.53
; another comment
nameserver 10.0.2.3
nameserver 10.0.2.3
nameserver ::1
nameserver 0.0.0.0
nameserver 224.0.0.1
nameserver not-an-ip
search example.com
nameserver 2001:db8::53 # inline comment
";
        let servers = parse_resolv_conf(content);
        assert_eq!(
            servers,
            vec![
                "10.0.2.3".parse::<IpAddr>().expect("ip"),
                "2001:db8::53".parse::<IpAddr>().expect("ip"),
            ]
        );
    }

    #[test]
    fn parse_resolv_conf_caps_the_server_list() {
        let content = (0..20)
            .map(|i| format!("nameserver 10.0.0.{i}\n"))
            .collect::<String>();
        assert_eq!(parse_resolv_conf(&content).len(), MAX_DNS_SERVERS);
    }

    #[test]
    fn parse_route_get_extracts_device_and_gateway() {
        assert_eq!(
            parse_route_get("10.0.2.3 dev ens6 src 10.0.2.15 uid 1000\n"),
            Some(("ens6".to_string(), None))
        );
        assert_eq!(
            parse_route_get("10.9.9.9 via 10.0.2.2 dev ens6 src 10.0.2.15 uid 1000\n"),
            Some(("ens6".to_string(), Some("10.0.2.2".to_string())))
        );
        assert_eq!(
            parse_route_get("2001:db8::53 via fe80::1 dev ens6 src 2001:db8::5 uid 1000\n"),
            Some(("ens6".to_string(), Some("fe80::1".to_string())))
        );
        // Non-unicast, malformed or device-less results are rejected.
        assert_eq!(
            parse_route_get("local 127.0.0.53 dev lo src 127.0.0.1 uid 0\n"),
            None
        );
        assert_eq!(parse_route_get("blackhole 10.0.0.0/8\n"), None);
        assert_eq!(parse_route_get("unreachable 10.0.0.0/8\n"), None);
        assert_eq!(parse_route_get(""), None);
        assert_eq!(parse_route_get("10.0.2.3 dev en$s6 src 10.0.2.15\n"), None);
        assert_eq!(parse_route_get("10.0.2.3\n"), None);
    }

    #[test]
    fn app_mode_pins_uplink_dns_servers_outside_the_tunnel() {
        let (directory, manager, _bpf) = manager_with_bpf(FakeRunner::default());
        let resolv = directory.path().join("resolv.conf");
        std::fs::write(
            &resolv,
            "# comment\nnameserver 127.0.0.53\nnameserver 10.0.2.3\nnameserver 10.0.2.3\nnameserver not-an-ip\n",
        )
        .expect("resolv.conf");
        let manager = manager.with_resolv_conf(resolv);
        *manager.runner.route_get_output.lock().expect("route_get") =
            b"10.0.2.3 dev ens6 src 10.0.2.15 uid 1000\n".to_vec();
        let apps = Some(vec!["firefox".to_string()]);
        manager
            .apply_with_options(&valid_profile("0.0.0.0/0"), false, false, &apps, &None)
            .expect("apply app mode");
        let calls = manager.runner.calls();
        // The uplink server is pinned as a /32 host route via its physical
        // device in the dedicated table.
        assert!(calls.iter().any(|call| {
            call.program == Program::Ip
                && call.args.contains(&"route".into())
                && call.args.contains(&"add".into())
                && call.args.contains(&"10.0.2.3/32".into())
                && call.args.contains(&"ens6".into())
                && call.args.contains(&ROUTE_TABLE.to_string())
        }));
        // The loopback stub is not pinned: the local table already wins.
        assert!(!calls
            .iter()
            .any(|call| call.args.contains(&"127.0.0.53/32".into())));
        // The pin is journaled for cleanup.
        let state = std::fs::read_to_string(directory.path().join("state.json")).expect("state");
        assert!(state.contains("10.0.2.3/32"));
        // Disconnect removes the pin.
        manager.remove().expect("remove");
        let calls = manager.runner.calls();
        assert!(calls.iter().any(|call| {
            call.args.contains(&"route".into())
                && call.args.contains(&"del".into())
                && call.args.contains(&"10.0.2.3/32".into())
                && call.args.contains(&"ens6".into())
        }));
    }

    #[test]
    fn app_mode_pins_dns_server_behind_a_gateway_with_via() {
        let (directory, manager, _bpf) = manager_with_bpf(FakeRunner::default());
        let resolv = directory.path().join("resolv.conf");
        std::fs::write(&resolv, "nameserver 10.9.9.9\n").expect("resolv.conf");
        let manager = manager.with_resolv_conf(resolv);
        *manager.runner.route_get_output.lock().expect("route_get") =
            b"10.9.9.9 via 10.0.2.2 dev ens6 src 10.0.2.15 uid 1000\n".to_vec();
        let apps = Some(vec!["firefox".to_string()]);
        manager
            .apply_with_options(&valid_profile("0.0.0.0/0"), false, false, &apps, &None)
            .expect("apply app mode");
        let calls = manager.runner.calls();
        let pin = calls
            .iter()
            .find(|call| {
                call.args.contains(&"route".into())
                    && call.args.contains(&"add".into())
                    && call.args.contains(&"10.9.9.9/32".into())
            })
            .expect("pin route add");
        // The gateway is preserved in both the add and the delete commands.
        let via_index = pin.args.iter().position(|arg| arg == "via").expect("via");
        assert_eq!(pin.args[via_index + 1], "10.0.2.2");
        manager.remove().expect("remove");
        let calls = manager.runner.calls();
        let del = calls
            .iter()
            .find(|call| {
                call.args.contains(&"route".into())
                    && call.args.contains(&"del".into())
                    && call.args.contains(&"10.9.9.9/32".into())
            })
            .expect("pin route del");
        let via_index = del.args.iter().position(|arg| arg == "via").expect("via");
        assert_eq!(del.args[via_index + 1], "10.0.2.2");
    }

    /// Profile with both IPv4 and IPv6 tunnel DNS servers.
    fn dual_stack_dns_profile() -> WireGuardProfile {
        let input = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.66.66.2/32\nDNS = 10.66.66.1, fd00::1\nMTU = 1420\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 192.0.2.10:51820\n",
            BASE64.encode([1_u8; 32]),
            BASE64.encode([2_u8; 32])
        );
        profile::parse(&input).expect("valid profile")
    }

    fn nft_input(manager: &WireGuardManager<FakeRunner>) -> String {
        let calls = manager.runner.calls();
        let nft = calls
            .iter()
            .find(|call| call.program == Program::Nft && call.args == strings(&["-f", "-"]))
            .expect("nft transaction");
        String::from_utf8(nft.input.clone().expect("input")).expect("UTF-8")
    }

    #[test]
    fn full_tunnel_redirects_uplink_dns_queries_to_tunnel_dns() {
        let (directory, manager) = manager(FakeRunner::default());
        let resolv = directory.path().join("resolv.conf");
        std::fs::write(&resolv, "nameserver 10.0.2.3\nnameserver fec0::3\n").expect("resolv.conf");
        let manager = manager.with_resolv_conf(resolv);

        manager
            .apply(&dual_stack_dns_profile(), false)
            .expect("apply");
        let input = nft_input(&manager);
        // NAT chain redirecting both families, udp and tcp, to the tunnel
        // DNS servers of the matching family.
        assert!(input.contains("type nat hook output priority -100"));
        assert!(input.contains("ip daddr 10.0.2.3 udp dport 53 dnat to 10.66.66.1"));
        assert!(input.contains("ip daddr 10.0.2.3 tcp dport 53 dnat to 10.66.66.1"));
        assert!(input.contains("ip6 daddr fec0::3 udp dport 53 dnat to fd00::1"));
        assert!(input.contains("ip6 daddr fec0::3 tcp dport 53 dnat to fd00::1"));
        // No kill-switch: no filter chain.
        assert!(!input.contains("policy drop"));
        // The table is journaled for cleanup.
        let state = std::fs::read_to_string(directory.path().join("state.json")).expect("state");
        assert!(state.contains("\"firewall\":true"));
        // Disconnect deletes the table.
        manager.remove().expect("remove");
        let calls = manager.runner.calls();
        assert!(calls.iter().any(|call| {
            call.program == Program::Nft
                && call.args == strings(&["delete", "table", "inet", NFT_TABLE])
        }));
    }

    #[test]
    fn full_tunnel_with_stub_resolv_conf_creates_no_table() {
        // The default manager fixture is a loopback stub: nothing to
        // redirect, and no kill-switch, so no nftables table at all.
        let (_directory, manager) = manager(FakeRunner::default());
        manager
            .apply(&valid_profile("0.0.0.0/0, ::/0"), false)
            .expect("apply");
        let calls = manager.runner.calls();
        assert!(!calls.iter().any(|call| call.program == Program::Nft));
    }

    #[test]
    fn kill_switch_with_uplink_dns_has_both_chains() {
        let (directory, manager) = manager(FakeRunner::default());
        let resolv = directory.path().join("resolv.conf");
        std::fs::write(&resolv, "nameserver 10.0.2.3\n").expect("resolv.conf");
        let manager = manager.with_resolv_conf(resolv);

        manager
            .apply(&valid_profile("0.0.0.0/0, ::/0"), true)
            .expect("apply");
        let input = nft_input(&manager);
        assert!(input.contains("policy drop"));
        assert!(input.contains("ip daddr 10.0.2.3 udp dport 53 dnat to 10.66.66.1"));
    }

    #[test]
    fn full_tunnel_skips_uplink_family_without_tunnel_dns() {
        // valid_profile has only an IPv4 tunnel DNS server: the IPv6 uplink
        // resolver must not be redirected to a wrong-family address.
        let (directory, manager) = manager(FakeRunner::default());
        let resolv = directory.path().join("resolv.conf");
        std::fs::write(&resolv, "nameserver 10.0.2.3\nnameserver fec0::3\n").expect("resolv.conf");
        let manager = manager.with_resolv_conf(resolv);

        manager
            .apply(&valid_profile("0.0.0.0/0, ::/0"), false)
            .expect("apply");
        let input = nft_input(&manager);
        assert!(input.contains("ip daddr 10.0.2.3 udp dport 53 dnat to 10.66.66.1"));
        assert!(!input.contains("fec0::3"));
    }

    #[test]
    fn app_mode_creates_no_dns_redirect() {
        let (directory, manager, _bpf) = manager_with_bpf(FakeRunner::default());
        let resolv = directory.path().join("resolv.conf");
        std::fs::write(&resolv, "nameserver 10.0.2.3\n").expect("resolv.conf");
        let manager = manager.with_resolv_conf(resolv);
        *manager.runner.route_get_output.lock().expect("route_get") =
            b"10.0.2.3 dev ens6 src 10.0.2.15 uid 1000\n".to_vec();
        let apps = Some(vec!["firefox".to_string()]);

        manager
            .apply_with_options(&valid_profile("0.0.0.0/0"), false, false, &apps, &None)
            .expect("apply app mode");
        // Application mode keeps DNS on the direct connection: no nftables
        // table, no redirect.
        let calls = manager.runner.calls();
        assert!(!calls.iter().any(|call| call.program == Program::Nft));
    }

    #[test]
    fn resolv_conf_owner_trust_accepts_root_and_effective_uid() {
        assert!(resolv_conf_owner_trusted(0));
        assert!(resolv_conf_owner_trusted(current_uid()));
    }

    #[test]
    fn resolv_conf_owner_trust_refuses_other_accounts() {
        // nobody (65534) is a system account but not the resolver service:
        // it must never be trusted to pin DNS servers. An uid without any
        // account is refused as well (fail closed).
        assert!(!resolv_conf_owner_trusted(65534));
        assert!(!resolv_conf_owner_trusted(60001));
    }

    #[test]
    fn resolv_conf_owner_trust_accepts_the_resolver_service_account() {
        // systemd-resolve(d) legitimately owns the resolved configuration
        // files on systemd-resolved systems; when the test system has no
        // such account the lookup fails closed and there is nothing to assert.
        let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        let uid = passwd.lines().find_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            fields.next()?;
            let uid: u32 = fields.next()?.parse().ok()?;
            (name == "systemd-resolve" || name == "systemd-resolved").then_some(uid)
        });
        let Some(uid) = uid else { return };
        assert!(resolv_conf_owner_trusted(uid));
        let name = owner_account_name(uid).expect("account name");
        assert!(name == "systemd-resolve" || name == "systemd-resolved");
    }

    #[test]
    fn discover_dns_servers_enforces_owner_trust() {
        // chown requires root; skip when the tests run unprivileged (the
        // pure uid-trust tests above still cover the rule there).
        if current_uid() != 0 {
            return;
        }
        let (directory, manager) = manager(FakeRunner::default());
        let resolv = directory.path().join("resolv.conf");
        std::fs::write(&resolv, "nameserver 10.0.2.3\n").expect("resolv.conf");
        let manager = manager.with_resolv_conf(resolv.clone());
        let chown = |uid: u32| {
            use std::os::unix::ffi::OsStrExt as _;
            let path = std::ffi::CString::new(resolv.as_os_str().as_bytes()).expect("path");
            // SAFETY: path is a valid NUL-terminated string; chown does not
            // retain the pointer.
            let rc = unsafe { libc::chown(path.as_ptr(), uid, u32::MAX) };
            assert_eq!(rc, 0, "chown failed");
        };
        // Owned by an untrusted account: no server is discovered.
        chown(65534);
        assert!(manager.discover_dns_servers().is_empty());
        // Owned by root: discovered.
        chown(0);
        assert_eq!(
            manager.discover_dns_servers(),
            vec![IpAddr::from([10, 0, 2, 3])]
        );
        // Owned by the resolver service account when present: discovered.
        let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        if let Some(uid) = passwd.lines().find_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            fields.next()?;
            let uid: u32 = fields.next()?.parse().ok()?;
            (name == "systemd-resolve" || name == "systemd-resolved").then_some(uid)
        }) {
            chown(uid);
            assert_eq!(
                manager.discover_dns_servers(),
                vec![IpAddr::from([10, 0, 2, 3])]
            );
        }
    }
}
