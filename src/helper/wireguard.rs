use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::helper::system::{current_uid, CommandOutput, CommandRunner, MemoryFile, Program};
use crate::ipc::SplitConfig;
use crate::profile::{
    WireGuardProfile, EXCLUDE_RULE_PRIORITY, MAX_SPLIT_PREFIXES, ROUTE_TABLE, RULE_PRIORITY,
};
use crate::INTERFACE_NAME;
use crate::{tr, trf};

const NFT_TABLE: &str = "eddie_rs";
const NFT_CHAIN: &str = "output";
const MAX_STATE_BYTES: u64 = 64 * 1024;
const HANDSHAKE_TIMEOUT_SECS: u64 = 200;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ActiveState {
    interface_created: bool,
    firewall: bool,
    dns: bool,
    routes: Vec<RouteState>,
    rules: Vec<RuleState>,
    degraded: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RouteState {
    network: IpNet,
    #[serde(default = "tunnel_device")]
    dev: String,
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

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RuleState {
    ipv6: bool,
    /// `None` for the diversion rule (lookup the dedicated route table),
    /// `Some(prefix)` for a split-tunnel exclusion rule (`to <prefix>
    /// lookup main`) so cleanup can reconstruct the exact delete command.
    #[serde(default)]
    exclude_prefix: Option<IpNet>,
}

/// Split-tunnel intent re-validated by the root helper. The client only
/// states an intent; every prefix is canonicalized, deduplicated, capped
/// and checked against mode invariants here, before any system change.
#[derive(Clone, Debug)]
enum ValidatedSplit {
    Full,
    Include(Vec<IpNet>),
    Exclude(Vec<IpNet>),
}

impl ValidatedSplit {
    fn new(split: &SplitConfig, kill_switch: bool, keep_lan: bool) -> Result<Self> {
        match split {
            SplitConfig::Full => Ok(Self::Full),
            SplitConfig::Include { prefixes } => {
                if kill_switch {
                    return Err(Error::Helper(
                        tr!("--only cannot be combined with --kill-switch: the Network Lock would block the direct traffic that split tunneling requires").into_owned(),
                    ));
                }
                if keep_lan {
                    return Err(Error::Helper(
                        tr!("--only cannot be combined with --keep-lan: directly connected subnets are already outside the tunnel unless explicitly included").into_owned(),
                    ));
                }
                let prefixes = normalize_split_prefixes(prefixes)?;
                if prefixes.is_empty() {
                    return Err(Error::Helper(
                        tr!("the split-tunnel inclusion list is empty").into_owned(),
                    ));
                }
                refuse_default_route(&prefixes)?;
                Ok(Self::Include(prefixes))
            }
            SplitConfig::Exclude { prefixes } => {
                let prefixes = normalize_split_prefixes(prefixes)?;
                if prefixes.is_empty() {
                    return Err(Error::Helper(
                        tr!("the split-tunnel exclusion list is empty").into_owned(),
                    ));
                }
                refuse_default_route(&prefixes)?;
                Ok(Self::Exclude(prefixes))
            }
        }
    }

    /// The AllowedIPs actually configured on the interface and routed
    /// through the tunnel.
    fn effective_allowed_ips<'a>(&'a self, profile_allowed: &'a [IpNet]) -> &'a [IpNet] {
        match self {
            Self::Full | Self::Exclude(_) => profile_allowed,
            Self::Include(prefixes) => prefixes,
        }
    }

    fn exclude_prefixes(&self) -> &[IpNet] {
        match self {
            Self::Exclude(prefixes) => prefixes,
            _ => &[],
        }
    }

    /// In inclusion mode DNS is deliberately left on the direct connection:
    /// capturing all queries into the tunnel would contradict the split.
    fn configures_dns(&self) -> bool {
        !matches!(self, Self::Include(_))
    }
}

/// Canonicalizes (host bits truncated), deduplicates and caps a
/// client-supplied prefix list. Only canonical `IpNet` values are ever
/// rendered into routes, rules or nftables statements.
fn normalize_split_prefixes(prefixes: &[IpNet]) -> Result<Vec<IpNet>> {
    if prefixes.len() > MAX_SPLIT_PREFIXES {
        return Err(Error::Helper(trf!(
            "too many split-tunnel prefixes ({0} > {1})",
            prefixes.len(),
            MAX_SPLIT_PREFIXES
        )));
    }
    let mut networks: Vec<IpNet> = Vec::new();
    for prefix in prefixes {
        let canonical = prefix.trunc();
        if !networks.contains(&canonical) {
            networks.push(canonical);
        }
    }
    Ok(networks)
}

/// Excluding (or including) the default route would respectively bypass the
/// tunnel entirely or silently disable the DNS protection of a full tunnel;
/// both are refused with an explicit error.
fn refuse_default_route(prefixes: &[IpNet]) -> Result<()> {
    for prefix in prefixes {
        let is_default = match prefix {
            IpNet::V4(network) => network.prefix_len() == 0,
            IpNet::V6(network) => network.prefix_len() == 0,
        };
        if is_default {
            return Err(Error::Helper(trf!(
                "refusing the default route {0} in a split-tunnel list: use a plain connect for a full tunnel",
                prefix
            )));
        }
    }
    Ok(())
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
}

impl<R: CommandRunner> WireGuardManager<R> {
    pub fn new(runner: R, state_path: PathBuf) -> Result<Self> {
        Ok(Self { runner, state_path })
    }

    pub fn apply(&self, profile: &WireGuardProfile, kill_switch: bool) -> Result<String> {
        self.apply_with_options(profile, kill_switch, false, &SplitConfig::Full)
    }

    pub fn apply_with_options(
        &self,
        profile: &WireGuardProfile,
        kill_switch: bool,
        keep_lan: bool,
        split: &SplitConfig,
    ) -> Result<String> {
        profile.validate()?;
        let split = ValidatedSplit::new(split, kill_switch, keep_lan)?;
        if self.read_state()?.is_some() {
            return Err(Error::Helper(
                tr!("a tunnel is already registered; disconnect is required before any new application")
                    .into_owned(),
            ));
        }
        self.preflight(kill_switch)?;

        let mut state = ActiveState::default();
        self.write_state(Some(&state))?;
        let result = self
            .apply_inner(profile, kill_switch, keep_lan, &split, &mut state)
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
        split: &ValidatedSplit,
        state: &mut ActiveState,
    ) -> Result<()> {
        // Discovered by the root helper before any firewall or route change.
        let lan_routes = if keep_lan {
            self.connected_lan_routes()?
        } else {
            Vec::new()
        };
        if kill_switch {
            state.firewall = true;
            self.write_state(Some(state))?;
            self.configure_firewall(profile, &lan_routes, split.exclude_prefixes())?;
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

        let allowed_ips = split.effective_allowed_ips(&profile.peer.allowed_ips);
        let config = Zeroizing::new(profile.to_wg_config_for(allowed_ips));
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
        self.configure_routes(allowed_ips, &lan_routes, state)?;
        if keep_lan {
            self.configure_lan_routes(&lan_routes, state)?;
        }
        // Exclusion rules are installed after the tunnel routes so that,
        // at every intermediate step, traffic fails closed towards the
        // tunnel rather than leaking to the direct connection.
        self.configure_exclude_rules(split.exclude_prefixes(), state)?;
        if split.configures_dns() {
            self.configure_dns(profile, state)?;
        }
        Ok(())
    }

    fn configure_routes(
        &self,
        allowed_ips: &[IpNet],
        lan_routes: &[LanRoute],
        state: &mut ActiveState,
    ) -> Result<()> {
        for ipv6 in [false, true] {
            let needed = allowed_ips
                .iter()
                .any(|network| network.addr().is_ipv6() == ipv6);
            if needed {
                state.rules.push(RuleState {
                    ipv6,
                    exclude_prefix: None,
                });
                self.write_state(Some(state))?;
                self.run_checked(Program::Ip, &policy_rule_args(ipv6, "add"))?;
            }
        }

        for network in allowed_ips {
            // keep-lan wins on an exact prefix match: adding both routes for
            // the same prefix in the dedicated table would conflict, and the
            // directly-connected subnet must stay outside the tunnel.
            if lan_routes.iter().any(|route| route.network == *network) {
                continue;
            }
            state.routes.push(RouteState {
                network: *network,
                dev: tunnel_device(),
            });
            self.write_state(Some(state))?;
            self.run_checked(Program::Ip, &route_args(network, INTERFACE_NAME, "add"))?;
        }
        Ok(())
    }

    /// Split-tunnel exclusion: a policy rule consulted before the diversion
    /// rule sends the excluded prefixes to the main table (direct
    /// connection). Prefixes are canonical `IpNet` values re-validated by
    /// the root helper; no device name or gateway is ever client-supplied.
    fn configure_exclude_rules(&self, prefixes: &[IpNet], state: &mut ActiveState) -> Result<()> {
        for prefix in prefixes {
            state.rules.push(RuleState {
                ipv6: prefix.addr().is_ipv6(),
                exclude_prefix: Some(*prefix),
            });
            self.write_state(Some(state))?;
            self.run_checked(Program::Ip, &exclude_rule_args(prefix, "add"))?;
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
            });
            self.write_state(Some(state))?;
            self.run_checked(Program::Ip, &route_args(&route.network, &route.dev, "add"))?;
        }
        Ok(())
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

    fn configure_firewall(
        &self,
        profile: &WireGuardProfile,
        lan_routes: &[LanRoute],
        exclude_prefixes: &[IpNet],
    ) -> Result<()> {
        let family = if profile.peer.endpoint.is_ipv4() {
            "ip"
        } else {
            "ip6"
        };
        // With keep-lan, directly-connected subnets discovered by the root
        // helper are also allowed outside the tunnel; nothing else is.
        // Split-tunnel exclusions are treated the same way: the user
        // explicitly asked for these prefixes to stay on the direct
        // connection, so the Network Lock must not block them.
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
        for prefix in exclude_prefixes {
            let family = if prefix.addr().is_ipv6() { "ip6" } else { "ip" };
            lan_rules.push_str(&format!(
                "  oifname != \"{INTERFACE_NAME}\" {family} daddr {prefix} accept\n"
            ));
        }
        let ruleset = format!(
            "table inet {NFT_TABLE} {{\n chain {NFT_CHAIN} {{\n  type filter hook output priority 0; policy drop;\n  oifname == \"lo\" accept\n  oifname == \"{INTERFACE_NAME}\" accept\n  oifname != \"{INTERFACE_NAME}\" meta mark == 0xca6c {family} daddr {} udp dport {} accept\n{lan_rules} }}\n}}\n",
            profile.peer.endpoint.ip(),
            profile.peer.endpoint.port()
        );
        self.run_checked_input(Program::Nft, &strings(&["-f", "-"]), ruleset.as_bytes())
    }

    fn preflight(&self, kill_switch: bool) -> Result<()> {
        if self.interface_exists()? {
            return Err(Error::Helper(trf!(
                "interface {0} already exists; refusing to replace an unregistered resource",
                INTERFACE_NAME
            )));
        }
        for args in [
            strings(&["rule", "show", "pref", &RULE_PRIORITY.to_string()]),
            strings(&["-6", "rule", "show", "pref", &RULE_PRIORITY.to_string()]),
            strings(&["rule", "show", "pref", &EXCLUDE_RULE_PRIORITY.to_string()]),
            strings(&[
                "-6",
                "rule",
                "show",
                "pref",
                &EXCLUDE_RULE_PRIORITY.to_string(),
            ]),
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
                route_args(&route.network, &route.dev, "del"),
                &mut first_error,
            );
        }
        for rule in state.rules.iter().rev() {
            let args = match &rule.exclude_prefix {
                Some(prefix) => exclude_rule_args(prefix, "del"),
                None => policy_rule_args(rule.ipv6, "del"),
            };
            self.cleanup_command(Program::Ip, args, &mut first_error);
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

/// Split-tunnel exclusion rule: traffic to the prefix is resolved in the
/// main table (direct connection) before the diversion rule is consulted.
fn exclude_rule_args(prefix: &IpNet, operation: &str) -> Vec<String> {
    let mut args = Vec::new();
    if prefix.addr().is_ipv6() {
        args.push("-6".into());
    }
    args.extend(strings(&[
        "rule",
        operation,
        "pref",
        &EXCLUDE_RULE_PRIORITY.to_string(),
        "to",
        &prefix.to_string(),
        "lookup",
        "main",
    ]));
    args
}

fn route_args(network: &IpNet, dev: &str, operation: &str) -> Vec<String> {
    let mut args = Vec::new();
    if network.addr().is_ipv6() {
        args.push("-6".into());
    }
    args.extend(strings(&[
        "route",
        operation,
        &network.to_string(),
        "dev",
        dev,
        "table",
        &ROUTE_TABLE.to_string(),
    ]));
    args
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
    let valid = !dev.is_empty()
        && dev.len() <= 64
        && dev
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    if !valid {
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
        let manager =
            WireGuardManager::new(runner, directory.path().join("state.json")).expect("manager");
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
            .apply_with_options(
                &valid_profile("0.0.0.0/0, ::/0"),
                false,
                true,
                &SplitConfig::Full,
            )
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
            .apply_with_options(&valid_profile("0.0.0.0/0"), true, true, &SplitConfig::Full)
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
                &SplitConfig::Full,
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

    fn route_adds(calls: &[Call]) -> Vec<&Call> {
        calls
            .iter()
            .filter(|call| {
                call.program == Program::Ip
                    && call.args.contains(&"route".into())
                    && call.args.contains(&"add".into())
            })
            .collect()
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
    fn include_mode_routes_only_listed_prefixes_and_skips_dns() {
        let (_directory, manager) = manager(FakeRunner::default());
        let split = SplitConfig::Include {
            prefixes: vec![
                "203.0.113.0/24".parse().expect("prefix"),
                "2001:db8::/32".parse().expect("prefix"),
            ],
        };
        manager
            .apply_with_options(&valid_profile("0.0.0.0/0, ::/0"), false, false, &split)
            .expect("apply include");
        let calls = manager.runner.calls();

        // Only the included prefixes are routed into the tunnel table.
        let routes = route_adds(&calls);
        assert_eq!(routes.len(), 2);
        assert!(routes.iter().all(|call| {
            call.args.contains(&INTERFACE_NAME.to_string())
                && call.args.contains(&ROUTE_TABLE.to_string())
        }));
        assert!(routes
            .iter()
            .any(|call| call.args.contains(&"203.0.113.0/24".into())));
        assert!(routes
            .iter()
            .any(|call| call.args.contains(&"2001:db8::/32".into())));
        assert!(!routes
            .iter()
            .any(|call| call.args.contains(&"0.0.0.0/0".into())));

        // One diversion rule per represented family, no exclusion rule.
        assert_eq!(rule_adds(&calls).len(), 2);
        assert!(!rule_adds(&calls)
            .iter()
            .any(|call| call.args.contains(&EXCLUDE_RULE_PRIORITY.to_string())));

        // DNS is deliberately left on the direct connection.
        assert!(!calls.iter().any(|call| call.program == Program::Resolvectl));
    }

    #[test]
    fn include_mode_ipv4_only_adds_no_ipv6_diversion() {
        let (_directory, manager) = manager(FakeRunner::default());
        let split = SplitConfig::Include {
            prefixes: vec!["203.0.113.0/24".parse().expect("prefix")],
        };
        manager
            .apply_with_options(&valid_profile("0.0.0.0/0, ::/0"), false, false, &split)
            .expect("apply include v4");
        let calls = manager.runner.calls();
        let rules = rule_adds(&calls);
        assert_eq!(rules.len(), 1);
        assert!(!rules[0].args.contains(&"-6".into()));
    }

    #[test]
    fn include_mode_refuses_kill_switch_and_keep_lan_before_any_system_call() {
        let (_directory, manager) = manager(FakeRunner::default());
        let split = SplitConfig::Include {
            prefixes: vec!["203.0.113.0/24".parse().expect("prefix")],
        };
        assert!(manager
            .apply_with_options(&valid_profile("0.0.0.0/0"), true, false, &split)
            .is_err());
        assert!(manager
            .apply_with_options(&valid_profile("0.0.0.0/0"), false, true, &split)
            .is_err());
        // The refusal happens before preflight: no system command at all.
        assert!(manager.runner.calls().is_empty());
    }

    #[test]
    fn split_refuses_default_routes_empty_lists_and_excess_prefixes() {
        let (_directory, manager) = manager(FakeRunner::default());
        let profile = valid_profile("0.0.0.0/0, ::/0");
        let default_v4 = SplitConfig::Include {
            prefixes: vec!["0.0.0.0/0".parse().expect("prefix")],
        };
        assert!(manager
            .apply_with_options(&profile, false, false, &default_v4)
            .is_err());
        let default_v6 = SplitConfig::Exclude {
            prefixes: vec!["::/0".parse().expect("prefix")],
        };
        assert!(manager
            .apply_with_options(&profile, false, false, &default_v6)
            .is_err());
        let empty = SplitConfig::Exclude { prefixes: vec![] };
        assert!(manager
            .apply_with_options(&profile, false, false, &empty)
            .is_err());
        let too_many = SplitConfig::Include {
            prefixes: (0..MAX_SPLIT_PREFIXES + 1)
                .map(|index| format!("10.{index}.0.0/16").parse().expect("prefix"))
                .collect(),
        };
        assert!(manager
            .apply_with_options(&profile, false, false, &too_many)
            .is_err());
        assert!(manager.runner.calls().is_empty());
    }

    #[test]
    fn split_prefixes_are_canonicalized_and_deduplicated_helper_side() {
        let (_directory, manager) = manager(FakeRunner::default());
        // Host bits set + duplicate of the same canonical network.
        let split = SplitConfig::Include {
            prefixes: vec![
                "10.0.0.1/24".parse().expect("prefix"),
                "10.0.0.0/24".parse().expect("prefix"),
            ],
        };
        manager
            .apply_with_options(&valid_profile("0.0.0.0/0"), false, false, &split)
            .expect("apply canonicalized");
        let calls = manager.runner.calls();
        let routes = route_adds(&calls);
        assert_eq!(routes.len(), 1);
        assert!(routes[0].args.contains(&"10.0.0.0/24".into()));
        assert!(!routes[0].args.contains(&"10.0.0.1/24".into()));
    }

    #[test]
    fn exclude_mode_adds_main_lookup_rules_and_cleans_them_up() {
        let (directory, manager) = manager(FakeRunner::default());
        let split = SplitConfig::Exclude {
            prefixes: vec![
                "198.51.100.0/24".parse().expect("prefix"),
                "2001:db8::/32".parse().expect("prefix"),
            ],
        };
        manager
            .apply_with_options(&valid_profile("0.0.0.0/0, ::/0"), false, false, &split)
            .expect("apply exclude");
        let calls = manager.runner.calls();

        // Exclusion rules at the dedicated priority, resolved in main.
        assert!(calls.iter().any(|call| {
            call.args
                == strings(&[
                    "rule",
                    "add",
                    "pref",
                    &EXCLUDE_RULE_PRIORITY.to_string(),
                    "to",
                    "198.51.100.0/24",
                    "lookup",
                    "main",
                ])
        }));
        assert!(calls.iter().any(|call| {
            call.args
                == strings(&[
                    "-6",
                    "rule",
                    "add",
                    "pref",
                    &EXCLUDE_RULE_PRIORITY.to_string(),
                    "to",
                    "2001:db8::/32",
                    "lookup",
                    "main",
                ])
        }));
        // The full-tunnel routes and the tunnel DNS are unchanged.
        assert!(route_adds(&calls)
            .iter()
            .any(|call| call.args.contains(&"0.0.0.0/0".into())));
        assert!(calls.iter().any(|call| call.program == Program::Resolvectl));

        // The state records the exclusion rules for a faithful cleanup.
        let state = std::fs::read_to_string(directory.path().join("state.json")).expect("state");
        assert!(state.contains("198.51.100.0/24"));

        manager.remove().expect("remove");
        let calls = manager.runner.calls();
        assert!(calls.iter().any(|call| {
            call.args
                == strings(&[
                    "rule",
                    "del",
                    "pref",
                    &EXCLUDE_RULE_PRIORITY.to_string(),
                    "to",
                    "198.51.100.0/24",
                    "lookup",
                    "main",
                ])
        }));
        assert!(calls.iter().any(|call| {
            call.args
                == strings(&[
                    "-6",
                    "rule",
                    "del",
                    "pref",
                    &EXCLUDE_RULE_PRIORITY.to_string(),
                    "to",
                    "2001:db8::/32",
                    "lookup",
                    "main",
                ])
        }));
    }

    #[test]
    fn exclude_mode_with_kill_switch_allows_excluded_prefixes_in_nft() {
        let (_directory, manager) = manager(FakeRunner::default());
        let split = SplitConfig::Exclude {
            prefixes: vec!["198.51.100.0/24".parse().expect("prefix")],
        };
        manager
            .apply_with_options(&valid_profile("0.0.0.0/0"), true, false, &split)
            .expect("apply exclude + kill-switch");
        let calls = manager.runner.calls();
        let firewall = calls
            .iter()
            .find(|call| call.program == Program::Nft && call.args == strings(&["-f", "-"]))
            .expect("nft transaction");
        let input = String::from_utf8(firewall.input.clone().expect("input")).expect("UTF-8");
        assert!(input.contains("policy drop"));
        assert!(input.contains("ip daddr 198.51.100.0/24 accept"));
        assert!(input.contains("udp dport 51820 accept"));
    }
}
