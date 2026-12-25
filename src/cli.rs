//! CLI definition shared by the binary, the completion generator and the
//! integration tests.

use std::path::PathBuf;

use clap::{value_parser, Arg, ArgAction, Command};
use ipnet::IpNet;

use crate::tr;

/// Clap value parser for split-tunnel prefix lists (comma-separated CIDRs
/// or plain IPs). Delegates to the shared parser so the CLI and the root
/// helper enforce the same canonicalization and cap.
fn parse_split_prefixes(value: &str) -> Result<Vec<IpNet>, String> {
    crate::profile::parse_prefix_list(value).map_err(|error| error.to_string())
}

/// Builds the whole CLI. All user-facing strings are English source strings
/// translated at runtime through the i18n catalog; using a single builder for
/// parsing, `--help` and completion generation keeps them consistent.
pub fn build_cli() -> Command {
    Command::new("eddie-rs")
        .version(env!("CARGO_PKG_VERSION"))
        .about(
            tr!("WireGuard client for Linux, focused on AirVPN, with a separate privileged helper")
                .into_owned(),
        )
        .subcommand_required(true)
        .arg_required_else_help(true)
        .arg(
            Arg::new("socket")
                .long("socket")
                .global(true)
                .default_value("/run/eddie-rs/helper.sock")
                .value_parser(value_parser!(PathBuf))
                .help(tr!("Unix socket of the root helper").into_owned()),
        )
        .arg(
            Arg::new("config")
                .long("config")
                .global(true)
                .value_parser(value_parser!(PathBuf))
                .help(
                    tr!("AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)")
                        .into_owned(),
                ),
        )
        .arg(
            Arg::new("verbose")
                .short('v')
                .long("verbose")
                .global(true)
                .action(ArgAction::Count)
                .help(tr!("Logging verbosity (-v: info, -vv: debug, -vvv: trace)").into_owned()),
        )
        .arg(
            Arg::new("log-file")
                .long("log-file")
                .global(true)
                .value_parser(value_parser!(PathBuf))
                .help(tr!("Write debug logs to this file (mode 0600)").into_owned()),
        )
        .subcommand(
            Command::new("init")
                .about(tr!("Configure AirVPN credentials (hidden prompt) then authenticate").into_owned())
                .arg(
                    Arg::new("login")
                        .long("login")
                        .help(tr!("AirVPN login (otherwise asked interactively)").into_owned()),
                )
                .arg(
                    Arg::new("password-stdin")
                        .long("password-stdin")
                        .action(ArgAction::SetTrue)
                        .help(tr!("Read the password from stdin instead of the terminal (scripts)").into_owned()),
                )
                .arg(
                    Arg::new("force")
                        .long("force")
                        .action(ArgAction::SetTrue)
                        .help(tr!("Replace an existing credentials file").into_owned()),
                )
                .arg(
                    Arg::new("no-login")
                        .long("no-login")
                        .action(ArgAction::SetTrue)
                        .help(tr!("Do not log in after writing the credentials").into_owned()),
                ),
        )
        .subcommand(
            Command::new("login").about(
                tr!("Authenticate with AirVPN and cache the manifest and keys").into_owned(),
            ),
        )
        .subcommand(
            Command::new("servers")
                .about(tr!("List AirVPN servers in a table, with filters").into_owned())
                .arg(
                    Arg::new("country")
                        .long("country")
                        .help(tr!("Filter on country code (e.g. de, nl, ch)").into_owned()),
                )
                .arg(
                    Arg::new("search")
                        .long("search")
                        .help(tr!("Filter on name or city (substring, case-insensitive)").into_owned()),
                )
                .arg(
                    Arg::new("limit")
                        .long("limit")
                        .value_parser(value_parser!(usize))
                        .help(tr!("Maximum number of servers displayed").into_owned()),
                )
                .arg(
                    Arg::new("refresh")
                        .long("refresh")
                        .action(ArgAction::SetTrue)
                        .help(tr!("Reload the manifest from AirVPN (display only, not persisted)").into_owned()),
                ),
        )
        .subcommand(
            Command::new("connect")
                .about(
                    tr!("Establish the tunnel through the root helper: fastest server, given server or local profile")
                        .into_owned(),
                )
                .arg(
                    Arg::new("target")
                        .help(
                            tr!("Server name, or 2-letter country code (e.g. ch) for the fastest server in that country; omit for the fastest overall")
                                .into_owned(),
                        )
                        .conflicts_with("profile"),
                )
                .arg(
                    Arg::new("profile")
                        .short('p')
                        .long("profile")
                        .value_parser(value_parser!(PathBuf))
                        .help(tr!("Local WireGuard .conf profile instead of an AirVPN server").into_owned()),
                )
                .arg(
                    Arg::new("key")
                        .long("key")
                        .help(tr!("AirVPN key name (default: configured key or single key)").into_owned()),
                )
                .arg(
                    Arg::new("port")
                        .long("port")
                        .value_parser(value_parser!(u16))
                        .help(tr!("WireGuard UDP port (default: first mode of the manifest)").into_owned()),
                )
                .arg(
                    Arg::new("keep-lan")
                        .long("keep-lan")
                        .action(ArgAction::SetTrue)
                        .help(tr!("Keep directly connected LAN subnets outside the tunnel (discovered by the root helper)").into_owned()),
                )
                .arg(
                    Arg::new("kill-switch")
                        .long("kill-switch")
                        .action(ArgAction::SetTrue)
                        .help(tr!("Enable the nftables Network Lock (block any traffic outside the tunnel)").into_owned()),
                )
                .arg(
                    Arg::new("only")
                        .long("only")
                        .value_name("PREFIXES")
                        .value_parser(clap::builder::ValueParser::new(parse_split_prefixes))
                        .help(tr!("Split tunnel: route only these prefixes (comma-separated CIDRs or IPs) through the VPN; all other traffic including DNS stays on the direct connection").into_owned())
                        .conflicts_with("except")
                        .conflicts_with("kill-switch")
                        .conflicts_with("keep-lan"),
                )
                .arg(
                    Arg::new("except")
                        .long("except")
                        .value_name("PREFIXES")
                        .value_parser(clap::builder::ValueParser::new(parse_split_prefixes))
                        .help(tr!("Split tunnel: route everything through the VPN except these prefixes (comma-separated CIDRs or IPs), which stay on the direct connection").into_owned())
                        .conflicts_with("only"),
                ),
        )
        .subcommand(
            Command::new("disconnect")
                .about(tr!("Remove the tunnel and restore DNS, routes and firewall").into_owned()),
        )
        .subcommand(
            Command::new("status")
                .about(tr!("Show the tunnel state without revealing keys").into_owned()),
        )
        .subcommand(
            Command::new("validate")
                .about(tr!("Validate a local WireGuard .conf profile without connecting").into_owned())
                .arg(
                    Arg::new("profile")
                        .short('p')
                        .long("profile")
                        .required(true)
                        .value_parser(value_parser!(PathBuf)),
                ),
        )
        .subcommand(
            Command::new("profiles")
                .about(tr!("List AirVPN WireGuard keys and manage the default key").into_owned())
                .subcommand(
                    Command::new("default")
                        .about(tr!("Set the default WireGuard key used by 'eddie-rs connect'").into_owned())
                        .arg(
                            Arg::new("name")
                                .help(tr!("Key name, as shown by 'eddie-rs profiles'").into_owned())
                                .required_unless_present("clear")
                                .conflicts_with("clear"),
                        )
                        .arg(
                            Arg::new("clear")
                                .long("clear")
                                .action(ArgAction::SetTrue)
                                .help(tr!("Remove the default key").into_owned()),
                        ),
                ),
        )
        .subcommand(
            Command::new("account")
                .about(tr!("Show AirVPN account information (read-only)").into_owned()),
        )
}
