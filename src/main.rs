use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::ArgMatches;
use comfy_table::presets::UTF8_FULL;
use comfy_table::{Cell, Color, Table};
use zeroize::Zeroizing;

use eddie_rs::airvpn::{
    self, AirVpnClient, Cache, Config, ConnectAuthorization, ConnectOptions, Credentials,
    HttpTransport, Manifest, UserData,
};
use eddie_rs::apps::SelectionKind;
use eddie_rs::cli::build_cli;
use eddie_rs::client::Client;
use eddie_rs::error::{Error, Result};
use eddie_rs::selector::{self, Selection, SelectionReason};
use eddie_rs::{profile, tr, trf};

fn main() -> ExitCode {
    eddie_rs::i18n::init();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", trf!("Error: {0}", error));
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let matches = build_cli().get_matches();
    eddie_rs::logging::init(
        matches.get_count("verbose"),
        matches
            .get_one::<PathBuf>("log-file")
            .map(|path| path.as_path()),
    )?;
    let socket = matches
        .get_one::<PathBuf>("socket")
        .expect("default socket")
        .clone();
    let config_path = matches.get_one::<PathBuf>("config").cloned();
    let client = Client::new(socket);
    tracing::debug!(command = ?matches.subcommand_name(), "command received");
    match matches.subcommand() {
        Some(("init", args)) => command_init(
            &config_path,
            args.get_one::<String>("login").cloned(),
            args.get_flag("password-stdin"),
            args.get_flag("force"),
            args.get_flag("no-login"),
        ),
        Some(("login", _)) => command_login(&config_path),
        Some(("servers", args)) => command_servers(
            &config_path,
            args.get_one::<String>("country").cloned(),
            args.get_one::<String>("search").cloned(),
            args.get_one::<usize>("limit").copied(),
            args.get_flag("refresh"),
        ),
        Some(("connect", args)) => {
            let keep_lan = args.get_flag("keep-lan");
            let kill_switch = args.get_flag("kill-switch");
            let apps =
                load_app_selection(&config_path, args.get_flag("apps"), SelectionKind::Apps)?;
            let split =
                load_app_selection(&config_path, args.get_flag("split"), SelectionKind::Split)?;
            if let Some(path) = args.get_one::<PathBuf>("profile") {
                command_connect_profile(&client, path, keep_lan, kill_switch, apps, split)
            } else {
                command_connect(
                    &config_path,
                    &client,
                    args.get_one::<String>("target").cloned(),
                    args.get_one::<String>("key").cloned(),
                    args.get_one::<u16>("port").copied(),
                    keep_lan,
                    kill_switch,
                    apps,
                    split,
                )
            }
        }
        Some(("disconnect", _)) => {
            let message = client.remove()?;
            println!("{}", eddie_rs::i18n::tr(&message));
            Ok(())
        }
        Some(("status", _)) => command_status(&client),
        Some(("validate", args)) => {
            let path = args.get_one::<PathBuf>("profile").expect("required");
            let profile = profile::read_file(path)?;
            println!("{}", trf!("Valid profile: {0}", profile.summary()));
            Ok(())
        }
        Some(("profiles", args)) => command_profiles(&config_path, args),
        Some(("account", _)) => command_account(&config_path),
        Some(("apps", args)) => command_app_selection(&config_path, args, SelectionKind::Apps),
        Some(("split", args)) => command_app_selection(&config_path, args, SelectionKind::Split),
        _ => unreachable!("subcommand_required is set"),
    }
}

/// Loads an application selection for `connect --apps` / `connect --split`.
/// Without the flag, returns `None` (full tunnel) without touching the
/// selection file.
fn load_app_selection(
    config_path: &Option<PathBuf>,
    enabled: bool,
    kind: SelectionKind,
) -> Result<Option<Vec<String>>> {
    if !enabled {
        return Ok(None);
    }
    let config = load_config(config_path)?;
    let config_dir = config
        .credentials_file
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let path = eddie_rs::apps::selection_path(&config_dir.join("airvpn.toml"), kind);
    let selection = eddie_rs::apps::load_selection(&path, kind)?;
    if selection.is_empty() {
        return Err(Error::Config(trf!(
            "no application selected; run '{0}' to choose applications",
            kind.command()
        )));
    }
    Ok(Some(selection.into_iter().collect()))
}

fn command_init(
    config_path: &Option<PathBuf>,
    login: Option<String>,
    password_stdin: bool,
    force: bool,
    no_login: bool,
) -> Result<()> {
    let config = load_config(config_path)?;
    if std::fs::symlink_metadata(&config.credentials_file).is_ok() && !force {
        return Err(Error::Config(trf!(
            "{0} already exists; use --force to replace it",
            config.credentials_file.display()
        )));
    }
    let login = match login {
        Some(login) => login,
        None => {
            if password_stdin {
                return Err(Error::Config(
                    tr!("--login is required when --password-stdin is used").into_owned(),
                ));
            }
            print!("{}", tr!("AirVPN login: "));
            std::io::stdout().flush()?;
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            line.trim().to_string()
        }
    };
    let password = if password_stdin {
        // Zeroizing from the read itself: the raw line holds the password.
        let mut line = Zeroizing::new(String::new());
        std::io::stdin().read_line(&mut line)?;
        Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_string())
    } else {
        // Hidden prompt on the TTY: the password is never echoed nor logged.
        Zeroizing::new(rpassword::prompt_password(tr!("AirVPN password: "))?)
    };
    airvpn::write_credentials(&config.credentials_file, &login, password.as_str())?;
    println!(
        "{}",
        trf!(
            "Credentials written to {0} (mode 0600).",
            config.credentials_file.display()
        )
    );
    if !no_login {
        command_login(config_path)?;
    }
    Ok(())
}

fn default_config_path() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(dir).join("eddie-rs/airvpn.toml");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".config/eddie-rs/airvpn.toml");
    }
    PathBuf::from("airvpn.toml")
}

fn load_config(path: &Option<PathBuf>) -> Result<Config> {
    Config::load(&path.clone().unwrap_or_else(default_config_path))
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn warn_if_stale(manifest: &Manifest) {
    if manifest.is_stale(now_unix()) {
        eprintln!(
            "{}",
            tr!("Warning: the cached manifest is stale (next_update exceeded); reload with 'eddie-rs login'.")
        );
    }
}

fn load_cached_manifest(cache: &Cache) -> Result<Manifest> {
    let xml = cache.load_manifest().map_err(|error| {
        Error::Config(trf!(
            "cached manifest unreadable ({0}); run 'eddie-rs login' first",
            error
        ))
    })?;
    airvpn::parse_manifest(&xml)
}

fn load_cached_user(cache: &Cache) -> Result<UserData> {
    let xml = cache.load_user().map_err(|error| {
        Error::Config(trf!(
            "cached user keys unreadable ({0}); run 'eddie-rs login' first",
            error
        ))
    })?;
    airvpn::parse_user(&xml)
}

/// Fetches the manifest without saving anything: the caller decides the write
/// order so that two cache generations are never mixed.
fn fetch_manifest(
    client: &AirVpnClient<HttpTransport>,
    config: &Config,
    cache: &Cache,
    credentials: &Credentials,
) -> Result<(Zeroizing<String>, Manifest)> {
    let last_ts = cache
        .load_manifest()
        .ok()
        .and_then(|xml| airvpn::parse_manifest(&xml).ok())
        .map(|manifest| manifest.time)
        .unwrap_or(0);
    let xml = client.refresh_manifest(credentials, last_ts)?;
    let manifest = airvpn::parse_manifest(&xml)?;
    manifest.check_rsa_rotation(
        config.expected_rsa_modulus_b64(),
        config.expected_rsa_exponent_b64(),
    )?;
    Ok((xml, manifest))
}

fn command_login(config_path: &Option<PathBuf>) -> Result<()> {
    let config = load_config(config_path)?;
    let cache = Cache::new(&config.cache_dir);
    let credentials = airvpn::read_credentials(&config.credentials_file)?;
    let client = AirVpnClient::new(HttpTransport::default(), config.clone())?;
    // Both answers are obtained before any write: a failed login must not
    // leave a fresh manifest next to an older user node.
    let (manifest_xml, manifest) = fetch_manifest(&client, &config, &cache, &credentials)?;
    let user_xml = client.login(&credentials)?;
    let user = airvpn::parse_user(&user_xml)?;
    if user.login != credentials.login.as_str() {
        return Err(Error::AirVpn(
            tr!("the login returned by AirVPN does not match the configured credentials")
                .into_owned(),
        ));
    }
    // The user node is written first, the manifest last.
    cache.save_user(&user_xml)?;
    cache.save_manifest(&manifest_xml)?;
    tracing::info!(
        servers = manifest.servers.len(),
        keys = user.keys.len(),
        "authentication succeeded, cache updated"
    );

    let mut table = Table::new();
    table.load_preset(UTF8_FULL);
    table.set_header(vec![
        Cell::new(tr!("Authentication").into_owned()).fg(Color::Green),
        Cell::new(tr!("WireGuard keys").into_owned()),
        Cell::new(tr!("Manifest").into_owned()),
    ]);
    table.add_row(vec![
        Cell::new(trf!("OK for '{0}'", user.login)),
        Cell::new(
            user.keys
                .iter()
                .map(|key| key.name.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        ),
        Cell::new(trf!(
            "{0} servers, {1} WireGuard UDP modes",
            manifest.servers.len(),
            manifest.wireguard_modes().len()
        )),
    ]);
    println!("{table}");
    if manifest.requires_reauth(user.ts) {
        println!(
            "{}",
            tr!("Warning: the server requests re-authentication (force_reauth_ts).")
        );
    }
    Ok(())
}

fn command_servers(
    config_path: &Option<PathBuf>,
    country: Option<String>,
    search: Option<String>,
    limit: Option<usize>,
    refresh: bool,
) -> Result<()> {
    let config = load_config(config_path)?;
    let cache = Cache::new(&config.cache_dir);
    let manifest = if refresh {
        let credentials = airvpn::read_credentials(&config.credentials_file)?;
        let client = AirVpnClient::new(HttpTransport::default(), config.clone())?;
        let (_xml, manifest) = fetch_manifest(&client, &config, &cache, &credentials)?;
        // A refreshed manifest is displayed but never persisted alone: only
        // "login" writes the cache, as a pair.
        eprintln!(
            "{}",
            tr!("Manifest reloaded for display only; use 'eddie-rs login' to update the cache.")
        );
        manifest
    } else {
        let manifest = load_cached_manifest(&cache)?;
        warn_if_stale(&manifest);
        manifest
    };

    let modes = manifest.wireguard_modes();
    if modes.is_empty() {
        return Err(Error::AirVpn(
            tr!("no WireGuard UDP mode in the manifest").into_owned(),
        ));
    }
    let ports = modes
        .iter()
        .map(|mode| mode.port.to_string())
        .collect::<Vec<_>>()
        .join(", ");

    let country = country.map(|value| value.to_ascii_lowercase());
    let search = search.map(|value| value.to_ascii_lowercase());
    let mut shown = 0_usize;
    let mut matched = 0_usize;

    let mut table = Table::new();
    table.load_preset(UTF8_FULL);
    table.set_header(vec![
        Cell::new(tr!("Server").into_owned()),
        Cell::new(tr!("Country").into_owned()),
        Cell::new(tr!("City").into_owned()),
        Cell::new(tr!("Entry IP").into_owned()),
        Cell::new(tr!("State").into_owned()),
    ]);

    for server in &manifest.servers {
        if let Some(code) = &country {
            if server.country_code.to_ascii_lowercase() != *code {
                continue;
            }
        }
        if let Some(needle) = &search {
            let haystack = format!("{} {}", server.name, server.location).to_ascii_lowercase();
            if !haystack.contains(needle) {
                continue;
            }
        }
        matched += 1;
        if limit.is_some_and(|limit| shown >= limit) {
            continue;
        }
        shown += 1;

        let entry = if server.entry_error.is_some() {
            Cell::new(tr!("invalid").into_owned()).fg(Color::Red)
        } else {
            match server.ips_entry.first() {
                Some(ip) => {
                    let extra = server.ips_entry.len().saturating_sub(1);
                    Cell::new(if extra > 0 {
                        format!("{ip} (+{extra})")
                    } else {
                        ip.to_string()
                    })
                }
                None => Cell::new(tr!("none").into_owned()).fg(Color::Yellow),
            }
        };
        let state = if !server.warning_closed.is_empty() {
            Cell::new(tr!("unavailable").into_owned()).fg(Color::Red)
        } else if server.entry_error.is_some() {
            Cell::new(tr!("invalid entry").into_owned()).fg(Color::Red)
        } else {
            Cell::new(tr!("available").into_owned()).fg(Color::Green)
        };
        table.add_row(vec![
            Cell::new(&server.name),
            Cell::new(&server.country_code),
            Cell::new(&server.location),
            entry,
            state,
        ]);
    }

    println!("{}: {ports}", tr!("WireGuard UDP ports"));
    println!("{table}");
    println!(
        "{}",
        trf!(
            "{0} server(s) shown out of {1} matching the filters ({2} total). Filters: --country <code>, --search <text>, --limit <n>.",
            shown,
            matched,
            manifest.servers.len()
        )
    );
    Ok(())
}

/// Everything needed to establish an AirVPN connection, loaded and verified
/// once (cache freshness, account binding, credentials).
struct ConnectContext {
    config: Config,
    manifest: Manifest,
    user: UserData,
    credentials: Option<Credentials>,
}

fn load_connect_context(config_path: &Option<PathBuf>) -> Result<ConnectContext> {
    let config = load_config(config_path)?;
    let cache = Cache::new(&config.cache_dir);
    let manifest = load_cached_manifest(&cache)?;
    let user = load_cached_user(&cache)?;

    // Account binding: verified whenever credentials are readable, including
    // with skip_connect_check (which only disables the network call).
    let credentials = match airvpn::read_credentials(&config.credentials_file) {
        Ok(credentials) => Some(credentials),
        Err(error) => {
            if !config.skip_connect_check {
                return Err(error);
            }
            eprintln!(
                "{}",
                trf!(
                    "Warning: credentials unreadable ({0}); cached identity not verified.",
                    error
                )
            );
            None
        }
    };
    if let Some(credentials) = &credentials {
        if user.login != credentials.login.as_str() {
            return Err(Error::AirVpn(
                tr!("the cached keys belong to another account; run 'eddie-rs login' again")
                    .into_owned(),
            ));
        }
    }

    // Freshness: in the default fail-closed mode, a stale manifest blocks the
    // connection; only the explicit skip mode allows an old cache offline.
    if manifest.is_stale(now_unix()) {
        if config.skip_connect_check {
            eprintln!(
                "{}",
                tr!("Warning: the cached manifest is stale (next_update exceeded).")
            );
        } else {
            return Err(Error::AirVpn(
                tr!("the cached manifest is stale (next_update exceeded); reload with 'eddie-rs login'").into_owned(),
            ));
        }
    }
    Ok(ConnectContext {
        config,
        manifest,
        user,
        credentials,
    })
}

/// Resolves the key for automatic selection: explicit flag, configured
/// default, or the only existing key.
fn resolve_auto_key(ctx: &ConnectContext, key: Option<&str>) -> Result<String> {
    if let Some(key) = key.or(ctx.config.key.as_deref()) {
        return Ok(key.to_string());
    }
    if ctx.user.keys.len() == 1 {
        return Ok(ctx.user.keys[0].name.clone());
    }
    Err(Error::Config(
        tr!("no default WireGuard key; set one with 'eddie-rs profiles default <name>' or pass --key").into_owned(),
    ))
}

fn select_auto(
    ctx: &ConnectContext,
    country: Option<&str>,
    key: Option<&str>,
) -> Result<Selection> {
    let key = resolve_auto_key(ctx, key)?;
    tracing::info!(%key, ?country, "starting automatic server selection");
    let selection = selector::select_best(&ctx.manifest, country, &selector::PingProber)?;
    Ok(selection)
}

fn print_selection(selection: &Selection) {
    match selection.reason {
        SelectionReason::Latency => println!(
            "{}",
            trf!(
                "Selected server {0} ({1}, {2}) - measured RTT {3} ms.",
                selection.server,
                selection.country_code,
                selection.location,
                format!("{:.1}", selection.latency_ms.unwrap_or(0.0))
            )
        ),
        SelectionReason::Load => println!(
            "{}",
            trf!(
                "Selected server {0} ({1}, {2}) - load-based choice (latency probing unavailable).",
                selection.server,
                selection.country_code,
                selection.location
            )
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn command_connect(
    config_path: &Option<PathBuf>,
    helper: &Client,
    target: Option<String>,
    key: Option<String>,
    port: Option<u16>,
    keep_lan: bool,
    kill_switch: bool,
    apps: Option<Vec<String>>,
    split: Option<Vec<String>>,
) -> Result<()> {
    let ctx = load_connect_context(config_path)?;

    // Resolve the target: exact server name, 2-letter country code for the
    // fastest server in that country, or no target for the fastest overall.
    let server_name = match target.as_deref() {
        Some(name) if ctx.manifest.server(name).is_some() => name.to_string(),
        Some(code) if code.len() == 2 && code.chars().all(|c| c.is_ascii_alphabetic()) => {
            let selection = select_auto(&ctx, Some(code), key.as_deref())?;
            print_selection(&selection);
            selection.server.clone()
        }
        Some(name) => {
            return Err(Error::AirVpn(trf!(
                "unknown server '{0}'; list servers with 'eddie-rs servers'",
                name
            )))
        }
        None => {
            let selection = select_auto(&ctx, None, key.as_deref())?;
            print_selection(&selection);
            selection.server.clone()
        }
    };

    // AirVPN authorization (act=connect). Unlike Eddie, the default is
    // fail-closed: network errors or unexpected answers block the connection.
    if ctx.config.skip_connect_check {
        eprintln!(
            "{}",
            tr!("Warning: skip_connect_check = true, AirVPN authorization is not verified.")
        );
    } else {
        let credentials = ctx
            .credentials
            .as_ref()
            .expect("credentials read without error above");
        let client = AirVpnClient::new(HttpTransport::default(), ctx.config.clone())?;
        match client.authorize_connect(credentials, &server_name) {
            Ok(ConnectAuthorization::Granted) => {}
            Ok(ConnectAuthorization::Denied { message, action }) => {
                return Err(Error::AirVpn(trf!(
                    "connection refused by AirVPN: {0} (requested action: {1})",
                    message,
                    action.unwrap_or_else(|| tr!("retry").into_owned())
                )))
            }
            Err(error) => {
                return Err(Error::AirVpn(trf!(
                    "act=connect verification impossible ({0}); connection blocked for safety. To explicitly bypass, set skip_connect_check = true in the configuration.",
                    error
                )))
            }
        }
    }

    let options = ConnectOptions {
        key_name: key.as_deref().or(ctx.config.key.as_deref()),
        port,
        ip_layer: ctx.config.entry_ip_layer,
        mtu: ctx.config.mtu,
    };
    let profile = airvpn::build_profile(&ctx.manifest, &ctx.user, &server_name, &options)?;
    tracing::info!(server = %server_name, "profile generated, applying through helper");

    println!("{}", trf!("Generated profile: {0}", profile.summary()));
    let app_count = apps.as_ref().map(|list| list.len());
    let split_count = split.as_ref().map(|list| list.len());
    let message = helper.apply(profile, kill_switch, keep_lan, apps, split)?;
    println!("{}", eddie_rs::i18n::tr(&message));
    if keep_lan {
        println!(
            "{}",
            tr!("LAN preserved: directly connected subnets remain outside the tunnel.")
        );
    }
    if kill_switch {
        println!(
            "{}",
            tr!("Network Lock active: traffic outside the tunnel is blocked except loopback, endpoint and preserved LAN.")
        );
    }
    if let Some(count) = app_count {
        println!(
            "{}",
            trf!(
                "Application split tunnel active: {0} selected application(s) use the VPN for their new connections (restart them if already running); all other traffic including DNS uses the direct connection.",
                count
            )
        );
    }
    if let Some(count) = split_count {
        println!(
            "{}",
            trf!(
                "Inverse split tunnel active: {0} excluded application(s) keep the direct connection for their new connections (restart them if already running); all other traffic including DNS uses the VPN.",
                count
            )
        );
    }
    Ok(())
}

fn command_connect_profile(
    helper: &Client,
    path: &std::path::Path,
    keep_lan: bool,
    kill_switch: bool,
    apps: Option<Vec<String>>,
    split: Option<Vec<String>>,
) -> Result<()> {
    let profile = profile::read_file(path)?;
    let app_count = apps.as_ref().map(|list| list.len());
    let split_count = split.as_ref().map(|list| list.len());
    let message = helper.apply(profile, kill_switch, keep_lan, apps, split)?;
    println!("{}", eddie_rs::i18n::tr(&message));
    if keep_lan {
        println!(
            "{}",
            tr!("LAN preserved: directly connected subnets remain outside the tunnel.")
        );
    }
    if kill_switch {
        println!(
            "{}",
            tr!("Network Lock active: traffic outside the tunnel is blocked except loopback, endpoint and preserved LAN.")
        );
    }
    if let Some(count) = app_count {
        println!(
            "{}",
            trf!(
                "Application split tunnel active: {0} selected application(s) use the VPN for their new connections (restart them if already running); all other traffic including DNS uses the direct connection.",
                count
            )
        );
    }
    if let Some(count) = split_count {
        println!(
            "{}",
            trf!(
                "Inverse split tunnel active: {0} excluded application(s) keep the direct connection for their new connections (restart them if already running); all other traffic including DNS uses the VPN.",
                count
            )
        );
    }
    Ok(())
}

fn command_status(client: &Client) -> Result<()> {
    let status = client.status()?;
    let (state, color) = if status.degraded {
        (tr!("Degraded").into_owned(), Color::Red)
    } else if status.handshake_recent {
        (
            tr!("Connected (recent handshake)").into_owned(),
            Color::Green,
        )
    } else if status.interface_present {
        (
            tr!("Interface present, waiting for handshake").into_owned(),
            Color::Yellow,
        )
    } else {
        (tr!("Disconnected").into_owned(), Color::DarkGrey)
    };

    let mut table = Table::new();
    table.load_preset(UTF8_FULL);
    table.add_row(vec![
        Cell::new(tr!("State").into_owned()),
        Cell::new(state).fg(color),
    ]);
    table.add_row(vec![
        Cell::new(tr!("Interface").into_owned()),
        Cell::new(if status.interface_present {
            trf!("{0} present", eddie_rs::INTERFACE_NAME)
        } else {
            tr!("absent").into_owned()
        }),
    ]);
    table.add_row(vec![
        Cell::new(tr!("Handshake").into_owned()),
        Cell::new(if status.handshake_recent {
            tr!("recent").into_owned()
        } else {
            tr!("no handshake received").into_owned()
        }),
    ]);
    if let Some(detail) = status.detail {
        table.add_row(vec![
            Cell::new(tr!("Detail").into_owned()),
            Cell::new(detail),
        ]);
    }
    println!("{table}");
    Ok(())
}

fn command_profiles(config_path: &Option<PathBuf>, matches: &ArgMatches) -> Result<()> {
    match matches.subcommand() {
        Some(("default", args)) => {
            let config = load_config(config_path)?;
            let path = config_path.clone().unwrap_or_else(default_config_path);
            if args.get_flag("clear") {
                airvpn::set_default_key(&path, None)?;
                println!("{}", tr!("Default WireGuard key removed."));
                return Ok(());
            }
            let name = args.get_one::<String>("name").expect("required name");
            let cache = Cache::new(&config.cache_dir);
            let user = load_cached_user(&cache)?;
            if !user.keys.iter().any(|key| &key.name == name) {
                return Err(Error::Config(trf!(
                    "no WireGuard key named '{0}' on this account; run 'eddie-rs profiles' to list them",
                    name
                )));
            }
            airvpn::set_default_key(&path, Some(name))?;
            tracing::info!(%name, "default WireGuard key updated");
            println!("{}", trf!("Default WireGuard key set to '{0}'.", name));
            Ok(())
        }
        _ => {
            let config = load_config(config_path)?;
            let cache = Cache::new(&config.cache_dir);
            let user = load_cached_user(&cache)?;
            print_keys_table(&user, config.key.as_deref());
            println!(
                "{}",
                tr!("Set the default with 'eddie-rs profiles default <name>'; clear it with 'eddie-rs profiles default --clear'.")
            );
            Ok(())
        }
    }
}

/// Prints the WireGuard keys table. Private and preshared keys are never
/// displayed.
fn print_keys_table(user: &UserData, default_key: Option<&str>) {
    let mut table = Table::new();
    table.load_preset(UTF8_FULL);
    table.set_header(vec![
        Cell::new(tr!("Name").into_owned()),
        Cell::new(tr!("Default").into_owned()),
        Cell::new(tr!("IPv4").into_owned()),
        Cell::new(tr!("IPv6").into_owned()),
        Cell::new(tr!("DNS").into_owned()),
    ]);
    for key in &user.keys {
        let default = if default_key == Some(key.name.as_str()) {
            Cell::new(tr!("yes").into_owned()).fg(Color::Green)
        } else {
            Cell::new("")
        };
        let dns = [key.dns_ipv4.as_ref(), key.dns_ipv6.as_ref()]
            .into_iter()
            .flatten()
            .map(|value| value.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        table.add_row(vec![
            Cell::new(&key.name),
            default,
            Cell::new(key.ipv4.as_deref().unwrap_or("-")),
            Cell::new(key.ipv6.as_deref().unwrap_or("-")),
            Cell::new(dns),
        ]);
    }
    println!("{table}");
}

fn command_account(config_path: &Option<PathBuf>) -> Result<()> {
    let config = load_config(config_path)?;
    let cache = Cache::new(&config.cache_dir);
    let user = load_cached_user(&cache)?;

    let mut table = Table::new();
    table.load_preset(UTF8_FULL);
    table.add_row(vec![
        Cell::new(tr!("Login").into_owned()),
        Cell::new(&user.login),
    ]);
    table.add_row(vec![
        Cell::new(tr!("Subscription expiration").into_owned()),
        Cell::new(
            user.expirationdate
                .as_deref()
                .map(str::to_string)
                .unwrap_or_else(|| tr!("unknown").into_owned()),
        ),
    ]);
    table.add_row(vec![
        Cell::new(tr!("Last authentication (Unix time)").into_owned()),
        Cell::new(user.ts.to_string()),
    ]);
    table.add_row(vec![
        Cell::new(tr!("WireGuard keys").into_owned()),
        Cell::new(user.keys.len().to_string()),
    ]);
    println!("{table}");
    println!();
    print_keys_table(&user, config.key.as_deref());
    println!(
        "{}",
        tr!("The AirVPN API is read-only: account data cannot be modified remotely. Use 'eddie-rs profiles default <name>' to change the local default key.")
    );
    Ok(())
}

/// `eddie-rs apps` / `eddie-rs split` and their subcommands: inventory of
/// installed applications and management of the VPN selection (apps that
/// use the VPN) or exclusion selection (apps that stay outside it).
fn command_app_selection(
    config_path: &Option<PathBuf>,
    args: &ArgMatches,
    kind: SelectionKind,
) -> Result<()> {
    let config = load_config(config_path)?;
    let config_dir = config
        .credentials_file
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let path = eddie_rs::apps::selection_path(&config_dir.join("airvpn.toml"), kind);
    let entries = eddie_rs::apps::scan_installed();
    let mut selection = eddie_rs::apps::load_selection(&path, kind)?;

    match args.subcommand() {
        None => {
            // Bare `eddie-rs apps` / `eddie-rs split`: interactive checkbox list.
            selection = eddie_rs::apps::run_interactive(&entries, &selection, kind)?;
            eddie_rs::apps::save_selection(&path, &selection, kind)?;
            println!(
                "{}",
                trf!(
                    "Selection saved to {0} ({1} application(s)).",
                    path.display(),
                    selection.len()
                )
            );
        }
        Some(("list", _)) => {
            print_apps_table(&entries, &selection, kind);
        }
        Some(("enable", sub)) => {
            let names: Vec<String> = sub
                .get_many::<String>("names")
                .expect("required")
                .cloned()
                .collect();
            let known: std::collections::BTreeSet<&str> =
                entries.iter().map(|e| e.binary.as_str()).collect();
            for name in &names {
                if !eddie_rs::profile::valid_app_name(name) {
                    return Err(Error::Config(trf!(
                        "invalid application name '{0}': use letters, digits, '.', '_', '-' or '+'",
                        name
                    )));
                }
                if !known.contains(name.as_str()) {
                    return Err(Error::Config(trf!(
                        "unknown application '{0}'; list installed ones with '{1} list'",
                        name,
                        kind.command()
                    )));
                }
                selection.insert(name.clone());
            }
            eddie_rs::apps::save_selection(&path, &selection, kind)?;
            println!(
                "{}",
                trf!("Selection saved ({0} application(s)).", selection.len())
            );
        }
        Some(("disable", sub)) => {
            let names: Vec<String> = sub
                .get_many::<String>("names")
                .expect("required")
                .cloned()
                .collect();
            for name in &names {
                selection.remove(name);
            }
            eddie_rs::apps::save_selection(&path, &selection, kind)?;
            println!(
                "{}",
                trf!("Selection saved ({0} application(s)).", selection.len())
            );
        }
        Some(("clear", _)) => {
            selection.clear();
            eddie_rs::apps::save_selection(&path, &selection, kind)?;
            println!("{}", tr!("Application selection cleared."));
        }
        _ => unreachable!("unknown apps subcommand"),
    }
    Ok(())
}

fn print_apps_table(
    entries: &[eddie_rs::apps::AppEntry],
    selection: &std::collections::BTreeSet<String>,
    kind: SelectionKind,
) {
    let mut table = Table::new();
    table.load_preset(UTF8_FULL).set_header(vec![
        Cell::new(tr!("Application")),
        Cell::new(tr!("Binary (process name)")),
        Cell::new(tr!(kind.table_column())),
    ]);
    for entry in entries {
        let selected = selection.contains(&entry.binary);
        table.add_row(vec![
            Cell::new(&entry.name),
            Cell::new(&entry.binary),
            Cell::new(if selected {
                tr!("yes").into_owned()
            } else {
                tr!("no").into_owned()
            }),
        ]);
    }
    println!("{table}");
    match kind {
        SelectionKind::Apps => println!(
            "{}",
            tr!("Use 'eddie-rs apps' for the interactive selection, 'eddie-rs apps enable <binary>' to select.")
        ),
        SelectionKind::Split => println!(
            "{}",
            tr!("Use 'eddie-rs split' for the interactive selection, 'eddie-rs split enable <binary>' to exclude.")
        ),
    }
}
