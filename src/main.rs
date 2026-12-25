use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{CommandFactory, Parser, Subcommand};
use comfy_table::presets::UTF8_FULL;
use comfy_table::{Cell, Color, Table};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

use eddie_rs::airvpn::{
    self, AirVpnClient, Cache, Config, ConnectAuthorization, ConnectOptions, Credentials,
    HttpTransport, Manifest,
};
use eddie_rs::client::Client;
use eddie_rs::error::{Error, Result};
use eddie_rs::profile;

#[derive(Debug, Parser)]
#[command(
    name = "eddie-rs",
    version,
    about = "Client WireGuard Linux pour AirVPN, avec helper privilégié séparé"
)]
struct Cli {
    #[arg(
        long,
        global = true,
        default_value = "/run/eddie-rs/helper.sock",
        help = "Socket Unix du helper"
    )]
    socket: PathBuf,
    #[arg(
        long,
        global = true,
        help = "Fichier de configuration AirVPN (défaut : ~/.config/eddie-rs/airvpn.toml)"
    )]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Configure les identifiants AirVPN (saisie masquée) puis authentifie.
    Init {
        #[arg(long, help = "Login AirVPN (sinon demandé interactivement)")]
        login: Option<String>,
        #[arg(
            long,
            help = "Lire le mot de passe sur stdin au lieu du terminal (scripts)"
        )]
        password_stdin: bool,
        #[arg(long, help = "Remplacer un fichier d’identifiants existant")]
        force: bool,
        #[arg(long, help = "Ne pas lancer le login après l’écriture")]
        no_login: bool,
    },
    /// Authentifie auprès d'AirVPN et met en cache le manifest et les clés.
    Login,
    /// Liste les serveurs AirVPN dans un tableau, avec filtres.
    Servers {
        #[arg(long, help = "Filtre sur le code pays (ex. : de, nl, ch)")]
        country: Option<String>,
        #[arg(
            long,
            help = "Filtre sur le nom ou la ville (sous-chaîne, insensible à la casse)"
        )]
        search: Option<String>,
        #[arg(long, help = "Nombre maximum de serveurs affichés")]
        limit: Option<usize>,
        #[arg(
            long,
            help = "Recharge le manifest auprès d'AirVPN (affichage seul, sans persister)"
        )]
        refresh: bool,
    },
    /// Établit le tunnel via le helper root : serveur AirVPN ou profil local.
    Connect {
        #[arg(
            help = "Nom exact du serveur AirVPN (voir « eddie-rs servers »)",
            required_unless_present = "profile"
        )]
        server: Option<String>,
        #[arg(
            short,
            long,
            conflicts_with = "server",
            help = "Profil WireGuard .conf local au lieu d’un serveur AirVPN"
        )]
        profile: Option<PathBuf>,
        #[arg(long, help = "Nom de la clé AirVPN (défaut : Default ou clé unique)")]
        key: Option<String>,
        #[arg(long, help = "Port WireGuard UDP (défaut : premier mode du manifest)")]
        port: Option<u16>,
        #[arg(
            long,
            help = "Conserve les sous-réseaux LAN connectés hors tunnel (découverts par le helper root)"
        )]
        keep_lan: bool,
        #[arg(
            long,
            help = "Active le Network Lock nftables (bloque toute sortie hors tunnel)"
        )]
        kill_switch: bool,
    },
    /// Supprime le tunnel et restaure DNS, routes et pare-feu associés.
    Disconnect,
    /// Affiche l'état du tunnel sans dévoiler les clés.
    Status,
    /// Valide un profil WireGuard .conf local sans le connecter.
    Validate {
        #[arg(short, long)]
        profile: PathBuf,
    },
    /// Génère le script de completion pour bash, zsh ou fish.
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Erreur : {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let client = Client::new(cli.socket.clone());
    match cli.command {
        Command::Init {
            login,
            password_stdin,
            force,
            no_login,
        } => command_init(&cli.config, login, password_stdin, force, no_login)?,
        Command::Login => command_login(&cli.config)?,
        Command::Servers {
            country,
            search,
            limit,
            refresh,
        } => command_servers(&cli.config, country, search, limit, refresh)?,
        Command::Connect {
            server,
            profile,
            key,
            port,
            keep_lan,
            kill_switch,
        } => {
            if let Some(path) = profile {
                command_connect_profile(&client, &path, keep_lan, kill_switch)?;
            } else {
                command_connect(
                    &cli.config,
                    &client,
                    &server.expect("serveur requis sans --profile"),
                    key,
                    port,
                    keep_lan,
                    kill_switch,
                )?;
            }
        }
        Command::Disconnect => println!("{}", client.remove()?),
        Command::Status => command_status(&client)?,
        Command::Validate { profile: path } => {
            let profile = profile::read_file(&path)?;
            println!("Profil valide : {}", profile.summary());
        }
        Command::Completions { shell } => command_completions(shell)?,
    }
    Ok(())
}

fn command_completions(shell: clap_complete::Shell) -> Result<()> {
    let mut command = Cli::command();
    // Generate into a buffer first: writing directly to stdout makes
    // clap_complete panic on a closed pipe (e.g. « completions bash | head »).
    let mut buffer = Vec::new();
    clap_complete::generate(shell, &mut command, "eddie-rs", &mut buffer);
    let mut stdout = std::io::stdout().lock();
    match stdout.write_all(&buffer).and_then(|_| stdout.flush()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(error.into()),
    }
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
        return Err(Error::Config(format!(
            "{} existe déjà ; utilisez --force pour le remplacer",
            config.credentials_file.display()
        )));
    }
    let login = match login {
        Some(login) => login,
        None => {
            if password_stdin {
                return Err(Error::Config(
                    "--login est requis lorsque --password-stdin est utilisé".into(),
                ));
            }
            print!("Login AirVPN : ");
            std::io::stdout().flush()?;
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            line.trim().to_string()
        }
    };
    let password = if password_stdin {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_string())
    } else {
        // Hidden prompt on the TTY: the password is never echoed nor logged.
        Zeroizing::new(rpassword::prompt_password("Mot de passe AirVPN : ")?)
    };
    airvpn::write_credentials(&config.credentials_file, &login, password.as_str())?;
    println!(
        "Identifiants écrits dans {} (mode 0600).",
        config.credentials_file.display()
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
            "Avertissement : le manifest en cache est périmé (next_update dépassé) ; \
             rechargez avec « eddie-rs login »."
        );
    }
}

fn load_cached_manifest(cache: &Cache) -> Result<Manifest> {
    let xml = cache.load_manifest().map_err(|error| {
        Error::Config(format!(
            "manifest en cache illisible ({error}) ; lancez d’abord « eddie-rs login »"
        ))
    })?;
    airvpn::parse_manifest(&xml)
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
            "le login renvoyé par AirVPN ne correspond pas aux identifiants configurés".into(),
        ));
    }
    // The user node is written first, the manifest last.
    cache.save_user(&user_xml)?;
    cache.save_manifest(&manifest_xml)?;

    let mut table = Table::new();
    table.load_preset(UTF8_FULL);
    table.set_header(vec![
        Cell::new("Authentification").fg(Color::Green),
        Cell::new("Clés WireGuard"),
        Cell::new("Manifest"),
    ]);
    table.add_row(vec![
        Cell::new(format!("OK pour « {} »", user.login)),
        Cell::new(
            user.keys
                .iter()
                .map(|key| key.name.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        ),
        Cell::new(format!(
            "{} serveurs, {} modes WireGuard UDP",
            manifest.servers.len(),
            manifest.wireguard_modes().len()
        )),
    ]);
    println!("{table}");
    if manifest.requires_reauth(user.ts) {
        println!("Attention : le serveur demande une réauthentification (force_reauth_ts).");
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
        // « login » writes the cache, as a pair.
        eprintln!(
            "Manifest rechargé pour affichage uniquement ; utilisez « eddie-rs login » pour mettre à jour le cache."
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
            "aucun mode WireGuard UDP dans le manifest".into(),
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
        Cell::new("Serveur"),
        Cell::new("Pays"),
        Cell::new("Ville"),
        Cell::new("IP d’entrée"),
        Cell::new("État"),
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
            Cell::new("invalide").fg(Color::Red)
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
                None => Cell::new("aucune").fg(Color::Yellow),
            }
        };
        let state = if !server.warning_closed.is_empty() {
            Cell::new("indisponible").fg(Color::Red)
        } else if server.entry_error.is_some() {
            Cell::new("entrée invalide").fg(Color::Red)
        } else {
            Cell::new("disponible").fg(Color::Green)
        };
        table.add_row(vec![
            Cell::new(&server.name),
            Cell::new(&server.country_code),
            Cell::new(&server.location),
            entry,
            state,
        ]);
    }

    println!("Ports WireGuard UDP : {ports}");
    println!("{table}");
    println!(
        "{shown} serveur(s) affiché(s) sur {matched} correspondant aux filtres ({} au total). \
         Filtres : --country <code>, --search <texte>, --limit <n>.",
        manifest.servers.len()
    );
    Ok(())
}

fn command_connect(
    config_path: &Option<PathBuf>,
    helper: &Client,
    server: &str,
    key: Option<String>,
    port: Option<u16>,
    keep_lan: bool,
    kill_switch: bool,
) -> Result<()> {
    let config = load_config(config_path)?;
    let cache = Cache::new(&config.cache_dir);
    let manifest = load_cached_manifest(&cache)?;
    let user_xml = cache.load_user().map_err(|error| {
        Error::Config(format!(
            "clés utilisateur en cache illisibles ({error}) ; lancez d’abord « eddie-rs login »"
        ))
    })?;
    let user = airvpn::parse_user(&user_xml)?;
    let options = ConnectOptions {
        key_name: key.as_deref().or(config.key.as_deref()),
        port,
        ip_layer: config.entry_ip_layer,
        mtu: config.mtu,
    };
    let profile = airvpn::build_profile(&manifest, &user, server, &options)?;

    // Account binding: verified whenever credentials are readable, including
    // with skip_connect_check (which only disables the network call).
    let credentials = match airvpn::read_credentials(&config.credentials_file) {
        Ok(credentials) => Some(credentials),
        Err(error) => {
            if !config.skip_connect_check {
                return Err(error);
            }
            eprintln!(
                "Avertissement : identifiants illisibles ({error}) ; identité du cache non vérifiée."
            );
            None
        }
    };
    if let Some(credentials) = &credentials {
        if user.login != credentials.login.as_str() {
            return Err(Error::AirVpn(
                "le cache de clés appartient à un autre compte ; relancez « eddie-rs login »"
                    .into(),
            ));
        }
    }

    // Freshness: in the default fail-closed mode, a stale manifest blocks the
    // connection; only the explicit skip mode allows an old cache offline.
    if manifest.is_stale(now_unix()) {
        if config.skip_connect_check {
            eprintln!("Avertissement : le manifest en cache est périmé (next_update dépassé).");
        } else {
            return Err(Error::AirVpn(
                "le manifest en cache est périmé (next_update dépassé) ; rechargez avec « eddie-rs login »".into(),
            ));
        }
    }

    // AirVPN authorization (act=connect). Unlike Eddie, the default is
    // fail-closed: network errors or unexpected answers block the connection.
    if config.skip_connect_check {
        eprintln!(
            "Avertissement : skip_connect_check = true, l’autorisation AirVPN n’est pas vérifiée."
        );
    } else {
        let credentials = credentials.expect("identifiants lus sans erreur ci-dessus");
        let client = AirVpnClient::new(HttpTransport::default(), config.clone())?;
        match client.authorize_connect(&credentials, server) {
            Ok(ConnectAuthorization::Granted) => {}
            Ok(ConnectAuthorization::Denied { message, action }) => {
                return Err(Error::AirVpn(format!(
                    "connexion refusée par AirVPN : {message} (action demandée : {})",
                    action.unwrap_or_else(|| "réessayer".into())
                )))
            }
            Err(error) => {
                return Err(Error::AirVpn(format!(
                    "vérification act=connect impossible ({error}) ; connexion bloquée par sécurité. \
                     Pour outrepasser explicitement, définissez skip_connect_check = true dans la configuration."
                )))
            }
        }
    }

    println!("Profil généré : {}", profile.summary());
    let message = helper.apply(profile, kill_switch, keep_lan)?;
    println!("{message}");
    if keep_lan {
        println!("LAN préservé : les sous-réseaux directement connectés restent hors tunnel.");
    }
    if kill_switch {
        println!(
            "Network Lock actif : sortie hors tunnel bloquée sauf loopback, endpoint et LAN préservé."
        );
    }
    Ok(())
}

fn command_connect_profile(
    helper: &Client,
    path: &std::path::Path,
    keep_lan: bool,
    kill_switch: bool,
) -> Result<()> {
    let profile = profile::read_file(path)?;
    let message = helper.apply(profile, kill_switch, keep_lan)?;
    println!("{message}");
    if keep_lan {
        println!("LAN préservé : les sous-réseaux directement connectés restent hors tunnel.");
    }
    if kill_switch {
        println!(
            "Network Lock actif : sortie hors tunnel bloquée sauf loopback, endpoint et LAN préservé."
        );
    }
    Ok(())
}

fn command_status(client: &Client) -> Result<()> {
    let status = client.status()?;
    let (state, color) = if status.degraded {
        ("Dégradé", Color::Red)
    } else if status.handshake_recent {
        ("Connecté (handshake récent)", Color::Green)
    } else if status.interface_present {
        ("Interface présente, en attente de handshake", Color::Yellow)
    } else {
        ("Déconnecté", Color::DarkGrey)
    };

    let mut table = Table::new();
    table.load_preset(UTF8_FULL);
    table.add_row(vec![Cell::new("État"), Cell::new(state).fg(color)]);
    table.add_row(vec![
        Cell::new("Interface"),
        Cell::new(if status.interface_present {
            format!("{} présente", eddie_rs::INTERFACE_NAME)
        } else {
            "absente".to_string()
        }),
    ]);
    table.add_row(vec![
        Cell::new("Handshake"),
        Cell::new(if status.handshake_recent {
            "récent"
        } else {
            "aucun handshake reçu"
        }),
    ]);
    if let Some(detail) = status.detail {
        table.add_row(vec![Cell::new("Détail"), Cell::new(detail)]);
    }
    println!("{table}");
    Ok(())
}
