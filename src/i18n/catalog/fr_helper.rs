//! French translations for the root helper and shared modules
//! (helper, IPC, client, profile, helper binary).
//!
//! Each entry maps an exact English source string to its French translation.
//! Helper messages travel over IPC and are displayed by the client through
//! `tr()` exact match: static messages get catalog entries here, while dynamic
//! ones (with varying content) stay English at runtime when no exact match
//! exists; this is acceptable and documented.
//!
//! Note: "no handshake received" and "unknown" are already translated in
//! fr_main.rs and are intentionally not duplicated here.

pub static CATALOG: &[(&str, &str)] = &[
    // Error Display prefixes (src/error.rs).
    ("invalid profile: {0}", "profil invalide : {0}"),
    ("IPC: {0}", "IPC : {0}"),
    ("helper: {0}", "helper : {0}"),
    ("configuration: {0}", "configuration : {0}"),
    ("AirVPN: {0}", "AirVPN : {0}"),
    ("I/O: {0}", "E/S : {0}"),
    ("JSON: {0}", "JSON : {0}"),
    ("TOML: {0}", "TOML : {0}"),
    // src/helper/config.rs
    (
        "the helper configuration must be a regular file",
        "la configuration du helper doit être un fichier régulier",
    ),
    (
        "the helper configuration must be owned by root or the current user",
        "la configuration du helper doit appartenir à root ou à l'utilisateur courant",
    ),
    (
        "the helper configuration must not be writable by group or others",
        "la configuration du helper ne doit pas être modifiable par le groupe ou les autres",
    ),
    ("configuration too large", "configuration trop volumineuse"),
    (
        "socket_path must be a normalized absolute path ending in helper.sock",
        "socket_path doit être un chemin absolu normalisé finissant par helper.sock",
    ),
    (
        "allowed_uids must contain exactly one UID: the helper is dedicated to a single user",
        "allowed_uids doit contenir exactement un UID : le helper est dédié à un seul utilisateur",
    ),
    // src/helper/server.rs
    (
        "eddie-rs-helper must be run as root",
        "eddie-rs-helper doit être exécuté en root",
    ),
    ("socket directory missing", "répertoire du socket absent"),
    ("UID not authorized", "UID non autorisé"),
    ("invalid request JSON", "JSON de requête invalide"),
    (
        "helper.lock must be owned by root or the current user and have mode 0600",
        "helper.lock doit appartenir à root ou à l'utilisateur courant et être en 0600",
    ),
    ("cannot lock {0}: {1}", "impossible de verrouiller {0} : {1}"),
    (
        "refusing to replace {0} which is not a socket",
        "refus de remplacer {0} qui n’est pas un socket",
    ),
    (
        "a helper is already listening on {0}",
        "un helper écoute déjà sur {0}",
    ),
    (
        "undetermined state of socket {0}: {1}; refusing to remove it",
        "état indéterminé du socket {0} : {1} ; refus de le supprimer",
    ),
    // src/helper/system.rs
    (
        "nft is only required for the Network Lock",
        "nft est requis uniquement pour le Network Lock",
    ),
    ("cannot start {0}: {1}", "impossible de démarrer {0} : {1}"),
    ("stdin unavailable for {0}", "stdin indisponible pour {0}"),
    (
        "command {0} timed out after {1} s",
        "commande {0} expirée après {1} s",
    ),
    (
        "executable {0} not found or not approved: root ownership, non-writable permissions and secure ancestors required",
        "exécutable {0} introuvable ou non approuvé : root propriétaire, écriture et ancêtres sécurisés requis",
    ),
    ("an absolute path is required", "un chemin absolu est requis"),
    (
        "unapproved ancestor: {0} must be owned by root or the current user and not writable by group or others",
        "ancêtre non approuvé : {0} doit appartenir à root ou à l'utilisateur courant et ne pas être inscriptible par le groupe ou les autres",
    ),
    ("SO_PEERCRED failed: {0}", "SO_PEERCRED impossible : {0}"),
    (
        "unexpected SO_PEERCRED response size",
        "réponse SO_PEERCRED de taille inattendue",
    ),
    (
        "SO_PEERCRED is only available on Linux",
        "SO_PEERCRED est uniquement disponible sous Linux",
    ),
    ("path contains a NUL byte", "chemin contenant un octet NUL"),
    // src/helper/wireguard.rs
    (
        "a tunnel is already registered; disconnect is required before any new application",
        "un tunnel est déjà enregistré ; disconnect est requis avant toute nouvelle application",
    ),
    ("incomplete rollback: {0}", "rollback incomplet : {0}"),
    ("state persistence: {0}", "persistance de l’état : {0}"),
    (
        "run disconnect again to reconcile the state",
        "relancez disconnect pour réconcilier l’état",
    ),
    (
        "WireGuard connection established on {0}",
        "connexion WireGuard établie sur {0}",
    ),
    ("no tunnel managed by this helper", "aucun tunnel géré par ce helper"),
    (
        "interface {0} and associated resources removed",
        "interface {0} et ressources associées supprimées",
    ),
    ("incomplete cleanup: {0}", "nettoyage incomplet : {0}"),
    (
        "residual resources to clean up",
        "ressources résiduelles à nettoyer",
    ),
    (
        "interface present but not managed by this helper",
        "interface présente mais non gérée par ce helper",
    ),
    (
        "cannot read the WireGuard handshake",
        "lecture du handshake WireGuard impossible",
    ),
    ("last handshake {0} s ago", "dernier handshake il y a {0} s"),
    (
        "too many connected subnets ({0} > {1}); keep-lan refused",
        "trop de sous-réseaux connectés ({0} > {1}) ; keep-lan refusé",
    ),
    (
        "interface {0} already exists; refusing to replace an unregistered resource",
        "l’interface {0} existe déjà ; refus de remplacer une ressource non enregistrée",
    ),
    (
        "reserved rules or routes already exist; no automatic cleanup of an unknown resource",
        "des règles ou routes réservées existent déjà ; aucun nettoyage automatique d’une ressource inconnue",
    ),
    (
        "the nftables eddie_rs table already exists; refusing to replace it",
        "la table nftables eddie_rs existe déjà ; refus de la remplacer",
    ),
    (
        "refusing to delete an interface that is no longer a WireGuard device",
        "refus de supprimer une interface qui n’est plus un device WireGuard",
    ),
    (
        "invalid state file: must be owned by root or the current user with mode 0600",
        "fichier d'état invalide : doit appartenir à root ou à l'utilisateur courant avec le mode 0600",
    ),
    ("root state too large", "état root trop volumineux"),
    ("state parent directory missing", "répertoire parent de l’état absent"),
    ("cannot persist state: {0}", "impossible de persister l’état : {0}"),
    (
        "command {0} {1} failed (code {2})",
        "échec de {0} {1} (code {2})",
    ),
    ("command {0} failed (code {1})", "échec de {0} (code {1})"),
    // src/ipc.rs
    ("message too large", "message trop volumineux"),
    (
        "incomplete message or missing newline",
        "message incomplet ou sans saut de ligne",
    ),
    ("empty message", "message vide"),
    ("invalid message size", "taille de message invalide"),
    ("internal newline forbidden", "saut de ligne interne interdit"),
    // src/client.rs
    ("unexpected response to Apply", "réponse inattendue à Apply"),
    ("unexpected response to Remove", "réponse inattendue à Remove"),
    ("unexpected response to Status", "réponse inattendue à Status"),
    ("cannot connect to {0}: {1}", "connexion impossible à {0} : {1}"),
    // src/profile.rs
    (
        "at least one interface address is required",
        "au moins une adresse d’interface est requise",
    ),
    (
        "at least one DNS server is required to prevent a DNS leak",
        "au moins un serveur DNS est requis pour éviter une fuite DNS",
    ),
    ("AllowedIPs cannot be empty", "AllowedIPs ne peut pas être vide"),
    (
        "the endpoint port must be non-zero",
        "le port de l’endpoint doit être non nul",
    ),
    ("invalid endpoint IP", "endpoint IP non valide"),
    (
        "loopback, unspecified or multicast DNS server refused",
        "serveur DNS loopback, unspecified ou multicast refusé",
    ),
    (
        "DNS {0} is not covered by any AllowedIPs of the same family",
        "le DNS {0} n’est couvert par aucun AllowedIPs de même famille",
    ),
    ("the minimum accepted MTU is 1280", "le MTU minimal accepté est 1280"),
    ("ListenPort must be non-zero", "ListenPort doit être non nul"),
    ("<hidden>", "<masqué>"),
    (
        "addresses={0} dns={1} endpoint={2} allowed_ips={3} mtu={4}",
        "adresses={0} dns={1} endpoint={2} allowed_ips={3} mtu={4}",
    ),
    ("profile too large", "profil trop volumineux"),
    ("malformed section", "section mal formée"),
    ("duplicate [Interface] section", "section [Interface] dupliquée"),
    ("unknown section", "section inconnue"),
    ("directive without '='", "directive sans « = »"),
    ("empty key or value", "clé ou valeur vide"),
    ("directive outside a section", "directive hors section"),
    ("duplicate directive", "directive dupliquée"),
    ("missing [Interface] section", "section [Interface] absente"),
    (
        "exactly one [Peer] section is required for the MVP; {0} found",
        "exactement une section [Peer] est requise pour le MVP ; {0} trouvée(s)",
    ),
    (
        "Endpoint must be a numeric IP with a port",
        "Endpoint doit être une IP numérique avec un port",
    ),
    (
        "forbidden or unknown directive '{0}'",
        "directive interdite ou inconnue « {0} »",
    ),
    (
        "missing required directive '{0}'",
        "directive obligatoire « {0} » absente",
    ),
    ("invalid IP network '{0}'", "réseau IP invalide « {0} »"),
    ("invalid IP address '{0}'", "adresse IP invalide « {0} »"),
    ("empty list or empty element", "liste vide ou élément vide"),
    (
        "invalid numeric value for {0}",
        "valeur numérique invalide pour {0}",
    ),
    (
        "{0} must be a 32-byte Base64 key",
        "{0} doit être une clé Base64 de 32 octets",
    ),
    ("the profile must be a regular file", "le profil doit être un fichier régulier"),
    (
        "permissions too broad; run chmod 600 on the profile",
        "permissions trop larges ; exécutez chmod 600 sur le profil",
    ),
    (
        "the profile must be owned by the current user",
        "le profil doit appartenir à l’utilisateur courant",
    ),
    ("line {0}: {1}", "ligne {0} : {1}"),
    // src/bin/eddie-rs-helper.rs
    (
        "Minimal root helper for eddie-rs",
        "Helper root minimal pour eddie-rs",
    ),
    ("Helper error: {0}", "Erreur du helper : {0}"),
    ("--apps cannot be combined with --kill-switch: the Network Lock would block the direct traffic of unselected applications",
     "--apps ne peut pas être combiné avec --kill-switch : le Network Lock bloquerait le trafic direct des applications non sélectionnées"),
    ("--apps cannot be combined with --keep-lan: unselected applications already use the direct connection",
     "--apps ne peut pas être combiné avec --keep-lan : les applications non sélectionnées utilisent déjà la connexion directe"),
    ("the application list is empty; select applications with '{0}'",
     "la liste d'applications est vide ; sélectionnez des applications avec « {0} »"),
    ("too many applications ({0} > {1})",
     "trop d'applications ({0} > {1})"),
    ("invalid application list size ({0}); expected 1..{1}",
     "taille de liste d'applications invalide ({0}) ; attendu 1..{1}"),
    ("cannot create the application map (bpf): {0}",
     "impossible de créer la map eBPF des applications : {0}"),
    ("cannot populate the application map: {0}",
     "impossible de remplir la map eBPF des applications : {0}"),
    ("cannot load the application marking program (bpf): {0}",
     "impossible de charger le programme eBPF de marquage des applications : {0}"),
    ("cannot load the application marking program (bpf): {0}; verifier: {1}",
     "impossible de charger le programme eBPF de marquage des applications : {0} ; verifier : {1}"),
    ("cannot open {0} (cgroup v2 is required for application split tunneling): {1}",
     "impossible d'ouvrir {0} (cgroup v2 est requis pour le tunnel applicatif) : {1}"),
    ("cannot attach the application marking program (bpf): {0}",
     "impossible d'attacher le programme eBPF de marquage des applications : {0}"),
    ("cannot query the root cgroup socket-creation hook before attaching (bpf): {0}",
     "impossible d'interroger le hook de création de sockets du cgroup root avant l'attachement (bpf) : {0}"),
    ("cannot attach the application marking program (bpf): program id(s) {0} already attached to the root cgroup socket-creation hook; refusing to replace an existing attachment blindly — detach it manually (for example with `sudo bpftool cgroup detach /sys/fs/cgroup cgroup_inet_sock_create id <ID>`) or reboot, then retry",
     "impossible d'attacher le programme eBPF de marquage des applications : le(s) programme(s) {0} est/sont déjà attaché(s) au hook de création de sockets du cgroup root ; refus de remplacer aveuglément un attachement existant — détachez-le manuellement (par exemple avec `sudo bpftool cgroup detach /sys/fs/cgroup cgroup_inet_sock_create id <ID>`) ou redémarrez, puis réessayez"),
    ("cannot attach the application marking program (bpf): {0}; refusing to replace an existing attachment on the root cgroup socket-creation hook blindly — detach it manually (for example with bpftool) or reboot, then retry",
     "impossible d'attacher le programme eBPF de marquage des applications : {0} ; refus de remplacer aveuglément un attachement existant sur le hook de création de sockets du cgroup root — détachez-le manuellement (par exemple avec bpftool) ou redémarrez, puis réessayez"),
    ("cannot detach the application marking program (bpf): {0}",
     "impossible de détacher le programme eBPF de marquage des applications : {0}"),
    ("application marking lock poisoned",
     "verrou de marquage des applications corrompu"),
    ("--apps and --split are mutually exclusive",
     "--apps et --split sont mutuellement exclusifs"),
    ("--split cannot be combined with --kill-switch: the Network Lock would block the direct traffic of excluded applications",
     "--split ne peut pas être combiné avec --kill-switch : le Network Lock bloquerait le trafic direct des applications exclues"),
];
