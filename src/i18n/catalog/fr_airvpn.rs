//! French translations for the AirVPN module.

pub static CATALOG: &[(&str, &str)] = &[
    // src/airvpn/build.rs
    (
        "invalid entry_ip_layer '{0}' (ipv4-ipv6, ipv6-ipv4, ipv4-only, ipv6-only)",
        "entry_ip_layer invalide « {0} » (ipv4-ipv6, ipv6-ipv4, ipv4-only, ipv6-only)",
    ),
    (
        "the user session has expired server-side (force_reauth_ts); run 'eddie-rs login' again",
        "la session utilisateur a expiré côté serveur (force_reauth_ts) ; relancez « eddie-rs login »",
    ),
    (
        "server '{0}' absent from the manifest; list servers with 'eddie-rs servers'",
        "serveur « {0} » absent du manifest ; listez les serveurs avec « eddie-rs servers »",
    ),
    (
        "server '{0}' has invalid ips_entry entries: {1}",
        "le serveur « {0} » a des entrées ips_entry invalides : {1}",
    ),
    (
        "server '{0}' is marked unavailable by AirVPN: {1}",
        "le serveur « {0} » est marqué indisponible par AirVPN : {1}",
    ),
    (
        "no WireGuard UDP mode in the manifest",
        "aucun mode WireGuard UDP dans le manifest",
    ),
    (
        "server '{0}' declares no IPv4 support (support_ipv4=false)",
        "le serveur « {0} » déclare ne pas supporter IPv4 (support_ipv4=false)",
    ),
    (
        "server '{0}' declares no IPv6 support (support_ipv6=false)",
        "le serveur « {0} » déclare ne pas supporter IPv6 (support_ipv6=false)",
    ),
    (
        "wg_public_key missing from the user node; run 'eddie-rs login' again",
        "wg_public_key absent du nœud utilisateur ; relancez « eddie-rs login »",
    ),
    (
        "invalid AirVPN interface address '{0}': {1}",
        "adresse d’interface AirVPN invalide « {0} » : {1}",
    ),
    (
        "AirVPN interface address '{0}': /{1} prefix required",
        "adresse d’interface AirVPN « {0} » : préfixe /{1} requis",
    ),
    (
        "key '{0}' provides no wg_ipv4/wg_ipv6 address",
        "la clé « {0} » ne fournit aucune adresse wg_ipv4/wg_ipv6",
    ),
    (
        "invalid AirVPN DNS '{0}' (numeric IP required)",
        "DNS AirVPN invalide « {0} » (IP numérique requise)",
    ),
    (
        "key '{0}' provides no WireGuard DNS: refusing to risk a DNS leak",
        "la clé « {0} » ne fournit aucun DNS WireGuard : refus de risquer une fuite DNS",
    ),
    (
        "generated profile rejected by validations: {0}",
        "profil généré refusé par les validations : {0}",
    ),
    (
        "AirVPN interface address refused: {0}",
        "adresse d’interface AirVPN refusée : {0}",
    ),
    (
        "AirVPN endpoint refused (non-global unicast IP): {0}",
        "endpoint AirVPN refusé (IP non globale unicast) : {0}",
    ),
    (
        "no WireGuard UDP mode on port {0}",
        "aucun mode WireGuard UDP sur le port {0}",
    ),
    (
        "no entry IP for server '{0}' at index {1} ({2})",
        "aucune IP d’entrée pour le serveur « {0} » à l’index {1} ({2})",
    ),
    // src/airvpn/cache.rs
    (
        "manifest too large for the cache (limit {0} bytes)",
        "manifest trop volumineux pour le cache (limite {0} octets)",
    ),
    (
        "user node too large for the cache (limit {0} bytes)",
        "nœud utilisateur trop volumineux pour le cache (limite {0} octets)",
    ),
    // src/airvpn/config.rs
    ("cannot read {0}: {1}", "lecture de {0} impossible : {1}"),
    (
        "invalid configuration {0}: {1}",
        "configuration {0} invalide : {1}",
    ),
    (
        "rsa_modulus and rsa_exponent must be set together",
        "rsa_modulus et rsa_exponent doivent être définis ensemble",
    ),
    (
        "bootstrap_urls cannot be empty",
        "bootstrap_urls ne peut pas être vide",
    ),
    // src/airvpn/credentials.rs
    ("<masked>", "<masqué>"),
    (
        "login and password must not be empty",
        "login et mot de passe doivent être non vides",
    ),
    (
        "credentials serialization: {0}",
        "sérialisation des identifiants : {0}",
    ),
    (
        "invalid TOML credentials file ({0})",
        "fichier d’identifiants TOML invalide ({0})",
    ),
    (
        "login and password must not be empty in {0}",
        "login et password doivent être non vides dans {0}",
    ),
    // src/airvpn/crypto.rs
    ("encoded parameters are not UTF-8", "paramètres encodés non UTF-8"),
    ("malformed parameter line", "ligne de paramètres mal formée"),
    (
        "invalid Base64 parameter key",
        "clé de paramètre Base64 invalide",
    ),
    (
        "invalid Base64 parameter value",
        "valeur de paramètre Base64 invalide",
    ),
    ("parameter name is not UTF-8", "nom de paramètre non UTF-8"),
    (
        "failed to wrap the session key with RSA",
        "échec de l’enveloppe RSA de la clé de session",
    ),
    (
        "encrypted response has invalid size",
        "réponse chiffrée de taille invalide",
    ),
    (
        "decrypted response is not UTF-8",
        "réponse déchiffrée non UTF-8",
    ),
    (
        "failed to decrypt the response",
        "échec du déchiffrement de la réponse",
    ),
    ("empty encrypted response", "réponse chiffrée vide"),
    ("invalid response padding", "padding de la réponse invalide"),
    ("invalid Base64 RSA modulus", "module RSA Base64 invalide"),
    ("invalid Base64 RSA exponent", "exposant RSA Base64 invalide"),
    (
        "the RSA modulus must be exactly 4096 bits (simple padding to 512 bytes is not enough)",
        "le module RSA doit faire exactement 4096 bits (un simple padding de 512 octets ne suffit pas)",
    ),
    ("invalid RSA public key", "clé publique RSA invalide"),
    // src/airvpn/files.rs
    (
        "cannot read directory {0}: {1}",
        "répertoire {0} illisible : {1}",
    ),
    ("{0} is not a directory", "{0} n’est pas un répertoire"),
    (
        "directory {0} must be owned by the current user or root",
        "le répertoire {0} doit appartenir à l’utilisateur courant ou à root",
    ),
    (
        "directory {0} must be owned by the current user",
        "le répertoire {0} doit appartenir à l’utilisateur courant",
    ),
    (
        "directory {0} is writable by group or others",
        "le répertoire {0} est inscriptible par le groupe ou les autres",
    ),
    (
        "{0} is too large (limit {1} bytes)",
        "{0} est trop volumineux (limite {1} octets)",
    ),
    ("{0} is not valid UTF-8", "{0} n’est pas de l’UTF-8 valide"),
    ("cannot open {0}: {1}", "ouverture de {0} impossible : {1}"),
    ("{0} must be a regular file", "{0} doit être un fichier régulier"),
    (
        "permissions too open on {0}; run chmod 600",
        "permissions trop larges sur {0} ; exécutez chmod 600",
    ),
    (
        "{0} must be owned by the current user",
        "{0} doit appartenir à l’utilisateur courant",
    ),
    (
        "{0} is writable by group or others; fix the permissions",
        "{0} est inscriptible par le groupe ou les autres ; corrigez les permissions",
    ),
    (
        "{0} must be owned by the current user or root",
        "{0} doit appartenir à l’utilisateur courant ou à root",
    ),
    (
        "path has no parent directory: {0}",
        "chemin sans répertoire parent : {0}",
    ),
    ("invalid file name: {0}", "nom de fichier invalide : {0}"),
    (
        "unexpected temporary file (type or owner)",
        "fichier temporaire inattendu (type ou propriétaire)",
    ),
    // src/airvpn/manifest.rs
    (
        "the remote manifest proposes an RSA key different from the pinned one: possible bootstrap interception or unconfigured legitimate rotation. Request refused. If AirVPN has officially changed keys, update rsa_modulus/rsa_exponent in the configuration (manual rotation)",
        "le manifest distant propose une clé RSA différente de celle épinglée : possible interception du bootstrap ou rotation légitime non configurée. Requête refusée. Si AirVPN a officiellement changé de clé, mettez à jour rsa_modulus/rsa_exponent dans la configuration (rotation manuelle).",
    ),
    (
        "no WireGuard key in the user node; run 'eddie-rs login' again",
        "aucune clé WireGuard dans le nœud utilisateur ; relancez « eddie-rs login »",
    ),
    (
        "key '{0}' absent from the user node",
        "clé « {0} » absente du nœud utilisateur",
    ),
    (
        "multiple keys without 'Default': specify --key ({0})",
        "plusieurs clés sans « Default » : précisez --key ({0})",
    ),
    (
        "unexpected XML root for a manifest: <{0}>",
        "racine XML inattendue pour un manifest : <{0}>",
    ),
    ("invalid mode port", "port de mode invalide"),
    ("invalid mode entry_index", "entry_index de mode invalide"),
    (
        "unexpected XML root for a user: <{0}>",
        "racine XML inattendue pour un utilisateur : <{0}>",
    ),
    (
        "authentication refused by AirVPN: {0}",
        "authentification refusée par AirVPN : {0}",
    ),
    ("duplicate key '{0}'", "clé dupliquée « {0} »"),
    (
        "key '{0}' without wg_private_key in the AirVPN response",
        "clé « {0} » sans wg_private_key dans la réponse AirVPN",
    ),
    (
        "no key in the AirVPN response (act=user)",
        "aucune clé dans la réponse AirVPN (act=user)",
    ),
    ("invalid XML: {0}", "XML invalide : {0}"),
    (
        "XML too deeply nested (maximum depth {0})",
        "XML trop imbriqué (profondeur maximale {0})",
    ),
    (
        "error returned by the AirVPN server: {0}",
        "erreur renvoyée par le serveur AirVPN : {0}",
    ),
    (
        "attribute '{0}' missing or empty",
        "attribut « {0} » absent ou vide",
    ),
    ("attribute '{0}' is not numeric", "attribut « {0} » non numérique"),
    (
        "non-numeric ips_entry entry '{0}' (only IPs are accepted)",
        "entrée ips_entry non numérique « {0} » (seules les IP sont acceptées)",
    ),
    // src/airvpn/mod.rs
    (
        "unexpected act=connect response (root <{0}>)",
        "réponse act=connect inattendue (racine <{0}>)",
    ),
    (
        "no usable bootstrap URL (require_tls demands https://)",
        "aucune URL bootstrap utilisable (require_tls impose https://)",
    ),
    (
        "failure on the {0} bootstrap server(s) contacted; last error: {1}",
        "échec sur les {0} serveur(s) bootstrap contacté(s) ; dernière erreur : {1}",
    ),
    ("unknown", "inconnue"),
    // src/airvpn/transport.rs
    (
        "the bootstrap server answered HTTP {0}",
        "le serveur bootstrap a répondu HTTP {0}",
    ),
    (
        "cannot contact the bootstrap server: {0}",
        "contact du serveur bootstrap impossible : {0}",
    ),
    (
        "unsupported bootstrap URL (http/https only): {0}",
        "URL bootstrap non supportée (http/https uniquement) : {0}",
    ),
    (
        "response too large (limit {0} bytes)",
        "réponse trop volumineuse (limite {0} octets)",
    ),
    ("cannot inspect {0}: {1}", "inspection de {0} impossible : {1}"),
    ("invalid TOML in {0}: {1}", "TOML invalide dans {0} : {1}"),
];
