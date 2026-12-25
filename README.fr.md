# eddie-rs

Réécriture défensive en Rust d’un client VPN Linux inspiré d’Eddie/AirVPN. Le projet est distribué sous **GPLv3 ou version ultérieure**, comme Eddie dont il s’inspire.

> **Langue :** cette documentation est également disponible en [anglais](README.md). L’anglais est la langue par défaut de la documentation ; voir [docs/TRANSLATIONS.md](docs/TRANSLATIONS.md) pour ajouter une traduction.

> **État : MVP fonctionnel, validé avec un vrai compte AirVPN sur une VM Fedora 45 réelle** : login, manifest réel (252 serveurs, 3 modes WireGuard UDP), génération de profil avec une clé du compte, handshake WireGuard réel et sortie IPv4/IPv6 via AirVPN. Le helper a aussi été validé sur VM (application et nettoyage complets, route par défaut préservée). Ce n'est pas encore un remplacement complet d'Eddie (pas de GUI, pas de sélection automatique du serveur, pas d'OpenVPN).

## Architecture

```text
eddie-rs (UID utilisateur)
    │ JSON ligne, 64 Kio maximum
    ▼
Unix socket /run/eddie-rs/helper.sock
    │ SO_PEERCRED + un seul UID autorisé
    ▼
eddie-rs-helper (root, capacités réduites)
    ├── ip : lien, adresses, MTU, routes et policy routing
    ├── wg : configuration WireGuard du noyau
    ├── resolvectl : DNS par interface et restauration
    └── nft : Network Lock optionnel
```

Le helper ne lance **jamais de shell**. Les exécutables sont recherchés dans des emplacements système fixes, avec un `PATH` minimal. Les profils et requêtes ne sont jamais journalisés en clair.

## Fonctionnalités du MVP

- validation de profils WireGuard `.conf` standard, avec un seul `[Peer]` ;
- clés Base64 de 32 octets, adresses/CIDR, MTU, `ListenPort`, keepalive et endpoint IP numérique ;
- rejet des directives inconnues ou actives : `PostUp`, `PostDown`, `PreUp`, `PreDown`, `SaveConfig`, `Table` et `FwMark` fourni par l’utilisateur ;
- connexion, déconnexion et statut via un helper root dédié à un seul UID ;
- DNS obligatoire, couvert par `AllowedIPs` et restauré à la déconnexion ;
- routes IPv4/IPv6 exclusivement dans la table dédiée, sans remplacer la table principale ;
- option `--keep-lan` : les sous-réseaux directement connectés, découverts par le helper root lui-même, restent hors tunnel (le LAN gagne sur correspondance de préfixe exacte, règles nftables accept avec le kill switch) ;
- Network Lock nftables **optionnel et atomique** (`--kill-switch`), supprimé en dernier pour conserver un état fail-closed si le nettoyage échoue ;
- état root journalisé avant chaque commande, rollback agrégé et statut `degraded` en cas de ressources résiduelles ;
- verrou `flock` empêchant deux helpers de partager le même état ;
- statut distinguant interface présente, handshake récent et état dégradé ;
- configuration WireGuard transmise par `memfd`, sans fichier de clés sur disque ;
- intégration **AirVPN** : authentification (`act=user`), manifest des serveurs (`act=manifest`), autorisation de connexion (`act=connect`) et génération d'un profil validé réutilisant le helper existant ;
- configuration interactive des identifiants (`eddie-rs init`, saisie masquée du mot de passe) et completions shell (`eddie-rs completions`) pour bash, zsh et fish ;
- bootstrap AirVPN avec clé RSA **épinglée**, rotations du manifest refusées par défaut, aucune redirection HTTP suivie, réponses bornées et XML strict ;
- identifiants et cache de clés en `0600` avec `O_NOFOLLOW`, secrets zéroisés ;
- tests unitaires avec faux exécuteur système, serveur mock AirVPN rejouant le protocole chiffré et E2E dans un namespace jetable.

## Prérequis runtime

- Linux avec WireGuard dans le noyau ;
- `iproute2`, `wireguard-tools` et `systemd-resolved` ;
- `nftables` uniquement si le Network Lock est utilisé ;
- un groupe dédié, par exemple `eddie-rs`, pour autoriser le socket sans donner root aux utilisateurs.

## Compilation et tests avec Podman

Aucune installation de Rust n’est nécessaire sur l’hôte. L’image de build est épinglée par version et par digest dans `Containerfile`, et les dépendances Cargo sont verrouillées dans `Cargo.lock`.

```bash
./scripts/podman-test.sh       # 96 tests unitaires, mock AirVPN et CLI
./scripts/podman-e2e.sh        # tunnel, DNS, routes, keep-lan et nftables dans un namespace jetable
./scripts/podman-build.sh      # binaires release avec Cargo.lock
```

La passe E2E démarre un bus D-Bus et `systemd-resolved` privés, génère des clés jetables, connecte avec `--kill-switch`, vérifie l’interface, les routes, le DNS et nftables, puis déconnecte et contrôle la suppression. Une route LAN préexistante chevauchant `AllowedIPs` doit rester intacte dans la table principale. Un scénario dédié connecte avec `--keep-lan --kill-switch` et vérifie que le sous-réseau connecté est copié dans la table dédiée via son device physique, que la route par défaut passe par le tunnel, que le Network Lock autorise explicitement le sous-réseau découvert, et que la déconnexion supprime la copie en laissant la route d’origine de la table principale intacte. Le réseau de l’hôte n’est pas modifié.

Les binaires sont ensuite produits dans `target/release/` :

- `eddie-rs` ;
- `eddie-rs-helper`.

## Installation

### Installateur en une commande

Depuis un checkout des sources :

```bash
./install.sh
```

Le script est idempotent et n’utilise `sudo` que pour les étapes d’installation :

- build les binaires release avec Podman s’ils sont absents (aucune installation globale de Rust) ;
- vérifie le `SHA256SUMS` à côté des binaires lorsqu’il est présent ;
- contrôle les dépendances runtime (`ip`, `resolvectl`, `wg`) ;
- installe les binaires, crée le groupe système `eddie-rs` et y ajoute votre utilisateur ;
- écrit `/etc/eddie-rs/helper.toml` (`root:root`, mode `0644`) avec le GID/UID détectés — un fichier existant n’est jamais écrasé ;
- installe et active le service systemd fourni ;
- installe les completions bash/zsh/fish lorsque les répertoires cibles existent ;
- copie `examples/airvpn.toml` et `examples/airvpn-credentials.toml` (mode `0600`) dans `~/.config/eddie-rs/` s’ils sont absents.

Reconnectez ensuite votre session utilisateur (appartenance au groupe) et lancez `eddie-rs init` (voir ci-dessous).

### Installation manuelle

Adapter les chemins à votre distribution. Les commandes suivantes sont un exemple, pas un installateur automatique.

```bash
sudo install -m 0755 target/release/eddie-rs /usr/local/bin/eddie-rs
sudo install -m 0755 target/release/eddie-rs-helper /usr/local/sbin/eddie-rs-helper
sudo install -d -m 0755 /etc/eddie-rs
sudo groupadd --system eddie-rs
sudo usermod -a -G eddie-rs "$USER"
```

Créer `/etc/eddie-rs/helper.toml` en `root:root` avec le mode `0644`, en remplaçant les valeurs par celles de votre système :

```toml
socket_path = "/run/eddie-rs/helper.sock"
socket_gid = 998
allowed_uids = [1000]
```

- `socket_gid` : GID du groupe `eddie-rs` (`getent group eddie-rs`) ;
- `allowed_uids` : exactement un UID utilisateur (`id -u`) ; le helper est dédié à cet utilisateur.

Installer ensuite le service fourni :

```bash
sudo install -m 0644 examples/eddie-rs-helper.service /etc/systemd/system/eddie-rs-helper.service
sudo systemctl daemon-reload
sudo systemctl enable --now eddie-rs-helper.service
```

Reconnectez votre session utilisateur après l’ajout au groupe.

## Utilisation

### Vue d’ensemble des commandes

| Commande | Description |
|---|---|
| `eddie-rs init [--login <login>] [--password-stdin] [--force] [--no-login]` | Écrit les identifiants AirVPN (saisie masquée), puis authentifie |
| `eddie-rs login` | Authentifie et met en cache le manifest et les clés du compte |
| `eddie-rs servers [--country <code>] [--search <texte>] [--limit <n>] [--refresh]` | Liste les serveurs AirVPN dans un tableau, avec filtres |
| `eddie-rs connect <serveur> [--key <nom>] [--port <udp>] [--keep-lan] [--kill-switch]` | Connecte un serveur AirVPN via le helper root |
| `eddie-rs connect --profile <fichier> [--keep-lan] [--kill-switch]` | Connecte avec un profil WireGuard `.conf` local |
| `eddie-rs disconnect` | Supprime le tunnel et restaure DNS, routes et pare-feu |
| `eddie-rs status` | Affiche l’état du tunnel sans dévoiler les clés |
| `eddie-rs validate --profile <fichier>` | Valide un profil `.conf` local sans le connecter |
| `eddie-rs completions <bash\|zsh\|fish>` | Génère le script de completion shell |

Options globales : `--socket <chemin>` (socket Unix du helper, défaut `/run/eddie-rs/helper.sock`) et `--config <fichier>` (configuration AirVPN, défaut `~/.config/eddie-rs/airvpn.toml`, `$XDG_CONFIG_HOME` respecté).

### Premiers pas : `init` et `login`

```bash
eddie-rs init
# Demande le login et le mot de passe AirVPN (saisie masquée, jamais affichée ni journalisée),
# écrit ~/.config/eddie-rs/airvpn-credentials.toml (mode 0600), puis authentifie.
```

Options de `init` :

- `--login <login>` : fournir le login de façon non interactive (obligatoire avec `--password-stdin`) ;
- `--password-stdin` : lire le mot de passe sur stdin au lieu du terminal (pour les scripts) ;
- `--force` : remplacer un fichier d’identifiants existant (sinon `init` refuse) ;
- `--no-login` : écrire uniquement le fichier d’identifiants, sans authentifier ensuite.

```bash
eddie-rs login       # authentifie et met en cache manifest + clés
eddie-rs servers     # liste les serveurs depuis le cache
```

`login` récupère le manifest et le nœud utilisateur **avant toute écriture**, puis les persiste en paire (le nœud utilisateur d’abord, le manifest ensuite) afin de ne jamais mélanger deux générations de cache. La commande affiche un tableau récapitulatif (authentification, noms des clés WireGuard, nombre de serveurs/modes) et avertit lorsque le serveur demande une réauthentification (`force_reauth_ts`).

### Lister les serveurs : `servers`

```bash
eddie-rs servers                    # tous les serveurs du manifest en cache
eddie-rs servers --country de       # filtre sur le code pays (ex. : de, nl, ch)
eddie-rs servers --search aldebaran # sous-chaîne sur le nom ou la ville, insensible à la casse
eddie-rs servers --limit 10         # limite le nombre de lignes affichées
eddie-rs servers --refresh          # recharge le manifest pour affichage seul (jamais persisté)
```

La sortie affiche les ports WireGuard UDP, puis un tableau (serveur, pays, ville, IP d’entrée, état : disponible / indisponible / entrée invalide), puis le compte des serveurs affichés/correspondants/total. `--refresh` n’écrit pas le cache : seule la commande `login` persiste le manifest **et** les clés de la même génération. En mode normal, un manifest périmé (`next_update` dépassé) **bloque** `connect` ; seul `skip_connect_check = true` permet de travailler hors ligne avec un cache ancien.

### Connexion : `connect`

```bash
eddie-rs connect Aldebaran                         # génère le profil et connecte via le helper
eddie-rs connect Aldebaran --key <nom-de-clé> --port 443   # choisit la clé du compte et le port UDP
eddie-rs connect Aldebaran --keep-lan              # garde les sous-réseaux LAN connectés hors tunnel
eddie-rs connect Aldebaran --kill-switch           # active le Network Lock nftables
eddie-rs connect --profile ~/.config/eddie-rs.conf # profil .conf local au lieu d’un serveur AirVPN
eddie-rs status
eddie-rs disconnect
```

Options de `connect` : `--key <nom>` (nom de la clé AirVPN ; défaut : réglage `key` de la configuration, sinon `Default`, sinon l’unique clé disponible ; les clés dupliquées sont refusées), `--port <udp>` (défaut : premier mode WireGuard du manifest), `--keep-lan`, `--kill-switch`. `--profile` est incompatible avec le nom de serveur.

Avant de connecter, le client vérifie que les clés en cache appartiennent au compte configuré, que le manifest est frais, et demande à AirVPN l’autorisation de connexion (`act=connect`, **fail-closed** : identifiants illisibles, erreur réseau ou réponse inattendue bloquent la connexion ; seul le réglage de dépannage explicite `skip_connect_check = true` permet de passer outre).

### Sémantique de `--keep-lan`

Désactivé par défaut. Lorsqu’il est activé :

- le **helper root découvre lui-même les sous-réseaux directement connectés** (`ip -o route show table main scope link`, IPv4 et IPv6) avant tout changement de pare-feu ou de routes ; le client ne fournit aucun préfixe. La découverte est plafonnée à 64 sous-réseaux, dédupliquée, exclut l’interface du tunnel et valide les noms de devices ;
- chaque sous-réseau découvert est ajouté dans la **table de routage dédiée 51820 via son device physique**, si bien que le trafic LAN reste hors tunnel tandis que la route par défaut passe par le tunnel ;
- **le LAN gagne sur correspondance de préfixe exacte** : si un sous-réseau découvert correspond exactement à un `AllowedIP`, aucune route de tunnel n’est ajoutée pour ce préfixe ;
- avec `--kill-switch`, le Network Lock nftables reçoit une **règle accept par sous-réseau découvert** (`oifname != "eddie-rs0" ip/ip6 daddr <sous-réseau> accept`), en plus du loopback, de l’interface du tunnel et du flux WireGuard marqué vers l’endpoint ;
- toutes ces routes sont enregistrées dans l’état root et supprimées à la `disconnect` ; les routes d’origine de la table principale ne sont jamais modifiées.

Seuls les sous-réseaux directement connectés (`scope link`) sont préservés : un LAN joignable via une passerelle ne l’est pas.

### Autres commandes

```bash
eddie-rs validate --profile ~/.config/eddie-rs.conf # valider un profil sans le connecter
eddie-rs status                                     # tableau d’état
eddie-rs disconnect
eddie-rs completions bash | sudo tee /usr/share/bash-completion/completions/eddie-rs
```

`status` distingue quatre états : connecté (handshake récent), interface présente en attente de handshake, déconnecté, et dégradé (ressources résiduelles après un nettoyage en échec — relancer `disconnect`).

**Attention :** le Network Lock applique `policy drop` et n’autorise hors tunnel que le loopback, le flux WireGuard marqué vers l’IP et le port UDP de l’endpoint et — avec `--keep-lan` — les sous-réseaux directement connectés découverts. Il peut couper l’accès au LAN, à DHCP et à d’autres services. Testez d’abord dans un environnement jetable et gardez un moyen de restauration hors tunnel.

## Profils WireGuard locaux

Le profil doit être un fichier régulier vous appartenant, en `0600`, sans lien symbolique :

```bash
cp examples/wg-example.conf ~/.config/eddie-rs.conf
chmod 600 ~/.config/eddie-rs.conf
# Remplacer les valeurs factices par celles du fournisseur.

eddie-rs validate --profile ~/.config/eddie-rs.conf
eddie-rs connect --profile ~/.config/eddie-rs.conf
eddie-rs status
eddie-rs disconnect
```

Pour activer le Network Lock :

```bash
eddie-rs connect --profile ~/.config/eddie-rs.conf --kill-switch
```

## Fournisseur AirVPN (WireGuard uniquement)

Le client reproduit le flux d'Eddie : `act=manifest` pour la liste des serveurs et des modes, `act=user` pour les clés/adresses WireGuard du compte, `act=connect` pour l'autorisation avant connexion, puis génération d'un profil qui passe par **exactement les mêmes validations** que les profils `.conf` locaux et par le même helper root.

### Configuration

`install.sh` copie les fichiers d’exemple dans `~/.config/eddie-rs/`. Pour le faire manuellement :

```bash
mkdir -p ~/.config/eddie-rs
cp examples/airvpn.toml ~/.config/eddie-rs/airvpn.toml
cp examples/airvpn-credentials.toml ~/.config/eddie-rs/airvpn-credentials.toml
chmod 600 ~/.config/eddie-rs/airvpn-credentials.toml
# Éditer le fichier d'identifiants avec vos vrais login/password AirVPN, ou lancer : eddie-rs init
```

Le fichier d'identifiants est refusé s'il est un lien symbolique, s'il ne vous appartient pas ou si ses permissions dépassent `0600`. Le fichier de configuration est lui aussi protégé (`O_NOFOLLOW`, propriétaire utilisateur ou root, pas d'écriture groupe/autres) car il contrôle les URL bootstrap et la clé RSA de confiance. Le cache (`~/.config/eddie-rs/cache/user.xml`) **contient les clés privées WireGuard du compte** : il est écrit en `0600` via un fichier temporaire au nom aléatoire en `O_EXCL` puis renommage atomique, et ne doit pas être partagé ni commité.

### Choix de sécurité sur le bootstrap

Eddie contacte ses bootstrap en HTTP simple avec une enveloppe RSA-4096 + AES-256-CBC **sans MAC**, et accepte une clé RSA remplacée par le manifest distant. Les endpoints AirVPN ne présentent pas de certificat TLS valide pour leurs noms/IP (vérifié), donc HTTPS strict n'y est pas utilisable tel quel. Ce client :

- **épingle la clé RSA-4096 AirVPN** livrée avec Eddie dans le binaire : un attaquant sur le canal HTTP ne peut ni déchiffrer les identifiants ni se faire passer pour le serveur sans casser RSA/AES ;
- **refuse toute rotation de clé proposée par le manifest**, sans exception ni option : une rotation légitime se fait manuellement via `rsa_modulus`/`rsa_exponent` (module de 512 octets exigé) ;
- n'utilise la clé de session AES qu'**une fois par hôte contacté**, ne suit **aucune redirection**, n'accepte que **HTTP 200**, borne la taille des réponses et le nombre de nœuds XML, refuse les DTD et valide le XML déchiffré (syntaxe + sémantique) avant usage ;
- propose `require_tls = true` pour n'utiliser que des URLs `https://` à vérification TLS stricte (pour un bootstrap personnalisé) ;
- applique un **fail-closed** sur `act=connect` : identifiants illisibles, erreur réseau ou réponse inattendue bloquent la connexion (seul `skip_connect_check = true`, réglage explicite de dépannage, permet de passer outre) ;
- envoie `version = "305"` par défaut : c'est la **version protocolaire filtrée par AirVPN** (« Incompatible version » sinon), validée sur le service réel ; à mettre à jour si AirVPN relève la version minimale acceptée. L'identifiant `software` (`eddie-rs_<version>`) n'est pas filtré par le serveur.

Risque résiduel assumé et documenté dans [SECURITY.md](SECURITY.md) : AES-CBC sans MAC reste malléable (la validation XML n'est **pas** une preuve d'authenticité) et le canal HTTP permet le déni de service.

### Différences avec Eddie sur ce flux

- endpoints en IP numérique uniquement : toute entrée `ips_entry` non numérique rend le serveur inutilisable (aucun filtrage silencieux qui décalerait `entry_index`, pas de résolution DNS) ;
- endpoints limités aux IP hors catégories dangereuses : loopback, privé, link-local, broadcast, multicast, ULA et IPv4-mappé sont refusés (les plages de documentation et CGNAT ne sont pas filtrées) ; les adresses d'interface doivent être des IP host `/32` ou `/128`, elles aussi sans loopback, unspecified, multicast ou link-local (adresses privées autorisées, c'est le cas normal dans un tunnel) ;
- XML borné : DTD refusée, 200 000 nœuds et 64 niveaux d'imbrication maximum ;
- `entry_index` est interprété **par famille d'adresses**, comme Eddie, avec `entry_ip_layer` configurable (`ipv4-ipv6` par défaut), et les drapeaux `support_ipv4`/`support_ipv6` explicites sont respectés ;
- le DNS fourni par AirVPN est appliqué par le helper (Eddie le retire de la configuration WireGuard par défaut) ;
- sélection de clé sans repli silencieux : `--key` ou `key` de configuration, sinon `Default`, sinon l'unique clé disponible ; les clés dupliquées sont refusées ;
- `act=connect` **fail-closed** (voir ci-dessus), avec racine `<connect>` exigée, et le cache de clés est lié au compte : un `login` différent des identifiants configurés est refusé, **y compris** avec `skip_connect_check` (qui ne désactive que l'appel réseau) ;
- la fraîcheur du manifest est appliquée (`next_update` : blocage de `connect` en mode normal) et `force_reauth_ts` bloque la génération de profil ;
- le client s'identifie honnêtement comme `eddie-rs_<version>` dans `software` (non filtré par le serveur, constaté sur le service réel) et envoie `version = "305"` par défaut : **c'est la version protocolaire qui est filtrée** par AirVPN (« Incompatible version » sinon), validé sur le service réel ; à mettre à jour si AirVPN relève la version minimale ;
- **validé sur le service réel avec un vrai compte** (VM Fedora 45) : login, manifest réel (252 serveurs, 3 modes WireGuard UDP), génération de profil avec une clé du compte, handshake WireGuard réel, trafic bidirectionnel et sorties IPv4/IPv6 via le serveur choisi (plages AirVPN) ; le DNS AirVPN est appliqué par resolvectl.

## Différences volontaires avec Eddie

- un seul peer et endpoint en IP numérique, sans résolution DNS ;
- DNS obligatoire pour éviter une fuite silencieuse ;
- `AllowedIPs` du profil conservés au lieu d’être écrasés globalement ;
- `FwMark` et table de routage fixes, réservés au helper ;
- policy routing marqué au lieu de reprendre toutes les routes personnalisées d’Eddie ;
- **`--keep-lan` au lieu de routes LAN manuelles** : les sous-réseaux directement connectés sont découverts par le helper root lui-même ;
- **OpenVPN est hors scope** : le projet reste volontairement centré sur WireGuard ;
- pas encore d’attente bloquante du handshake dans `connect`, de GUI, de tunnels SSH/SSL ni de mise à jour automatique.

## Sécurité et limites

Voir [SECURITY.md](SECURITY.md) (version française : [SECURITY.fr.md](SECURITY.fr.md)). Le fonctionnement du noyau, de nftables et de systemd-resolved a été validé dans le namespace E2E fourni **et sur une VM Fedora 45 réelle** (application et nettoyage complets d'un tunnel factice, route par défaut préservée), et le flux AirVPN a été validé contre le **vrai service avec un vrai compte** (login, manifest de 252 serveurs, génération de profil, handshake WireGuard, sorties IPv4/IPv6). Restent à tester en conditions réelles : le Network Lock (`--kill-switch`) sur une machine réelle, NetworkManager et le service systemd durci.

## Licence et attribution

Eddie est Copyright (C) 2014-2026 AirVPN et distribué sous GPLv3. Ce projet est une réécriture indépendante inspirée de son comportement, fournie sous GPLv3 ou version ultérieure. Voir `LICENSE`.
