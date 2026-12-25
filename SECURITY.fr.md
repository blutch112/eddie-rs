# Modèle de sécurité d’eddie-rs

> **Langue :** ce document est également disponible en [anglais](SECURITY.md). L’anglais est la langue par défaut de la documentation ; voir [docs/TRANSLATIONS.md](docs/TRANSLATIONS.md).

## Frontières

1. **Profil utilisateur** : fichier ouvert avec `O_NOFOLLOW`, propriétaire courant, mode `0600`, taille maximale 64 Kio, parseur strict, un peer, clés validées et endpoint IP numérique. Chaque DNS doit être couvert par un `AllowedIPs` de même famille ; loopback est refusé.
2. **IPC** : JSON ligne limité à 64 Kio, un message par connexion, timeout et `SO_PEERCRED`. `allowed_uids` contient exactement un UID ; un client non autorisé est refusé avant lecture de sa requête.
3. **Helper root** : interface `eddie-rs0`, marque `51820`, table `51820`, priorité `32764` et table nftables `inet eddie_rs` fixes. Les ancêtres des chemins sont root et non inscriptibles par le groupe ou les autres. Le socket est supprimé uniquement si son inode est inchangé.
4. **Exécution système** : pas de shell, exécutables canoniques appartenant à root avec ancêtres approuvés, environnement minimal, timeout de 15 secondes et stderr non renvoyé au client. `nft` est découvert paresseusement et requis seulement pour le Network Lock.
5. **Secrets** : structures `Debug` masquées, zéroisation à la destruction et configuration WireGuard dans un `memfd` scellé hérité par `wg`, sans fichier de clés sur disque.
6. **État root** : `state.json` en `0600`, écrit atomiquement avant chaque commande. Il enregistre l’intention puis les routes, règles, le DNS, le pare-feu et le lien à réconcilier. Aucun nettoyage automatique d’une ressource inconnue n’est effectué. Un `flock` sur `helper.lock` interdit deux instances concurrentes.
7. **Bootstrap AirVPN** : clé publique RSA-4096 **épinglée** dans le binaire (taille vérifiée en **bits**, pas en octets encodés), rotation proposée par le manifest refusée sans exception (rotation manuelle uniquement, 4096 bits exigés), une clé de session AES neuve par hôte contacté, aucune redirection HTTP suivie, seul le statut HTTP 200 accepté, taille de réponse plafonnée (4 Mio par défaut, 16 Mio maximum), XML parsé sans DTD ni expansion d'entités avec un plafond de 200 000 nœuds **et 64 niveaux de profondeur** (contrôle itératif), et validé sémantiquement avant de générer un profil. Les identifiants et le cache (`user.xml` contenant les clés privées) sont lus avec `O_NOFOLLOW`, propriétaire courant et mode `0600` obligatoire, dans un `Zeroizing<Vec<u8>>` dès la lecture ; le fichier de configuration (qui contrôle URL bootstrap et clé RSA) est lu avec `O_NOFOLLOW`, propriétaire utilisateur ou root et sans écriture groupe/autres. Les répertoires parents doivent appartenir à l'utilisateur (ou à root pour la configuration) et ne pas être inscriptibles par le groupe ou les autres. Les écritures utilisent un fichier temporaire au nom aléatoire en `O_CREAT|O_EXCL|O_NOFOLLOW`, forcé en `0600` après `fstat`, puis renommage atomique ; un répertoire existant n'est jamais chmod-dé. Les secrets sont zéroisés (`Zeroizing`, `Drop`), leurs `Debug` sont masqués et les erreurs TOML des identifiants ne reproduisent aucun extrait source.

## Bootstrap AirVPN : risques résiduels assumés

Le protocole d'Eddie repose sur HTTP sans TLS avec enveloppe RSA PKCS#1 v1.5 + AES-256-CBC **sans MAC**, la même clé et le même IV dans les deux sens. Les endpoints AirVPN ne présentant pas de certificat valide pour leurs noms/IP, HTTPS strict n'y est pas utilisable tel quel (constat vérifié). Les choix du client :

- **Ce qui est protégé** : la clé RSA étant épinglée, un attaquant actif sur le canal HTTP ne peut pas déchiffrer les identifiants (ils sont dans `D`, chiffré avec une clé de session enveloppée pour la vraie clé AirVPN) ni forger une réponse arbitraire sans casser RSA ou AES. La faille d'Eddie qui acceptait une **nouvelle clé RSA venue du manifest** est fermée : toute rotation est refusée, donc un attaquant ne peut pas substituer sa propre clé pour récupérer les identifiants lors d'un prochain login.
- **Ce qui reste risqué** : AES-CBC sans MAC est malléable et la **validation XML n'est pas une preuve d'authenticité** (des modifications ciblées du XML déchiffré ne sont pas détectables cryptographiquement ; le parsing strict, les plafonds et les validations du profil réduisent l'impact sans l'éliminer) ; un attaquant sur le chemin peut bloquer ou corrompre les réponses (déni de service) ; la confidentialité repose sur RSA PKCS#1 v1.5 et AES-CBC, pas sur TLS. Une évolution vers AEAD avec nonces distincts par direction nécessiterait un changement côté serveur AirVPN.
- **Options** : `require_tls = true` n'utilise que des URLs `https://` avec vérification TLS stricte (bootstrap personnalisé) ; une rotation légitime de clé se fait manuellement avec `rsa_modulus`/`rsa_exponent` (RSA-4096 exigé).
- **`act=connect` fail-closed** : contrairement à Eddie (qui ignore volontairement les échecs), identifiants illisibles, erreur réseau, XML invalide ou racine inattendue **bloquent** la connexion ; seul un refus explicite du serveur (`message`) était déjà bloquant. Le réglage `skip_connect_check = true` ne désactive que l'appel réseau : la comparaison du login du cache avec les identifiants reste effectuée lorsque ceux-ci sont lisibles. Ce contrôle n'est de toute façon pas une barrière de sécurité : le handshake WireGuard reste le seul mécanisme effectif.
- **Cache** : le manifest et le nœud utilisateur sont récupérés avant toute écriture, l'utilisateur est écrit avant le manifest, et `servers --refresh` ne persiste plus un manifest seul (affichage uniquement) : le cache n'est écrit que par `login`, en paire. Fenêtre résiduelle documentée : un crash entre les deux écritures peut laisser une paire mixte, atténuée par la comparaison du login et `force_reauth_ts`. `force_reauth_ts` bloque la génération de profil et `next_update` **bloque `connect`** en mode normal (calcul en i128 sans débordement) ; seul `skip_connect_check` autorise un cache périmé hors ligne.
- **Validation des adresses** : endpoints sans loopback, privé, link-local, broadcast, multicast, ULA ni IPv4-mappé (plages de documentation/CGNAT non filtrées, choix documenté) ; adresses d'interface en `/32` ou `/128` sans loopback, unspecified, multicast ni link-local ; entrées `ips_entry` non numériques = serveur inutilisable ; drapeaux `support_ipv4`/`support_ipv6` respectés.
- **Limites acceptées et documentées** : la résolution des composants intermédiaires des chemins parents reste celle du noyau (pas d'`openat2`/`RESOLVE_NO_SYMLINKS` à ce stade ; l'exploitation suppose un attaquant local ayant déjà les droits d'écriture dans les ancêtres) ; le timing du padding CBC n'offre pas d'oracle distant démontrable (clé de session neuve par tentative, erreurs génériques) ; le login reste visible dans les `Debug` (ce n'est pas un secret au sens du mot de passe).
- **Validation sur le service réel avec un vrai compte (VM Fedora 45)** : login réussi, manifest réel de 252 serveurs et 3 modes WireGuard UDP, profil généré avec une clé du compte, handshake WireGuard réel avec trafic bidirectionnel, sorties IPv4 et IPv6 via AirVPN et DNS AirVPN appliqué. Auparavant, avec des identifiants factices : enveloppe RSA/AES acceptée, `version = "305"` exigé (« Incompatible version » sinon), `software` non filtré, authentification atteinte (« Wrong login/password »). Le helper a aussi été validé sur cette VM (application et nettoyage d'un tunnel factice borné, route par défaut et connectivité préservées).
- **Limites restantes** : pas de test du Network Lock (`--kill-switch`) sur VM réelle (risque de coupure) ni de NetworkManager. Les exceptions LAN dans le tunnel complet sont désormais gérées par `--keep-lan` (voir ci-dessous), couvert par les tests unitaires et le scénario E2E en namespace ; il n'a pas été exercé sur la VM réelle.

## Routage et rollback

Toutes les routes `AllowedIPs` sont ajoutées avec `ip route add` dans la table dédiée `51820`, jamais avec `replace` dans la table principale. Les paquets WireGuard marqués `0xca6c` contournent cette table et conservent leur route physique d’origine, même si un `AllowedIPs` chevauche l’endpoint.

En cas d’échec, le helper tente de supprimer uniquement les ressources enregistrées. Le Network Lock est supprimé en dernier : si une étape critique échoue, le lien et le pare-feu sont conservés pour éviter un retour silencieux au réseau normal. Les erreurs Apply, rollback et persistance sont agrégées sans court-circuit, l’état `degraded` est conservé et `disconnect` doit être relancé.

## Network Lock

Le Network Lock est désactivé par défaut. Lorsqu’il est demandé, une seule transaction `nft -f -` installe une chaîne `output` avec `policy drop` avant les routes et le DNS. Elle autorise seulement :

- loopback ;
- l’interface `eddie-rs0` ;
- hors tunnel, le flux avec marque `0xca6c`, vers l’IP de l’endpoint et son port UDP exact ;
- avec `--keep-lan`, chaque sous-réseau directement connecté découvert par le helper (`ip`/`ip6 daddr <subnet> accept`).

Cela peut interrompre LAN, DHCP et autres communications. La suppression rétablit d’abord nftables et le DNS, puis supprime les routes, règles et le lien enregistrés.

## `--keep-lan`

Désactivé par défaut. Lorsqu’il est demandé, le **helper root découvre lui-même les sous-réseaux directement connectés** : `ip -o route show table main scope link` pour IPv4 et IPv6, avant tout changement de pare-feu ou de routes ; le client ne fournit aucun préfixe. La découverte est plafonnée à 64 sous-réseaux (refusée au-delà), dédupliquée, exclut l’interface du tunnel et valide les noms de devices (alphanumériques, `_`, `-`, `.`, 64 caractères maximum) ; les routes par défaut et les lignes sans `dev` sont ignorées.

Chaque sous-réseau découvert est ajouté dans la table dédiée `51820` via son device physique, et **gagne sur correspondance de préfixe exacte** avec un `AllowedIP` (aucune route de tunnel n’est ajoutée pour ce préfixe). Avec le Network Lock, une règle nftables accept est ajoutée par sous-réseau découvert. Toutes ces routes sont enregistrées dans `state.json` et supprimées à la `disconnect` ; la table principale n’est jamais modifiée. Seules les routes `scope link` sont considérées : un LAN joignable via une passerelle (non directement connecté) n’est pas préservé.

## Sélection automatique du serveur

`connect` sans nom de serveur (ou avec un code pays de 2 lettres) sélectionne un serveur automatiquement. Propriétés de sécurité :

- les candidats sont restreints aux serveurs utilisables (IP d’entrée numériques valides, non signalés comme fermés) ; la validation d’endpoint existante s’applique inchangée au serveur sélectionné ;
- la sonde de latence utilise le binaire `ping` système trouvé dans `PATH`, exécuté **sans shell**, avec **des IP numériques uniquement** (pas d’injection d’options : l’IP est parsée en `IpAddr` avant usage), un nombre de sondes borné et un timeout strict de 8 secondes par sonde ; la sonde s’exécute en utilisateur non privilégié et ne nécessite pas root ;
- la liste restreinte est plafonnée à 12 serveurs et les sondes s’exécutent concurremment, si bien que la sélection reste bornée dans le temps ;
- sans `ping`, ou si toutes les sondes échouent, une heuristique de charge (moins d’utilisateurs, puis score de base) est utilisée — attributs du manifest uniquement, aucune action réseau ;
- l’autorisation AirVPN `act=connect` et tous les contrôles fail-closed s’appliquent toujours au serveur sélectionné, exactement comme pour un nom explicite.

## Clé par défaut, données du compte et installation des completions

- `profiles default <name>` valide le nom contre les clés du compte en cache, puis réécrit la configuration avec `toml_edit` (autres réglages et commentaires préservés) via le même chemin d’écriture protégé que les identifiants : mode `0600`, pas de suivi de lien symbolique, fichier temporaire au nom aléatoire en `O_EXCL`, renommage atomique. Le fichier de configuration conserve ses protections de lecture (`O_NOFOLLOW`, propriétaire utilisateur ou root, pas d’écriture groupe/autres).
- `account` et `profiles` ne font que lire le nœud utilisateur en cache ; les clés privées et prépartagées ne sont jamais affichées (leur `Debug` reste masqué).
- `completions <shell> --install` n’écrit qu’un script de completion généré dans des répertoires système fixes et bien connus (sondés par distribution) ou des répertoires utilisateur ; l’installation système ré-exécute le même binaire via `sudo` avec les arguments d’origine, et le fichier installé est en mode `0644`. `--user` ne nécessite aucun privilège.

## Journalisation et internationalisation

- La journalisation (`-v`, `--log-file`) n’inclut jamais d’identifiants, de clés privées/prépartagées, de corps XML ou de charges IPC : seulement des hôtes, temporisations, comptes et décisions de sélection. Le fichier de journal est créé en mode ajout avec permissions forcées à `0600`, même s’il existait déjà.
- Les traductions sont un catalogue à correspondance exacte : une chaîne manquante ou dynamique retombe sur l’anglais. Les entrées de catalogue sont des données, pas du code ; elles ne peuvent pas altérer le flot de contrôle. Les messages de journal restent volontairement en anglais simple (langage canonique de débogage) et ne sont pas traduits.

## Validation effectuée et limites

- Les tests unitaires, CLI et d’intégration passent sous Podman (voir `scripts/podman-test.sh`) ; Clippy passe avec `-D warnings` et `cargo fmt --check` est propre. Les mêmes vérifications tournent en CI à chaque push et pull request (`.github/workflows/ci.yml`).
- Le script E2E valide dans un namespace jetable la création WireGuard, les adresses IPv4/IPv6, le policy routing dédié, resolved, la transaction nftables et le nettoyage.
- Le E2E vérifie aussi qu’une route LAN préexistante chevauchant `AllowedIPs` reste dans la table principale pendant et après le tunnel, et qu’un scénario `--keep-lan --kill-switch` copie le sous-réseau connecté dans la table dédiée via son device physique, l’autorise dans nftables, et supprime la copie à la déconnexion tandis que la route d’origine reste intacte.
- Le module AirVPN est validé par des fixtures et un **serveur mock** qui ouvre l'enveloppe RSA, déchiffre les paramètres (`act`, `login`, `password`, `software`…) et chiffre ses réponses avec la clé de session du client, y compris **à travers un vrai serveur HTTP local** pour couvrir le transport ; les tests couvrent aussi les vecteurs NIST AES-256-CBC, le padding, les réponses corrompues ou trop grandes, les redirections, les rotations RSA refusées, les permissions de fichiers et de répertoires, les fuites de secrets dans `Debug` et les erreurs TOML, les profils générés invalides (endpoint loopback/privé/link-local/mappé, DNS absent, clés invalides, préfixe d'interface non host) et le fail-closed de `act=connect`.
- Une revue indépendante du module a conduit à corriger : fail-open de `act=connect`, `Debug` exposant les secrets, extraits source dans les erreurs TOML, lecture de configuration non protégée, écriture de cache perfectible, fraîcheur du cache absente, entrées `ips_entry` filtrées silencieusement et validation d'endpoint incomplète.
- **Validation avec un vrai compte sur une VM Fedora 45** : login, manifest réel (252 serveurs), génération de profil, handshake WireGuard réel avec trafic bidirectionnel, sorties IPv4/IPv6 et DNS AirVPN appliqué ; application et nettoyage du helper validés sur la même VM.
- Restent à valider sur une machine jetable : le Network Lock (`--kill-switch`) en conditions réelles, NetworkManager et le service systemd durci.
- Le helper séquentiel évite les courses entre ses propres clients, mais ne protège pas contre un autre administrateur root modifiant les mêmes ressources.
- Rust ne corrige pas à lui seul les erreurs logiques ou de configuration.

## Signalement

Ne publiez pas de profil contenant une vraie clé privée. Fournissez un profil factice et les lignes de code concernées.
