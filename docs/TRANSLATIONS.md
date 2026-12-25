# Translating eddie-rs (application and documentation)

## Application strings (runtime i18n)

**English is the source language of the application.** Every user-facing
string in the code is written in English and wrapped with `tr!("...")` or
`trf!("... {0} ...", arg)`; see `src/i18n.rs` and `CONTRIBUTING.md`.

The language is detected once at startup, in order: `EDDIE_RS_LANG`, `LC_ALL`,
`LC_MESSAGES`, `LANG`. Values starting with `fr` select French; anything else
(including unset) selects English.

Translations are **exact-match catalogs** in `src/i18n/catalog/`:

| File | Area |
| --- | --- |
| `fr_main.rs` | CLI (`src/main.rs`), server selection, completion installation |
| `fr_airvpn.rs` | AirVPN module (`src/airvpn/`) |
| `fr_helper.rs` | root helper, IPC, client, profiles, error prefixes |

Each entry is a `(english, french)` pair. The lookup is exact: a string missing
from the catalog, or a dynamic string, gracefully falls back to English.
Helper messages travel over IPC and are translated on the client side by
exact match only; dynamic helper messages therefore stay in English.

To add a language:

1. Copy a catalog file, e.g. `src/i18n/catalog/fr_main.rs` to
   `src/i18n/catalog/de_main.rs`, and translate the second element of each
   pair (keep the English keys and the `{0}` placeholders untouched).
2. Register the module in `src/i18n/catalog.rs` and chain it in `lookup()`.
3. Extend language detection in `src/i18n.rs` (`detect_value`).
4. Add a test in `src/i18n.rs` and update this table.

## Documentation

**English is the default documentation language.** The authoritative sources are
`README.md` and `SECURITY.md` at the repository root. When a translation and the
English source disagree, the English version wins.

## Adding a translation

1. Create `README.<lang>.md` and/or `SECURITY.<lang>.md` at the repository root,
   where `<lang>` is the ISO 639-1 language code — for example `README.fr.md`
   and `SECURITY.fr.md` for French, `README.de.md` for German.
2. Translate the full content of the corresponding English file, keeping code
   blocks, command examples, table structure and links identical (only prose is
   translated).
3. Add a short language note at the top of each README you translate, linking to
   the other language versions and to this file, e.g.:

   > **Language:** this documentation is also available in [French](README.fr.md).
   > English is the default documentation language; see
   > [docs/TRANSLATIONS.md](docs/TRANSLATIONS.md) to add a translation.

4. Optionally translate this guide as `docs/TRANSLATIONS.<lang>.md`.

## Keeping translations up to date

Translations **must track the English source**: when `README.md` or
`SECURITY.md` changes, update the corresponding `*.<lang>.md` files in the same
change (same pull request). A translation that lags behind the English source is
considered stale and should be updated or removed rather than left misleading.

---

## Traduire la documentation (résumé en français)

**L’anglais est la langue par défaut** : `README.md` et `SECURITY.md` à la racine
du dépôt sont les sources faisant autorité. Pour ajouter une traduction, créez
`README.<lang>.md` et/ou `SECURITY.<lang>.md` à la racine (code ISO 639-1, ex.
`README.fr.md`), traduisez le contenu complet en conservant blocs de code,
exemples de commandes, tableaux et liens, et ajoutez une courte note de langue en
haut de chaque README traduit pointant vers les autres versions et vers ce
fichier. **Les traductions doivent suivre la source anglaise** : toute
modification de `README.md` ou `SECURITY.md` doit être répercutée dans les
traductions dans le même changement. En cas de divergence, la version anglaise
prevaut.

---

## Chaînes de l’application (i18n à l’exécution) — résumé en français

**L’anglais est la langue source de l’application.** Chaque chaîne affichée à
l’utilisateur est écrite en anglais dans le code et enveloppée avec `tr!("...")`
ou `trf!("... {0} ...", arg)` ; voir `src/i18n.rs` et `CONTRIBUTING.md`.

La langue est détectée une fois au démarrage, dans l’ordre : `EDDIE_RS_LANG`,
`LC_ALL`, `LC_MESSAGES`, `LANG`. Les valeurs commençant par `fr` sélectionnent le
français ; toute autre valeur (y compris non définie) sélectionne l’anglais.

Les traductions sont des **catalogues à correspondance exacte** dans
`src/i18n/catalog/` : `fr_main.rs` (CLI `src/main.rs`, sélection de serveur,
installation des completions), `fr_airvpn.rs` (module AirVPN `src/airvpn/`) et
`fr_helper.rs` (helper root, IPC, client, profils, préfixes d’erreur). Chaque
entrée est une paire `(anglais, français)` ; la recherche est exacte : une
chaîne absente du catalogue, ou dynamique, retombe sur l’anglais. Les messages
du helper voyagent par IPC et sont traduits côté client par correspondance
exacte uniquement ; les messages dynamiques du helper restent donc en anglais.

Pour ajouter une langue : copier un fichier de catalogue (ex.
`src/i18n/catalog/fr_main.rs` vers `src/i18n/catalog/de_main.rs`) et traduire le
second élément de chaque paire (garder les clés anglaises et les placeholders
`{0}` intacts), enregistrer le module dans `src/i18n/catalog.rs` et le chaîner
dans `lookup()`, étendre la détection de langue dans `src/i18n.rs`
(`detect_value`), ajouter un test dans `src/i18n.rs` et mettre à jour le
tableau.
