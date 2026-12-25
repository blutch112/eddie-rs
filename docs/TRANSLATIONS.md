# Translating the documentation

## Default language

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
