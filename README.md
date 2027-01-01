# KeeWeb — réécriture Rust

Gestionnaire de mots de passe compatible KeePass, local-first, avec trois usages :
client natif de bureau, sauvegarde/restauration de coffres chiffrés, extension Chrome.

Le fork JS/Electron d'origine n'est plus développé ici : il reste consultable sur
`master` et sur `reference/keeweb-origine`, figé au commit `e6df2162` du 9 juin 2022
(base du fork). Aucun code postérieur à cette base n'est repris.

## État

| Composant | État |
|---|---|
| `crates/vault-core` | lecture KDBX 3.1/4.0/4.1 ; écriture en cours |
| `crates/vault-storage` | écriture atomique, permissions privées |
| `crates/vault-backup` | snapshots chiffrés, rétention, restauration non destructive |
| `crates/vault-protocol` | contrats IPC v1, validation stricte |
| `crates/vault-security` | appairage, types de secrets zéroïsés |
| application Tauri (`src-tauri/`, `ui/`) | en cours |
| extension Chrome | à venir |

La conception (ADR, architecture, modèle de menaces, contrats) est dans
[`docs/rewrite/`](docs/rewrite/). Le suivi du chantier est l'epic #6.

## Construire et tester

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Les tests utilisent des coffres synthétiques, à générer avant `cargo test` :

```sh
npm install --prefix fixtures --ignore-scripts --no-package-lock --no-audit --no-fund
node fixtures/generate.cjs
node tests/roundtrip/generate.cjs
```

Détail dans [`fixtures/README.md`](fixtures/README.md). Aucun coffre réel ne sert de
test.

## Branches

- `rewrite/rust` : branche par défaut, chantier Rust.
- `master`, `reference/keeweb-origine` : code historique JS/Electron, non modifié.
