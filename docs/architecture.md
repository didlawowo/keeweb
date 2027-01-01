# Architecture de KeeWeb

KeeWeb est en cours de réécriture en Rust, avec un stockage local et une interface de
bureau Tauri 2. La branche `rewrite/rust` porte ce chantier ; le code JavaScript/Electron
historique reste sur `master`.

## Workspace Cargo

Le workspace racine (`Cargo.toml`) regroupe les crates suivantes :

- `crates/vault-core` : modèle du coffre et lecture/écriture KDBX ;
- `crates/vault-storage` : accès aux fichiers, verrouillage et écriture atomique ;
- `crates/vault-backup` : snapshots chiffrés, rétention et restauration ;
- `crates/vault-security` : secrets, appairage et politiques de sécurité ;
- `crates/vault-protocol` : contrats et validation des messages IPC ;
- `crates/native-messaging` : host stdio pour Native Messaging ;
- `src-tauri` : application de bureau (`keeweb-desktop`), commandes Tauri et socket local.

L'interface est dans `ui/`. `src-tauri/tauri.conf.json` utilise `ui/web` comme
`frontendDist` : l'application charge `ui/web/main.js`. `ui/main.ts` en est la
source typée ; aucune étape de build ne la compile, les deux fichiers se modifient
ensemble.

## Frontières

- `vault-core` ne dépend d'aucune autre crate du workspace et ne connaît ni l'interface,
  ni le socket, ni l'extension.
- `src-tauri` orchestre les commandes Tauri et les accès aux crates ; la WebView ne lit
  pas directement les fichiers du coffre.
- `native-messaging` relaie des messages bornés via le socket local, sans déchiffrer le
  coffre.
- Les secrets restent dans les types de `vault-security` et ne sont pas journalisés.

## Contrôles et conception

Le workflow `.github/workflows/ci.yml` exécute les contrôles Rust, la politique de
dépendances, le SBOM et les tests de fuzzing. Les fixtures synthétiques sont dans
`fixtures/`.

La conception détaillée, les ADR, le modèle de menaces et les contrats sont dans
[`docs/rewrite/`](rewrite/README.md), notamment
[`docs/rewrite/architecture.md`](rewrite/architecture.md).
