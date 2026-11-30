# ADR 0001 — Périmètre, stack et stratégie Git

- Statut : proposé (validation Chris)
- Date : 2026-11-30
- Epic : [#6](https://github.com/didlawowo/keeweb/issues/6)

## Contexte

Le dépôt porte aujourd'hui KeeWeb 1.18.7, application web et Electron écrite en
JavaScript, avec un historique d'upstream de plus de 3 800 commits et un outillage de
build Grunt/webpack. L'audit de sécurité ([#4](https://github.com/didlawowo/keeweb/issues/4))
et l'epic #6 actent que l'on ne cherche plus à durcir cette base : on la remplace.

Le produit visé est plus petit que KeeWeb : un client lourd natif, des sauvegardes de
coffres déjà chiffrés, et une extension Chrome qui remplit les formulaires sans jamais
stocker de secret dans le navigateur.

## Décisions

1. **Rust, dans ce dépôt, à partir du KeeWeb d'origine.** Le chantier vit dans
   `didlawowo/keeweb`, sur `rewrite/rust`, créée depuis `e6df2162` (9 juin 2022) : la
   base exacte du fork, figée sur `reference/keeweb-origine`. Sont exclus les correctifs
   Snyk et le lot dependabot du fork (2023) ainsi que les versions upstream 1.18.8 et
   1.18.9 (2026) : ni comme base de code, ni comme référence de comportement.
   `master` reste la branche par défaut et garde le fork tel qu'il est ; `legacy-electron`
   est posé dessus pour conserver l'historique si `master` est remplacé. Le remplacement
   de `master` se décide en P9, après recette et audit.

2. **Workspace Cargo multi-crates** (`vault-core`, `vault-storage`, `vault-backup`,
   `vault-security`, `vault-protocol`, `native-messaging`, `desktop`), plus l'extension
   TypeScript hors workspace. Les frontières sont décrites dans
   [architecture.md](../architecture.md).

3. **Coquille Tauri 2, interface web embarquée.** Le backend est Rust ; l'interface est
   une application web (TypeScript) rendue dans la WebView système par Tauri 2.13
   (Apache-2.0 OR MIT, MSRV 1.92). Pas d'Electron, pas de serveur HTTP local, aucun
   contenu distant. Décision de Chris du 2026-11-30, qui remplace l'interface native
   `egui` proposée dans la première version de cet ADR : le WebView est donc assumé,
   avec les contreparties listées plus bas.

4. **Format KDBX délégué à la crate `keepass`** (licence MIT, projet `sseemayer/keepass-rs`),
   sur laquelle nous contribuons plutôt que de forker. Aucune primitive cryptographique
   n'est écrite dans le dépôt ; l'écriture KDBX 4.1 est une fonctionnalité expérimentale
   de la crate, à valider en P1 puis à sécuriser en amont.

5. **Extension Chrome MV3 en TypeScript**, sans coffre ni secret persistant côté
   navigateur. Elle ne parle qu'au host Native Messaging, qui relaie à l'application
   déverrouillée ; elle ne déchiffre jamais rien.

6. **Local-first, sans réseau obligatoire.** Aucune télémétrie, aucune connexion
   entrante, aucun service cloud. Les seules sorties réseau sont les destinations de
   sauvegarde explicitement configurées (SFTP/S3 en option, après le disque local et le
   NAS monté).

7. **Sauvegardes de snapshots chiffrés.** Le coffre n'est pas déchiffré pour être
   sauvegardé : on copie un KDBX déjà chiffré, avec écriture atomique, versionnement,
   vérification d'intégrité et restauration testée.

## Alternatives écartées

- **Réutiliser l'interface web de KeeWeb telle quelle dans Tauri.** Écarté : la refonte
  de l'interface reste à faire, on ne porte ni les plugins, ni les thèmes, ni le service
  worker de l'ancienne application.
- **Interface native `egui`/`eframe`.** Première proposition de cet ADR, remplacée par la
  décision de Chris du 2026-11-30 en faveur de Tauri : l'interface web réutilise des
  compétences et des composants déjà maîtrisés, au prix d'une WebView.
- **Tout en Rust avec une UI web compilée en WASM.** Même problème de surface, plus un
  pont WASM à sécuriser.
- **Réécrire le format KDBX nous-mêmes.** Écarté sans discussion : primitives maison
  et parsing d'un format binaire de sécurité.
- **Forker KeeWeb en gardant l'upstream.** Le code applicatif est en JS ; chaque
  correctif de sécurité d'upstream resterait un portage manuel.

## Conséquences

- La MSRV est dictée par la crate la plus exigeante (`tauri` 2.13 : 1.92, `keepass` 0.18 :
  1.89). Elle est fixée en P1 et vérifiée en CI.
- Tauri impose la WebView système : la surface d'attaque grandit (XSS dans l'interface,
  contenu distant, WebView non corrigée par nous). Les contreparties sont obligatoires :
  CSP stricte, aucun contenu distant, `devtools` désactivés en release, capabilities
  Tauri minimales, et aucune donnée utilisateur rendue en HTML brut.
- La CI du workspace doit installer les dépendances système de Tauri (Linux :
  `libwebkit2gtk-4.1-dev`, `librsvg2-dev`, `patchelf`) ; le runner interne doit pouvoir
  les installer, sinon le lot T4 le signale au lieu d'affaiblir le contrôle.
- L'écriture KDBX 4.1 dépend d'une fonctionnalité expérimentale : P1 doit prouver un
  round-trip sans perte avec KeePassXC avant que P2 ne construise dessus. Si la crate ne
  suffit pas, l'écriture est isolée derrière un trait de `vault-core` pour être remplacée
  sans toucher à l'interface.
- Le produit abandonne le client web, les plugins et les thèmes : c'est un choix assumé
  de l'epic, pas une régression à rattraper.
- La compatibilité KDBX 3.1 (ouverture) reste à confirmer ; l'écriture se limite aux
  formats que la crate sait produire.
- `rewrite/rust` et `master` divergent : `master` porte les 7 commits Snyk/dependabot de
  2023 (`package.json`, `package-lock.json`). Le remplacement de `master` en P9 est donc
  un remplacement délibéré, jamais un merge automatique ; aucun de ces commits n'est
  repris par le chantier.

## Points de validation attendus de Chris

- Framework du frontend Tauri (proposition : TypeScript sans framework, ou Svelte pour
  limiter le paquet et la surface).
- Cibles de la première release : Linux seul, ou Linux + macOS + Windows dès P8.
- Destination par défaut des sauvegardes : disque local, NAS monté, ou les deux.
