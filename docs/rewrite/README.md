# Réécriture Rust de KeeWeb — état du chantier

Suivi du chantier défini par l'epic
[#6](https://github.com/didlawowo/keeweb/issues/6) : remplacer KeeWeb/Electron par un
gestionnaire de mots de passe natif Rust, local-first, compatible KeePass/KDBX, avec
trois usages seulement — client lourd, sauvegarde/restauration, extension Chrome.

Ce dossier porte la conception (lot P0). Le code arrive avec P1.

## Stratégie Git

| Branche | Rôle |
|---|---|
| `master` | branche historique, conservée mais plus par défaut : fork JS/Electron, avec ses correctifs Snyk et dependabot de 2023 |
| `reference/keeweb-origine` | le code d'origine du fork, figé à `e6df2162` (voir ci-dessous) |
| `legacy-electron` | pointeur sur `master` au démarrage du chantier, pour garder l'historique lisible si `master` est un jour remplacé |
| `rewrite/rust` | branche par défaut du dépôt depuis le 2026-12-01 : chantier Rust, créée depuis `reference/keeweb-origine` |
| `docs/…`, `feat/…` | branches de travail, une par lot ou par sujet |

## Référence de comportement

Le point de départ est **KeeWeb v1.18.7, commit upstream `e6df2162` du 9 juin 2022** :
la base exacte du fork `didlawowo/keeweb`, figée sur `reference/keeweb-origine`.

Sont exclus volontairement, comme base de code et comme référence de comportement :

- les correctifs Snyk et le lot dependabot appliqués au fork en 2023 ;
- les versions upstream 1.18.8 et 1.18.9 (2026), absentes du fork.

Autrement dit : ce que KeeWeb savait faire à ce commit est la cible fonctionnelle ; ce
qui est arrivé après ne s'ajoute pas au périmètre.

`master` ne change pas de défaut et ne reçoit rien du chantier tant que P9 (recette et
audit) n'est pas passé. Le remplacement de `master` est une décision de Chris, pas une
conséquence automatique d'un merge.

## Lots et ordre de fusion

| Lot | Contenu | Dépend de |
|---|---|---|
| P0 | ADR, threat model, architecture, contrats, étude des bibliothèques, fixtures | — |
| P1 | Moteur KDBX : lecture/écriture, entrées/groupes, historique, pièces jointes | P0 |
| P2 | Client natif : déverrouillage, CRUD, recherche, générateur, TOTP, verrouillage auto, presse-papiers minuté | P1 |
| P3 | Sauvegarde/restauration : snapshots chiffrés, destinations locales/NAS, rétention, vérification | P1 |
| P4 | IPC local et host Native Messaging : messages bornés, schéma strict, appairage, révocation | P2 |
| P5 | Extension Chrome MV3 : autofill déclenché, correspondance d'origine, enregistrement confirmé | P4 |
| P6 | Sécurité transversale : zeroize/secrecy, pas de secret en log, `unsafe` interdit par défaut, revue des dépendances | P1 (puis continu) |
| P7 | CI : fmt, clippy, tests, cargo-audit, cargo-deny, SBOM, fuzzing, analyse de l'extension | P1 |
| P8 | Packaging Linux/macOS/Windows, installation du host Chrome, signatures et provenance | P2 |
| P9 | Recette avec coffres synthétiques, compatibilité KeePass/KeePassXC, restauration, audit indépendant | P2–P8 |

P6 et P7 démarrent en parallèle de P1 et ne se terminent jamais : chaque lot qui ajoute
du code passe leurs contrôles.

## Ce qui est décidé, proposé, ouvert

- Décidé (epic #6) : natif Rust, pas d'Electron ni de serveur HTTP local, pas de
  télémétrie, pas de client web, extension Chrome MV3 en TypeScript, sauvegardes de
  snapshots déjà chiffrés.
- Décidé par Chris le 2026-11-30 : coquille **Tauri 2** (interface web TypeScript dans
  la WebView système, backend Rust) à la place de l'interface native `egui`.
- Proposé, à valider : crate `keepass` pour le format, cibles Linux/macOS/Windows, NAS
  local en premier pour les sauvegardes, framework du frontend Tauri.
- Ouvert : modèle exact de l'appairage extension ↔ application, rétention par défaut
  des sauvegardes, politique de mise à jour, et le niveau de compatibilité KDBX 3.1
  attendu.

## Écart CI : runners hébergés

Le workflow `Rust CI` tourne sur `ubuntu-24.04`, un runner GitHub-hosted, alors que la
règle du socle impose un runner interne. Décision de Chris du 2026-11-30, motivée :

- le dépôt est **public** : les minutes de runner standard y sont gratuites, et le job
  complet dure une vingtaine de secondes ;
- un runner interne consomme des ressources du cluster et, les nœuds étant éteints une
  partie du temps, laisserait les PR en file d'attente au lieu de les vérifier ;
- le job ne manipule aucun secret : uniquement `GITHUB_TOKEN` en lecture.

Conditions de retour à la règle : si le dépôt devient privé, si un job a besoin d'un
runner plus gros ou d'un accès au cluster, ou si le temps de CI devient significatif.
L'entrée `keeweb` dans `ci-dispatcher` reste alors le préalable, suivi du basculement de
`runs-on`.

## Fixtures synthétiques (définies ici, créées en P1)

Aucun coffre réel ne sert de test. Jeu minimal :

- KDBX 3.1, 4.0 et 4.1, chacun avec Argon2d, Argon2id et AES-KDF ;
- coffre vide, coffre à un groupe/une entrée, coffre à 10 000 entrées ;
- entrées avec historique, pièces jointes, champs protégés, TOTP, champs personnalisés,
  entrées récyclées ;
- fichiers altérés : en-tête corrompu, HMAC invalide, bloc tronqué, longueur annoncée
  supérieure au fichier, KDF aux paramètres absurdes (protection contre les ressources) ;
- coffre scellé par mot de passe seul, par clé seule, par les deux.

Les fixtures sont générées par un script du dépôt, versionnées (petites) ou
reproductibles, et vérifiées par un round-trip KeePassXC en CI quand l'outil est
disponible.

## Documents

- [ADR 0001 — périmètre, stack, stratégie Git](adr/0001-perimetre-stack-et-strategie-git.md)
- [Étude des bibliothèques](etude-bibliotheques.md)
- [Architecture](architecture.md)
- [Modèle de menaces](menaces.md)
- [Contrat IPC local v1](contrats/ipc-v1.md)
- [Contrat Native Messaging v1](contrats/native-messaging-v1.md)
