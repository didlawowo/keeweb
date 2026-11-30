# Étude des bibliothèques (lot P0)

Faits relevés sur crates.io et les dépôts amont le 2026-11-30. Les licences sont
vérifiées au niveau de la version publiée ; l'analyse de vulnérabilités
(`cargo-audit`, `cargo-deny`, SBOM) appartient à P7 et n'est pas faite ici.

Politique de licence : MIT ou Apache-2.0 uniquement pour ce qui est lié dans un binaire
distribué. Une licence copyleft (GPL, AGPL) est écartée pour un gestionnaire de mots de
passe distribué.

## Format KDBX

| Crate | Version | Publiée | Licence | Téléchargements | MSRV |
|---|---|---|---|---|---|
| `keepass` (dépôt `sseemayer/keepass-rs`) | 0.18.5 | 2026-11-30 | MIT | ≈1,0 M | 1.89 |
| `keepass-rs` (dépôt `meission/keepass-rs`) | 0.2.0 | 2026-06-20 | MIT OR MulanPSL-2.0 | 123 | 1.77 |

**Recommandation : `keepass`**, et non la crate homonyme `keepass-rs` — projet distinct,
quasi inutilisé, qui ne couvre que KDB et KDBX 3.1/4.0. L'epic parle de « keepass-rs »
au sens du dépôt `sseemayer/keepass-rs`, dont le nom de crate est `keepass`.

Ce que la crate fait, d'après son README :

- lecture de KDB, KDBX 3 et KDBX 4 ;
- **écriture KDBX 4.1 expérimentale**, derrière la fonctionnalité `save_kdbx4` ;
- outils en ligne de commande optionnels (feature `utilities`), utiles aux fixtures.

Risques et parades :

- **L'écriture est expérimentale.** P1 doit prouver un round-trip sans perte sur les
  fixtures, comparé à KeePassXC, avant que P2 ne s'appuie dessus. Le chemin d'écriture
  est isolé derrière un trait de `vault-core` pour rester remplaçable.
- **Projet à un seul mainteneur principal.** Nous contribuons en amont (correctifs et
  tests) plutôt que de forker ; une revue de nos correctifs est un livrable de P1.
- **Performance AES dépendante de la cible.** La crate recommande des options
  `target-cpu` ; pour des binaires distribués, on garde une base portable et on mesure
  avant d'activer quoi que ce soit.
- Pas d'audit de sécurité public de la crate : à traiter en P7 (SBOM, `cargo-deny`,
  fuzzing du parseur en P7/P9).

## Coquille d'application

| Crate / paquet | Version | Publiée | Licence | MSRV |
|---|---|---|---|---|
| `tauri` | 2.13.0 | 2026-11-28 | Apache-2.0 OR MIT | 1.92 |
| `tauri-build` | 2.x (aligné sur `tauri`) | — | Apache-2.0 OR MIT | 1.92 |
| `@tauri-apps/api` | 2.13.0 | — | Apache-2.0 OR MIT | — |

**Décision Chris (2026-11-30) : Tauri 2** plutôt qu'une interface native `egui`.
L'interface est une application web TypeScript rendue dans la WebView système, le
backend reste Rust. Bénéfices : composants et outillage web maîtrisés, itération rapide,
paquet plus léger qu'Electron (pas de Chromium embarqué). Contreparties, à traiter comme
des exigences et non des options : surface WebView (XSS, contenu distant), dépendance à
la WebView du système et à ses mises à jour, permissions Tauri 2 à déclarer une par une,
CSP stricte, `devtools` coupés en release.

Conséquences pratiques : la CI Linux doit installer `libwebkit2gtk-4.1-dev`,
`librsvg2-dev` et `patchelf` ; la MSRV passe à 1.92 ; l'interface ne reçoit jamais un
secret sans passer par une commande Tauri typée.

Le framework du frontend reste ouvert (TypeScript sans framework, ou Svelte pour limiter
le paquet) : tranché en P2, sans effet sur les autres crates.

Pour mémoire, l'étude initiale recommandait `egui` 0.37 (MIT/Apache, MSRV 1.95),
alternative écartée par la décision ci-dessus mais qui reste la solution de repli si la
WebView s'avère bloquante sur une cible.

## Mémoire et secrets

| Crate | Version | Publiée | Licence | MSRV |
|---|---|---|---|---|
| `zeroize` | 1.9.2 | 2026-11-17 | Apache-2.0 OR MIT | 1.85 |
| `secrecy` | 0.10.3 | 2024-10-09 | Apache-2.0 OR MIT | 1.60 |

`zeroize` efface explicitement les tampons ; `secrecy` empêche l'affichage accidentel
d'un secret (`Debug`, `Display`) et impose un déballage explicite. Les deux sont
retenus pour P6, avec une règle simple : toute valeur issue du déverrouillage est
enveloppée, et aucun type de secret ne dérive `Debug`.

Point de vigilance : `secrecy` n'a pas été publié depuis 2024 ; son API est stable mais
son maintien doit être suivi. Si le projet ralentit, `zeroize` seul suffit et `secrecy`
devient une commodité, pas une dépendance structurante.

## Cryptographie

Aucune crate cryptographique n'est ajoutée directement : `keepass` tire l'implémentation
Argon2/AES/ChaCha via l'écosystème RustCrypto (`argon2` 0.6.0, `chacha20poly1305`
0.11.0, licences MIT/Apache-2.0, MSRV 1.85). Nous nous interdisons d'écrire ou de
recâbler des primitives.

## Ce que cette étude ne tranche pas

- Le choix d'un magasin de secrets système pour le jeton d'appairage (trousseau macOS,
  Secret Service Linux, Credential Manager Windows) : à évaluer en P4, avec ses
  dépendances propres.
- Le client SFTP/S3 des sauvegardes : hors P0, décidé en P3.
- La conformité des licences de l'ensemble de l'arbre : contrôlée par `cargo-deny` en P7.
