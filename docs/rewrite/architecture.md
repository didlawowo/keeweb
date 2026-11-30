# Architecture (lot P0)

Carte du produit visé, pas historique du code JS. Les noms de crates sont ceux de
l'epic [#6](https://github.com/didlawowo/keeweb/issues/6).

## Vue d'ensemble

```
desktop (Tauri 2 : backend Rust + WebView système)
 ├─ ui/               interface TypeScript (aucun accès direct aux fichiers)
 ├─ src-tauri/        commandes Tauri, orchestration, socket local
 ├─ vault-core        modèle et format KDBX
 ├─ vault-storage     accès fichier, écriture atomique
 ├─ vault-backup      snapshots, rétention, vérification
 ├─ vault-security    secrets, appairage, permissions
 └─ vault-protocol    schémas versionnés IPC / Native Messaging
        ▲
        │ socket local (pairé)
        │
native-messaging (host lancé par Chrome, stdio)
 └─ vault-protocol, vault-security (vérification du pair, pas de déchiffrement)
        ▲
        │ stdio, trames JSON préfixées de leur longueur
        │
extension/chrome (TypeScript, MV3)
```

Le coffre n'est déchiffré que dans le processus `desktop`, en mémoire, après
déverrouillage par l'utilisateur. L'interface web ne voit jamais le fichier : elle
appelle des commandes Tauri explicites, qui valident leur entrée. Le host Native Messaging ne reçoit jamais la clé
maître et ne lit jamais le fichier KDBX ; il relaie des demandes bornées vers
l'application ouverte, qui applique la politique (coffre verrouillé, consentement,
origine autorisée).

## Crates

| Crate | Rôle | Ne dépend pas de |
|---|---|---|
| `vault-core` | modèle (base, groupes, entrées, historique, pièces jointes), lecture/écriture KDBX via `keepass`, limites de ressources | aucune autre crate du workspace |
| `vault-storage` | ouverture de fichier, verrou exclusif, écriture atomique (fichier temporaire + `rename`), permissions, détection de modification externe | interface, réseau |
| `vault-backup` | snapshots de fichiers déjà chiffrés, nommage, rétention, vérification d'intégrité, restauration non destructive | `vault-core` (sauf pour vérifier un en-tête) |
| `vault-security` | types de secrets (`zeroize`/`secrecy`), jeton d'appairage, contrôle d'origine, politique de presse-papiers, refus par défaut | interface |
| `vault-protocol` | types de messages, sérialisation, versions, codes d'erreur, bornes de taille | interface, système de fichiers |
| `native-messaging` | host stdio : lecture/écriture des trames, relais vers le socket local, journalisation sur `stderr` | `vault-core` |
| `src-tauri` | application Tauri : commandes exposées à la WebView, orchestration, serveur de socket local, capabilities | `ui/`, réseau |
| `ui/` | interface TypeScript, rendue dans la WebView ; n'appelle que les commandes Tauri | système de fichiers, réseau, base |

Règles de dépendance :

- `vault-core` ne connaît ni interface, ni socket, ni extension.
- Aucune crate métier n'ouvre de port réseau ni n'écrit dans `stdout` : `stdout` est
  réservé au protocole du host.
- `vault-storage` et `vault-backup` ne manipulent que des octets de coffre chiffré.
- Toute erreur remonte en type de domaine ; les crates ne paniquent pas sur une entrée
  utilisateur ou un fichier hostile.

## Flux

**Déverrouillage.** Sélection du fichier → `vault-storage` ouvre en lecture, verrou
exclusif → `vault-core` parse l'en-tête et dérive la clé (KDF de la crate) → le secret
est enveloppé dans `vault-security` → interface déverrouillée.

**Modification.** L'utilisateur édite en mémoire → enregistrement : sérialisation
complète, écriture dans un fichier temporaire du même répertoire, `fsync`, `rename`,
puis vérification de relecture. Une modification externe détectée entre-temps annule
l'enregistrement et propose une résolution, jamais un écrasement silencieux.

**Sauvegarde.** `vault-backup` copie le fichier chiffré vers une destination
configurée, sous un nom horodaté, vérifie la taille et le HMAC d'en-tête, applique la
rétention. La restauration écrit une copie à côté du coffre, jamais par-dessus, et
laisse l'utilisateur choisir.

**Autofill.** L'extension constate une page de connexion, l'utilisateur déclenche
l'action → service worker → host Native Messaging (identité de l'extension vérifiée par
`allowed_origins` et par le premier argument du host) → socket local, appairé →
l'application vérifie l'origine exacte, l'état du coffre et le consentement → retourne
au plus les identifiants correspondant à cette origine. Rien n'est persisté côté
navigateur.

## WebView et IPC Tauri

- `ui/` n'a aucun accès direct au système : ni fichier, ni socket, ni processus. Tout
  passe par des commandes Tauri déclarées dans `src-tauri`, dont les paramètres sont
  typés et validés côté Rust.
- Les capabilities Tauri 2 sont limitées au strict nécessaire ; aucun plugin de
  chargement distant, aucun `shell`, `fs` ou `http` générique exposé à la WebView.
- CSP stricte (`default-src 'self'`), aucun contenu distant, aucune police ou script
  externe. Les `devtools` sont désactivés en release.
- La WebView n'affiche que des données échappées : pas de `innerHTML` sur une valeur de
  coffre, pas de rendu de note en HTML brut.
- Le socket local et le host restent hors de la WebView : ni l'un ni l'autre n'est
  joignable depuis `ui/`.

## Frontières de sécurité

- Le socket local refuse toute connexion non appairée et vérifie l'identité du pair
  (credentials du système : `SO_PEERCRED` sur Linux, audit du pipe nommé sous Windows,
  contrôle du pair sous macOS) en plus du jeton.
- Le host Native Messaging ne répond qu'à l'origine fournie par Chrome ; il ne fait
  aucune confiance au contenu du message avant validation de schéma.
- Toute demande est bornée (taille, nombre d'entrées, temps) et une seule réponse par
  identifiant de requête.
- Aucune valeur secrète n'apparaît dans un log, un message d'erreur ou un panic message.

## Cycle de vie des secrets (T10)

- Toute valeur déverrouillée détenue par le produit (mot de passe, clé, champ
  protégé, jeton d'appairage) doit être transférée dès que possible dans un
  propriétaire `vault_security::secrets::Secret<T>`. Pour les octets et le texte,
  utiliser `SecretBytes` et `SecretString`, fondés sur `secrecy` et `zeroize`.
  Préférer des tampons alloués sur le tas dont on transfère la propriété sans copie.
- Les propriétaires ne fournissent ni `Debug`, ni `Display`, ni clonage ou
  sérialisation implicites. L'accès est un emprunt en lecture seule, explicite
  (`expose_secret`), limité au traitement autorisé. Ne jamais journaliser,
  inclure dans une erreur ou conserver l'emprunt au-delà de ce traitement.
- Au verrouillage (manuel, automatique ou arrêt), abandonner tous les propriétaires
  des secrets du coffre ainsi que les tampons temporaires. La révocation détruit
  le propriétaire du jeton en mémoire ; son effacement du magasin système relève
  de l'appairage. La destruction déclenche la zéroisation avant libération.
  Les copies nécessaires aux frontières IPC et UI doivent être minimisées,
  bornées dans le temps et effacées dès que leur usage est terminé ; aucune
  persistance en clair. Les clés maîtres et dérivées ne traversent jamais l'IPC.
- La zéroisation ne garantit pas l'effacement des copies antérieures, des
  temporaires du compilateur, du swap, des dumps, de la WebView ou des tampons
  gérés par une dépendance. Elle ne protège pas un processus compromis ni
  un arrêt brutal sans destructeurs. Les appelants restent responsables
  de leurs copies et de leurs tampons hors du propriétaire.
- Tous les crates du workspace héritent de `[workspace.lints.rust]` via
  `[lints] workspace = true`. La règle existante `unsafe_code = "forbid"` est
  conservée : elle est plus stricte que `deny` et ne peut pas être affaiblie
  localement. Toute exception éventuelle nécessiterait une décision documentée
  et une modification explicite de la politique ; aucune exception n'est prévue ici.
  Les dépendances tierces restent soumises à leur propre politique et à l'audit P7.
- Contrôles de recette : un test positif d'emprunt, deux doctests négatifs de
  formatage, un témoin de zéroisation observé avant destruction, et une vérification
  négative du lint (dans une copie jetable du workspace, ajouter temporairement
  un bloc `unsafe` à un crate héritant du lint, lancer Clippy et vérifier le refus
  pour `unsafe_code`, puis supprimer le changement).

## Contrats

- [IPC local v1](contrats/ipc-v1.md)
- [Native Messaging v1](contrats/native-messaging-v1.md)

Un changement de contrat se fait par nouvelle version (`v2`) et non par modification
silencieuse : l'application et le host peuvent être mis à jour séparément.

## Questions ouvertes en P0

- Modèle d'appairage : code affiché dans l'application et saisi dans l'extension, ou
  confirmation dans l'application au premier appel ? Les deux sont compatibles avec le
  contrat v1 ; la décision revient à P4.
- Rétention par défaut des sauvegardes (nombre ou durée) et comportement en cas de
  destination pleine.
- Place de `vault-protocol` dans le host : crate séparée, ou module partagé compilé
  dans les deux binaires.
