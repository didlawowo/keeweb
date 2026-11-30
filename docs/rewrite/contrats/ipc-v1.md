# Contrat IPC local v1 (proposition)

Lien entre le host Native Messaging (`native-messaging`) et l'application
(`desktop`). Version : 1. Gel définitif en P4 ; toute modification incompatible
passe en v2.

## Transport

- Linux / macOS : socket Unix dans `$XDG_RUNTIME_DIR/<app>/ipc.sock` (à défaut
  `~/Library/Application Support/<app>/ipc.sock` sur macOS), répertoire en `0700`,
  socket en `0600`.
- Windows : pipe nommé `\\.\pipe\<app>-<user>` avec une ACL limitée au propriétaire.
- Pas de TCP, pas de HTTP.
- L'application écoute uniquement pendant qu'elle tourne. Si elle est fermée, le host
  renvoie `E_APP_DOWN` ; il ne démarre jamais l'application à sa place.

## Trame

Chaque message est un objet JSON UTF-8, précédé de sa longueur sur 4 octets en
little-endian. Une trame dépasse 1 Mio : le pair ferme la connexion après
`E_TOO_LARGE`.

## Enveloppe

Requête :

```json
{ "v": 1, "id": "9f1c…", "op": "match_origin", "payload": { "origin": "https://example.com" } }
```

Réponse, succès puis échec :

```json
{ "v": 1, "id": "9f1c…", "ok": true,  "payload": { … } }
{ "v": 1, "id": "9f1c…", "ok": false, "error": { "code": "E_LOCKED", "message": "Coffre verrouillé" } }
```

- `id` est unique par connexion ; un doublon est rejeté (`E_INVALID`).
- Une requête reçoit exactement une réponse, ou la connexion est fermée.
- Un champ inconnu dans `payload` est refusé, pas ignoré.
- Aucune réponse ne contient de clé maître, de clé dérivée ni de contenu de note.

## Opérations v1

| `op` | Requête | Réponse | Conditions |
|---|---|---|---|
| `hello` | `{ "client": "extension", "contract": 1 }` | `{ "app": "…", "contract": 1, "state": "locked\|unlocked" }` | appairé ; pas de coffre requis |
| `status` | `{}` | `{ "state": "locked\|unlocked", "vault": "<nom>" }` | appairé |
| `match_origin` | `{ "origin": "https://…" }` | `{ "entries": [ { "id": "…", "title": "…", "username": "…" } ] }` | coffre déverrouillé ; origine exacte ; jamais de mot de passe |
| `reveal` | `{ "origin": "https://…", "entry_id": "…" }` | `{ "username": "…", "password": "…" }` | coffre déverrouillé ; consentement de l'utilisateur dans l'application ; TTL côté extension |
| `lock` | `{}` | `{}` | l'application se verrouille |

`match_origin` ne retourne rien pour une origine inconnue. Une origine est comparée
schéma + hôte + port, sans correspondance de sous-domaine implicite.

## Erreurs

| Code | Sens |
|---|---|
| `E_BAD_VERSION` | `v` inconnue |
| `E_UNAUTHENTICATED` | pair non appairé ou jeton invalide |
| `E_APP_DOWN` | application absente |
| `E_LOCKED` | coffre verrouillé |
| `E_CONSENT_REQUIRED` | l'utilisateur doit confirmer dans l'application |
| `E_DENIED` | refus explicite |
| `E_NOT_FOUND` | entrée inconnue |
| `E_INVALID` | schéma, doublon d'`id`, champ inconnu |
| `E_TOO_LARGE` | trame au-delà de la borne |
| `E_RATE_LIMITED` | trop de demandes |
| `E_TIMEOUT` | pas de réponse dans le délai (5 s) |
| `E_INTERNAL` | erreur interne, sans détail sensible |

## Exigences de sécurité

- Le host s'authentifie : identité du pair par credentials du système **et** jeton
  d'appairage ; l'un sans l'autre échoue.
- Le jeton est aléatoire (au moins 256 bits), stocké côté application dans le magasin
  de secrets du système, et révocable depuis l'interface.
- Chaque opération vérifie l'état du coffre côté application : `reveal` et `match_origin`
  n'existent pas coffre verrouillé.
- Les erreurs ne révèlent ni l'existence d'une entrée ni un extrait de secret.
- Les journaux du host nomment l'opération et le code d'erreur, jamais le contenu.
- Limite de débit par connexion et par origine (P4).

## Hors v1

- Création ou modification d'entrée depuis l'extension.
- TOTP via l'extension.
- Autofill automatique sans geste utilisateur.
