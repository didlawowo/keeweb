# Contrat Native Messaging v1 (proposition)

Lien entre l'extension Chrome (MV3, TypeScript) et le host natif écrit en Rust.
Version : 1. Gel définitif en P5.

## Transport imposé par Chrome

Faits vérifiés dans la documentation Chrome (2026-11-30) :

- échange par `stdin` / `stdout` du processus host, lancé par Chrome ;
- chaque message : JSON UTF-8 précédé de sa longueur sur 32 bits en ordre natif ;
- **maximum 1 Mio** pour un message host → Chrome, **maximum 64 Mio** pour un message
  Chrome → host ;
- le premier argument du host est l'origine de l'appelant, `chrome-extension://<id>`
  (ou avec un slash final, forme que Chrome peut transmettre) ;
- le manifeste du host déclare `allowed_origins`, sans joker ; chaque origine y est
  un motif d'URL et garde son slash final (`chrome-extension://<id>/`) ;
- tout ce qui n'est pas du protocole va sur `stderr`, jamais sur `stdout` ;
- sous Windows, le mode d'entrée/sortie doit être binaire (`O_BINARY`).

## Trame et enveloppe

Même enveloppe que l'IPC local, pour que les deux contrats se lisent ensemble :

```json
{ "v": 1, "id": "…", "op": "match_origin", "payload": { "origin": "https://example.com" } }
{ "v": 1, "id": "…", "ok": true,  "payload": { … } }
{ "v": 1, "id": "…", "ok": false, "error": { "code": "E_LOCKED", "message": "…" } }
```

Bornes propres au host, plus strictes que celles de Chrome :

- requête acceptée jusqu'à **64 Kio** ; au-delà, `E_TOO_LARGE` et fermeture ;
- réponse bornée à **512 Kio**, très en dessous du plafond de 1 Mio, pour laisser la
  place à l'encodage et éviter les refus silencieux ;
- une seule réponse par `id`, dans un délai de 5 s, sinon `E_TIMEOUT`.

## Opérations v1

Les opérations sont celles de [l'IPC local](ipc-v1.md), relayées sans réinterprétation :

| `op` | Rôle du host |
|---|---|
| `hello` | vérifie l'origine du premier argument, retourne version et état |
| `status` | relaie |
| `match_origin` | relaie |
| `reveal` | relaie ; l'application applique le consentement |
| `lock` | relaie |

Le host n'ajoute aucune opération et ne lit jamais le coffre. S'il ne peut pas joindre
l'application, il répond `E_APP_DOWN` : il ne démarre pas l'application et ne propose
pas de saisie de secours.

## Vérifications côté host

1. Le premier argument correspond à une origine déclarée dans `allowed_origins`.
   La comparaison porte sur l'identité canonique `chrome-extension://<id>` :
   un seul slash final optionnel est ignoré des deux côtés, sans accepter de
   chemin, de requête, de fragment ou de joker.
2. La trame respecte la borne, le JSON est valide, `v` vaut 1, `op` est connue.
3. Le `payload` correspond au schéma de l'opération : pas de champ inconnu, types
   exacts, chaînes bornées (origine ≤ 2 048 octets, `entry_id` ≤ 128).
4. L'origine transmise à l'application est celle de Chrome, jamais un champ fourni par
   la page ou par le content script.
5. Une erreur de validation ne produit pas de réponse détaillée : `E_INVALID` et le
   code, sans recopier la trame.

## Journalisation

- `stderr` uniquement, en JSON par ligne : horodatage, op, code, durée.
- Jamais de valeur de champ : ni origine complète de navigation, ni identifiant
  d'entrée en clair si le coffre est verrouillé.
- Le host ne conserve aucun état entre deux lancements, hormis sa configuration.

## Manifeste du host

```json
{
  "name": "com.dc_tech.keeweb",
  "description": "KeeWeb native host",
  "path": "/chemin/absolu/keeweb-native-host",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://<id-de-notre-extension>/"]
}
```

Le nom d'un host Native Messaging n'accepte que des minuscules alphanumériques,
des underscores et des points : Chrome rejette le tiret (vérifié sur la
documentation Chrome, 2026-12-02). Le nom retenu est donc `com.dc_tech.keeweb`,
et non `com.dc-tech.keeweb` ; l'identifiant Tauri et les services du trousseau
gardent leur tiret, sans rapport avec cette contrainte.

L'identifiant de l'extension est figé au moment de la publication et documenté dans
`extension/chrome` (P5). Aucune autre origine n'est acceptée, y compris une version
de test : un identifiant distinct demande un manifeste distinct.

## Hors v1

- Messages poussés par le host vers l'extension sans requête (pas de notification
  spontanée).
- Enregistrement d'une entrée, TOTP, gestion du coffre depuis l'extension.
