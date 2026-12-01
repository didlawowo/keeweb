# Sécurité

## Signaler une vulnérabilité

Utiliser les *Security Advisories* privées de ce dépôt GitHub
(`Security` → `Report a vulnerability`). Ne pas ouvrir d'issue publique pour une
vulnérabilité non corrigée, et ne jamais joindre un coffre réel.

Le canal public reste disponible pour les questions générales et les défauts qui ne
sont pas sensibles.

## Périmètre

Le code Rust du dépôt, l'application Tauri et l'extension Chrome. Le code JS/Electron
historique n'est plus maintenu ici ; il est conservé sur `master` et
`reference/keeweb-origine` à titre de référence.

## Règles attendues dans les contributions

- Aucun coffre réel ni secret dans un test, une issue ou une capture.
- Aucune primitive cryptographique écrite à la main : le format KDBX passe par la crate
  `keepass`, les secrets par `zeroize`/`secrecy`.
- Pas de `unsafe` sans exception documentée et revue.
