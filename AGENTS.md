# KeeWeb — réécriture Rust

## Périmètre

- Branche par défaut : `rewrite/rust`.
- Le code Rust est dans `crates/` et `src-tauri/` ; l’interface est dans `ui/`.
- Le code JavaScript/Electron historique reste sur `master` et ne doit pas être modifié.

## Sécurité

- Ne jamais committer de secret en clair.
- Les coffres réels ne sont pas des fixtures de test ; utiliser `fixtures/`.

## Écarts assumés

Aucune exception déclarée.
