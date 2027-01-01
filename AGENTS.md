# KeeWeb — réécriture Rust

## Périmètre

- Branche par défaut : `rewrite/rust`.
- Le code Rust est dans `crates/` et `src-tauri/` ; l’interface est dans `ui/`.
- `ui/web/main.js` est le fichier chargé par l’application, `ui/main.ts` sa source
  typée : aucune étape ne les synchronise, modifier les deux ensemble.
- Le code JavaScript/Electron historique reste sur `master` et ne doit pas être modifié.

## Sécurité

- Ne jamais committer de secret en clair.
- Les coffres réels ne sont pas des fixtures de test ; utiliser `fixtures/`.

## Écarts assumés

- CI sur runners hébergés par GitHub et non sur les runners internes, car le dépôt
  est public : décision du 30 novembre 2026, voir `docs/rewrite/README.md`.
