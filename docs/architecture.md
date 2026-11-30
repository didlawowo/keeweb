# Architecture — keeweb

## Vue d'ensemble

KeeWeb est un gestionnaire de mots de passe compatible KeePass, sans serveur : le
fichier KDBX et sa clé ne quittent pas le poste de l'utilisateur. Le même cœur web
tourne dans un navigateur et dans une application Electron.

- `app/` : application web. `app/scripts/app.js` est le point d'entrée ; le code est
  organisé en `models/`, `collections/`, `views/`, `comp/` (composants), `storage/`
  (accès aux fournisseurs de fichiers), `util/`, `plugins/`, avec les gabarits
  Handlebars dans `app/templates/` et les styles dans `app/styles/`.
- `app/index.html` : coquille HTML unique ; le bundle webpack et le service worker
  (`app/service-worker.js`) assurent le fonctionnement hors ligne.
- `desktop/` : enveloppe Electron (`desktop/main.js`), auto-type, mise à jour, accès
  aux modules natifs (`keeweb-native-modules`).
- `plugins/` : API de plugins (`keeweb-plugin`) et exemples.
- `build/` : configuration webpack et tâches de build ; `Gruntfile.js` et
  `grunt.*.js` orchestrent la compilation.
- `package/` : empaquetage de distribution (`deb`, `nsis`, `osx`, `docker`,
  `docker-rpi`).
- `test/` : suite de tests, empaquetée par webpack et exécutée dans un navigateur.

Le chiffrement, le format KDBX et les primitives cryptographiques viennent du paquet
`kdbxweb`, initialisé dans `app/scripts/util/kdbxweb/kdbxweb-init.js`.

## Frontières

- `app/` ne dépend jamais de `desktop/` : la détection de l'hôte passe par
  `app/scripts/comp/launcher/index.js` et les fonctionnalités optionnelles.
- `desktop/` charge le build de `app/` ; il ne réimplémente pas l'interface.
- Chaque fournisseur de stockage étend `app/scripts/storage/storage-base.js` et
  s'enregistre dans `app/scripts/storage/index.js` ; l'interface ne connaît que
  l'abstraction.
- Aucun code applicatif n'appelle le réseau pour autre chose que le fichier choisi par
  l'utilisateur (stockage, mise à jour, plugins).
- Le bundle est construit avec les dépendances npm ; `kdbxweb` et les modules natifs
  sont les seules dépendances sensibles côté secret.

## Données et secrets

- Les bases sont des fichiers KDBX chiffrés, ouverts côté client ; la clé maître et les
  clés dérivées restent en mémoire et ne sont jamais journalisées ni envoyées.
- Les identifiants OAuth des fournisseurs de stockage sont conservés localement
  (`localStorage` / stockage de l'application de bureau) et l'échange passe par
  `app/scripts/storage/pkce.js`.
- Aucune donnée utilisateur n'est stockée côté serveur : le conteneur Docker ne sert
  que des fichiers statiques.
- Aucun secret d'exploitation n'est versionné ; les secrets de fork vont dans SOPS
  (`continuous-delivery`).

## Exploitation

- Build : `grunt` produit `dist/` (fichiers statiques et HTML unique), publié sur
  `app.keeweb.info` et la branche `gh-pages` d'upstream.
- Distribution : les tags `vX.Y.Z` déclenchent `.github/workflows/build.yaml`, qui
  construit le web et les installeurs de bureau (Linux, macOS, Windows).
- Conteneurs : `package/docker/Dockerfile` (nginx, TLS) et
  `package/docker-rpi/Dockerfile` (ARM) servent le build statique.
- Supervision : application statique sans service à surveiller ; la santé se lit sur la
  disponibilité du site et des releases.
