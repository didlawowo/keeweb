# AGENTS.md — keeweb

## Objectif du projet

Gestionnaire de mots de passe compatible KeePass, en navigateur (application web
mono-page) et en application de bureau Electron. Il n'y a pas de serveur : le fichier
KDBX et sa clé sont ouverts et déchiffrés côté client.

Ce dépôt est un fork de `keeweb/keeweb` (`upstream`, remote Git `upstream`). Le code
applicatif reste aligné sur upstream ; les ajouts propres au fork sont l'outillage
(CI, sécurité, documentation). Une divergence de code métier doit rester motivée et
minimale, pour ne pas casser les futurs merges d'upstream.

Hors périmètre : synchronisation par un serveur propriétaire, application mobile
native, site web `keeweb.info`.

## Commandes

Le `Taskfile.yml` du socle n'est pas encore branché sur ce dépôt : ses tâches appellent
des scripts npm qui n'existent pas (le squelette TypeScript `src/`, `tests/`,
`tsconfig*.json` est inerte). Utiliser les commandes réelles :

- `npm ci` : installer les dépendances (lockfile `package-lock.json` commité).
- `npm start` (alias `grunt`) : construire l'application web dans `dist/`.
- `npm run dev` : build en surveillance, serveur de développement sur `http://localhost:8085`.
- `npm test` (`grunt test`) : construire et lancer la suite de tests (`test/runner.html`).
- `npm run electron` : lancer l'application de bureau sur le build courant.
- `npx eslint app` / `util/prettier.sh` : lint et formatage du code applicatif.

## Règles du code

- JavaScript ES modules transpilé par Babel, empaqueté par webpack, tâches Grunt. Ne pas
  introduire de TypeScript dans `app/` ni dans `desktop/`.
- Formatage : Prettier (4 espaces, quotes simples, 100 colonnes, sans virgule finale),
  lint ESLint `standard` + `prettier`. `no-console`, `no-alert` et `no-debugger` sont
  interdits : passer par les utilitaires de log et d'alerte du projet.
- Une dépendance nouvelle se justifie : le paquet part dans le bundle web.
- Le déchiffrement, le chiffrement et le format KDBX passent par `kdbxweb` ; ne jamais
  manipuler un secret en clair hors de la mémoire du client, ni l'écrire dans un log.
- Une interface utilise des icônes plates, jamais d'emoji.
- Un test unitaire tourne sans réseau externe.

## Écarts assumés

- `racine-fichiers` : `Gruntfile.js`, `grunt.tasks.js`, `grunt.entrypoints.js`, `webpack.config.js`, `postcss.config.js`, `.babelrc`, `.eslintrc`, `jsconfig.json`, `DEPS-LICENSE`, `dev-env.sh`, `release-notes.md` — chemins hérités d'upstream, lus à la racine par Grunt, webpack, Babel, ESLint et les liens publics du README ; les déplacer divergerait du merge base.
