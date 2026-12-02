# T9 — extension Chrome MV3

Dispatch `keeweb-rust-20261130/T9`, issue #17. Uniquement des données synthétiques.
Contrats : [Native Messaging v1](../../docs/rewrite/contrats/native-messaging-v1.md) et
[IPC v1](../../docs/rewrite/contrats/ipc-v1.md).

## Construction locale

Node 22, TypeScript 5.8.3 (seule dépendance de développement, aucune à l'exécution).
Depuis ce dossier : `npm install --ignore-scripts --no-audit --no-fund` si tsc
5.8.3 n'est pas déjà installé, puis `npm run check`. Le lint local vérifie
les permissions, les API interdites et des règles de style ; les types stricts
et les tests node:test sont indépendants. `npm run build` produit `dist/`,
à charger tel quel (pas de bundler, pas de ressources distantes).
La CI Rust existante ne lance pas ces commandes ; aucune modification de CI.

## Bloquant d'intégration Chrome — à corriger hors T9

La recette ci-dessous décrit le contrat actuel mais ne peut pas aboutir en l'état :
- Le nom contractuel `com.dc-tech.keeweb` contient un tiret, interdit par
  [Chrome Native Messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging#native-messaging-host).
  Chrome rejette le nom avant le lancement du host. Un nom valide proposé serait
  `com.dc_tech.keeweb`, à approuver dans une correction coordonnée du contrat,
  de l'extension et du packaging. Aucun alias/fallback silencieux.
- Chrome transmet l'origine sous forme d'URL avec slash final
  (`chrome-extension://<id>/` sur Linux/macOS, cf.
  [MDN](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Chrome_incompatibilities)
  et [Chromium](https://chromium.googlesource.com/chromium/src/+/HEAD/chrome/browser/extensions/api/messaging/launch_context.cc),
  `origin.spec()`). T8 refuse explicitement le slash dans son test
  `exact_extension_origin`. Le host doit canonicaliser strictement cette
  représentation vers l'identité appairée, sans accepter de chemin ni de joker.
  Ne pas contourner en réécrivant argv côté extension.
- Le navigateur local de validation est administrativement bloqué
  (`ERR_BLOCKED_BY_ADMINISTRATOR` sur chrome://extensions/). Le constat ci-dessus
  est documentaire/code, pas un test de bout en bout exécuté.

Aucune modification de contrat ni Rust dans T9. Ne pas fusionner avant décision
sur ces incompatibilités et recette réelle avec un coffre synthétique.

## Recette avec le host

1. Construire le host depuis la racine (`cargo build -p native-messaging --locked`).
   Installer l'extension non empaquetée dans chrome://extensions (mode développeur,
   Charger l'extension non empaquetée, choisir dist). Relever son ID. L'ID de
   publication sera figé en P5 ; ne pas réutiliser un manifeste de test.
2. Enregistrer le manifeste Native Messaging selon les chemins Chrome de l'OS :
   name com.dc-tech.keeweb, description KeeWeb native host, path absolu du binaire,
   type stdio, allowed_origins contenant exactement chrome-extension://<id>.
   Le host et le desktop doivent recevoir KEEWEB_ALLOWED_ORIGIN avec cette même
   valeur, et être appairés via le mécanisme desktop T7/T8. Si Chrome ne transmet
   pas l'environnement, démarrer Chrome depuis l'environnement de test ou utiliser
   un lanceur local de recette qui transmet l'argument d'origine inchangé au host.
   Ne jamais saisir de jeton dans le navigateur. Les trames u32 en ordre natif
   et argv[1] sont gérés par Chrome.
3. Démarrer le desktop, ouvrir un coffre synthétique contenant deux entrées
   pour https://example.test et une autre origine. Utiliser un serveur local de
   recette ou un domaine de test contrôlé avec une page de connexion synthétique
   (adapter les URL du coffre au serveur, incluant le port exact). Un formulaire
   simple contient un input autocomplete=username, un input type=password
   autocomplete=current-password, action de même origine.
4. Ouvrir le popup : aucune requête ni remplissage avant Find matching entries.
   Cliquer, vérifier l'origine affichée et les deux entrées, sélectionner une entrée,
   accepter la confirmation desktop sous 5 s. Seuls les champs de la page principale
   sont remplis ; aucun submit automatique. Refuser la confirmation : aucune valeur.
   Refaire coffre verrouillé (E_LOCKED), desktop fermé (E_APP_DOWN), host absent,
   extension non appairée (E_UNAUTHENTICATED si retourné par le host).
5. Refaire avec un sous-domaine, un autre schéma, un autre port ou un domaine
   ressemblant : aucune entrée. Naviguer/recharger ou changer d'onglet pendant
   l'attente de confirmation : aucun remplissage du nouveau document. Tester aussi
   iframe, formulaire multi-password, action cross-origin : refus.
6. Vérifier DevTools du popup/service worker : pas de logs de valeur, pas de
   stockage local/session/sync ni IndexedDB, aucun appel réseau de l'extension.
   Une page ne peut pas appeler le relais : seules les requêtes strictement
   validées provenant du popup local sont admises. Aucun listener content script
   permanent, aucune injection dans les sous-frames.

## Limites et décisions

La sélection est volontaire, suivie du consentement desktop ; aucune relance
automatique sur E_CONSENT_REQUIRED ou E_TIMEOUT. Les réponses natives sont
validées par opération et ID ; timeout de 5 s, port fermé après une réponse.
Un secret révélé ne vit que le temps de l'injection (TTL maximal 5 s après
réception). Les chaînes JavaScript ne peuvent pas être zéroisées de façon garantie ;
les références sont abandonnées immédiatement, jamais stockées. Le site
autorisé peut lire les valeurs remplies, comme lors d'une saisie manuelle.
Le remplissage refuse les formulaires ambigus, les iframes et les actions
cross-origin ; pas de TOTP, de sauvegarde ou de soumission automatique.
Le test avec Chrome + desktop/host réellement appairés reste une recette manuelle ;
le host T8 n'implémente pas encore le relais Windows (E_APP_DOWN).
