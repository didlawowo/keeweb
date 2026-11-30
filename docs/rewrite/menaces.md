# Modèle de menaces (lot P0)

Périmètre : l'application Tauri (backend Rust et interface dans la WebView), le host
Native Messaging et l'extension Chrome, sur Linux, macOS et Windows. Le code
JS/Electron de KeeWeb n'est pas couvert : il est remplacé.

## Actifs

- le contenu des coffres : mots de passe, identifiants, TOTP, notes, pièces jointes ;
- la clé maître, les clés dérivées et les secrets déverrouillés en mémoire ;
- les sauvegardes (fichiers KDBX chiffrés) et leur historique ;
- le jeton d'appairage extension ↔ application ;
- le presse-papiers et les journaux, qui peuvent recopier un secret.

## Adversaires

| Adversaire | Capacité supposée |
|---|---|
| Malware local sous le même compte | lit fichiers, mémoire du processus, presse-papiers, sockets |
| Site web hostile | attire l'utilisateur, tente d'abuser l'autofill et les correspondances d'origine |
| Extension ou logiciel tiers malveillant | se fait passer pour notre extension, ou lit le presse-papiers |
| Attaquant réseau | observe ou altère une destination de sauvegarde (SFTP/S3) |
| Vol ou perte de machine | accès physique au disque et au système, hors chiffrement du disque |
| Chaîne d'approvisionnement | dépendance compromise, binaire de release substitué |
| Utilisateur légitime maladroit | écrase un fichier, restaure une mauvaise version |

## Surfaces et parades

| Surface | Menace | Parade prévue |
|---|---|---|
| WebView (interface Tauri) | XSS via une valeur de coffre, contenu distant, WebView non corrigée, `devtools` actifs en release | CSP stricte, aucun contenu distant, échappement systématique, `devtools` coupés, capabilities Tauri minimales, zéro `innerHTML` sur une donnée utilisateur |
| Commandes Tauri | commande exposée trop large, paramètres non validés | surface minimale, aucun plugin `fs`/`shell`/`http` générique, types stricts et validation côté Rust |
| Parseur KDBX | fichier hostile : longueurs incohérentes, KDF coûteux, XML piégé | limites de ressources avant allocation, fuzzing (P7/P9), pas de `unsafe` dans notre code, erreurs sans fuite d'état |
| Écriture KDBX | corruption, perte de champs inconnus | round-trip sur fixtures, écriture atomique, relecture de vérification, comparaison KeePassXC |
| Socket local | client non autorisé, confusion de version | credentials du pair + jeton d'appairage + version de contrat + bornes + une réponse par requête |
| Native Messaging | origine non autorisée, message malformé, `stdout` pollué | `allowed_origins` exact, identité du premier argument vérifiée, schéma strict, `stdout` réservé au protocole, logs sur `stderr` |
| Extension | content script manipulé par la page | le service worker valide `sender.origin` et le schéma avant tout relais ; aucun secret persistant ; permissions minimales |
| Autofill | remplissage sur un site trompeur | correspondance d'origine exacte (pas de sous-domaine implicite), déclenchement par geste utilisateur, confirmation pour l'enregistrement |
| Presse-papiers | lecture par une autre application | copie à durée limitée, effacement, option pour désactiver la copie |
| Mémoire | secret résiduel après verrouillage | `zeroize` sur les tampons, verrouillage explicite, pas de dérivés `Debug` sur les secrets |
| Journaux et erreurs | secret recopié | journalisation structurée sans valeur, tests qui échouent si un secret apparaît |
| Sauvegardes | fuite, altération, écrasement | snapshots déjà chiffrés, vérification d'intégrité, restauration non destructive, TLS pour SFTP/S3 |
| Mise à jour et packaging | binaire substitué | release signée et provenance vérifiable (P8) |
| Dépendances | vulnérabilité ou licence incompatible | `cargo-audit`, `cargo-deny`, SBOM, revue (P6/P7) |

## Risques acceptés (à documenter dans l'interface)

- Un logiciel malveillant qui tourne sous le compte de l'utilisateur peut lire la mémoire
  d'un coffre déverrouillé, le presse-papiers, ou simuler des frappes. Aucune application
  de ce type ne s'en protège ; le produit réduit la fenêtre (verrouillage automatique) et
  le dit.
- Une saisie confirmée par l'utilisateur sur un site hostile trompe l'autofill : la
  défense est l'affichage de l'origine exacte, pas une heuristique.
- La sauvegarde protège contre la perte et la corruption, pas contre un adversaire qui
  contrôle déjà la destination et le compte.
- Le fichier KDBX reste lisible par son propriétaire : le chiffrement protège le
  contenu, pas l'existence du fichier.

## À décider en P2–P4

- Durée du presse-papiers (proposition : 30 s) et comportement en cas de copie refusée.
- Verrouillage automatique : inactivité, verrouillage de session, mise en veille.
- Ce que l'extension peut obtenir sans geste utilisateur (proposition : rien).
- Politique de mise à jour : notification seule, ou téléchargement signé automatique.
