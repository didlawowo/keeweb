# Release et installation utilisateur — T12

Dispatch : keeweb-rust-20261130/T12. Source : contrat Native Messaging v1.
Aucun fichier de signature, certificat, secret ou coffre réel n'est nécessaire.

## Blocages de la v1

- Le contrat impose `com.dc-tech.keeweb`. [Chrome](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging#native-messaging-host) interdit le tiret dans le nom d'un host. Le JSON produit respecte le contrat mais Chrome le rejettera. Ne pas publier ni installer sur un profil réel. Le script refuse l'installation normale ; `--contract-preview` permet exclusivement la recette isolée. Il faudra une décision coordonnée sur le nom dans le contrat, l'extension et le packaging (hors T12), pas un renommage silencieux.
- Le relais Rust `cfg(not(unix))` retourne actuellement `E_APP_DOWN` ; Windows est une cible de build et de packaging, pas une intégration IPC fonctionnelle.
- L'identifiant de l'extension doit être fourni par l'opérateur à partir de la publication réelle. Aucun identifiant de production n'est inventé.

## Builds release non signés

Depuis la racine d'un checkout de la branche, sur chaque OS natif autorisé, avec le toolchain épinglé (Rust 1.94.0). Le bundle Tauri est désactivé dans la configuration de base : ces commandes produisent les exécutables, pas des installateurs signés.

### Linux (Ubuntu 24.04)

Prérequis de compilation du dépôt : toolchain Rust, compilateur C, pkg-config, libwebkit2gtk-4.1-dev, libayatana-appindicator3-dev, librsvg2-dev, libssl-dev, patchelf et file. Installer les dépendances sur un runner de build autorisé, jamais via le script d'installation utilisateur.

```sh
cargo build --release --locked -p native-messaging -p keeweb-desktop
file target/release/native-messaging target/release/keeweb-desktop
```

### macOS (Intel ou Apple Silicon)

Prérequis : Xcode Command Line Tools et Rust natif (x86_64-apple-darwin ou aarch64-apple-darwin). Répéter sur chaque architecture distribuée.

```sh
cargo build --release --locked -p native-messaging -p keeweb-desktop
file target/release/native-messaging target/release/keeweb-desktop
```

Pas de codesign, notarisation ni contournement de Gatekeeper dans ce lot.

### Windows (PowerShell)

Prérequis : Visual Studio Build Tools avec C++/MSVC, Windows SDK, WebView2 Runtime, Rust MSVC natif. Aucun certificat.

```powershell
cargo build --release --locked -p native-messaging -p keeweb-desktop
Get-Item target/release/native-messaging.exe, target/release/keeweb-desktop.exe
```

Archiver séparément par OS/architecture les deux binaires et les fichiers de
`crates/native-messaging/install/`. Ne pas commiter les binaires générés.
Conserver le nom de compilation `native-messaging[.exe]` comme entrée du script ;
le fichier installé s'appelle `keeweb-native-host[.exe]`.

## Installation du host (après résolution du blocage Chrome)

Python 3.9+ et Bash sur Unix (Bash est requis pour pipefail).
Les scripts ne provisionnent ni ne lisent aucun jeton. L'origine unique fournie
à `--origin` doit être exactement celle du premier argument envoyé par Chrome,
avec ou sans slash final selon le client réel ; fournir la même chaîne à
`KEEWEB_ALLOWED_ORIGIN`. Aucun joker, port, chemin additionnel ou seconde origine.

```sh
# ORIGIN est la valeur exacte vérifiée par l'opérateur, pas un secret.
bash crates/native-messaging/install/install.sh --binary target/release/native-messaging --origin "$ORIGIN" --dry-run
bash crates/native-messaging/install/install.sh --binary target/release/native-messaging --origin "$ORIGIN"
bash crates/native-messaging/install/uninstall.sh --dry-run
bash crates/native-messaging/install/uninstall.sh
```

Le manifeste est généré en JSON avec le chemin absolu et une unique origine.
Installation et désinstallation sont idempotentes ; les répertoires partagés ne
sont pas supprimés, seuls le manifeste et le binaire gérés le sont.

| OS | Manifeste | Binaire |
| --- | --- | --- |
| Linux | ~/.config/google-chrome/NativeMessagingHosts/com.dc-tech.keeweb.json | ~/.local/lib/keeweb/native-messaging/keeweb-native-host |
| macOS | ~/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.dc-tech.keeweb.json | ~/Library/Application Support/KeeWeb/native-messaging/keeweb-native-host |
| Windows | %LOCALAPPDATA%/KeeWeb/native-messaging/com.dc-tech.keeweb.json | %LOCALAPPDATA%/KeeWeb/native-messaging/keeweb-native-host.exe |

Sous Windows, le même script Python gère le registre utilisateur (aucun HKLM,
aucun administrateur). La valeur par défaut REG_SZ de
`HKCU\Software\Google\Chrome\NativeMessagingHosts\com.dc-tech.keeweb`
est le chemin absolu du manifeste ; elle est supprimée à la désinstallation.
Une inscription existante pointant vers un autre manifeste est refusée.

```powershell
py -3 crates/native-messaging/install/host.py install --binary target/release/native-messaging.exe --origin $env:KEEWEB_ALLOWED_ORIGIN --dry-run
py -3 crates/native-messaging/install/host.py install --binary target/release/native-messaging.exe --origin $env:KEEWEB_ALLOWED_ORIGIN
py -3 crates/native-messaging/install/host.py uninstall --dry-run
py -3 crates/native-messaging/install/host.py uninstall
```

Les commandes d'installation ci-dessus échouent volontairement tant que le nom
v1 n'est pas compatible Chrome. Ne pas ajouter le flag de preview sur un profil réel.

## Provision de l'environnement et de l'appairage (Unix)

L'application et le processus host lancé par Chrome doivent hériter de
`KEEWEB_ALLOWED_ORIGIN`. L'opérateur doit fermer complètement Chrome et
l'application puis les relancer depuis une session portant cette variable
(lancer un second Chrome peut réutiliser un processus dépourvu de la variable).

```sh
export KEEWEB_ALLOWED_ORIGIN="$ORIGIN"
# Linux : depuis la même session, lancer les exécutables de l'application et de Chrome.
# macOS : lancer le binaire Chrome directement (pas open, qui peut réutiliser la session).
# /Applications/Google\ Chrome.app/Contents/MacOS/Google\ Chrome
```

Sous Linux, `XDG_RUNTIME_DIR` doit être absolu et identique pour les deux
processus ; sur macOS en son absence, le socket est
`~/Library/Application Support/keeweb/ipc.sock`. Le socket est créé par
l'application, pas par l'installateur.

Le jeton est le jeton d'appairage réel de l'opérateur, au format 32 octets
encodés en 64 caractères hexadécimaux. Ne jamais le passer en argument, le
consigner, le mettre dans un fichier, l'exporter en variable ni le récupérer
dans un terminal affichant le résultat. Utiliser uniquement le magasin de
secrets système, dans une session utilisateur interactive et déverrouillée :

- Linux : saisir le jeton à l'invite masquée de
  `/usr/bin/secret-tool store --label="KeeWeb IPC" application com.dc-tech.keeweb purpose ipc`.
  La commande `lookup` avec ces mêmes attributs est utilisée par le host
  et l'application ; ne pas l'exécuter à l'écran.
- macOS : saisir le jeton à l'invite masquée de
  `/usr/bin/security add-generic-password -U -a "$USER" -s com.dc-tech.keeweb.ipc -w`.
  Le flag -w doit être **le dernier** sans valeur : l'invite interactive évite
  les arguments visibles par les autres processus. Ne pas utiliser -A.
  Le host recherche par service avec `find-generic-password -s com.dc-tech.keeweb.ipc -w`,
  sans recopier la sortie. Éviter les entrées concurrentes pour le même service.
- Windows : aucun mécanisme d'appairage Windows fonctionnel dans T8 ; ne pas
  introduire de fallback fichier ou variable d'environnement.

La désinstallation ne touche pas au magasin de secrets partagé avec
l'application. La révocation du jeton est une opération distincte explicite
de l'opérateur.

## Recette isolée

```sh
bash -n crates/native-messaging/install/install.sh
bash -n crates/native-messaging/install/uninstall.sh
bash -n crates/native-messaging/install/test-install.sh
python3 -m json.tool crates/native-messaging/install/manifest.json >/dev/null
bash crates/native-messaging/install/test-install.sh
```

Ce test crée un HOME temporaire (espaces dans le chemin), un exécutable
synthétique, vérifie le refus du joker et du nom Chrome invalide, le dry-run,
deux installations avec contrôle JSON et chemin absolu, deux désinstallations,
et l'absence de fichiers restants. Aucun lancement de Chrome ni accès au coffre
ou au magasin de secrets. Le script fonctionne sur Linux/macOS ; Windows
nécessite un profil jetable et une recette HKCU distincte.

État de validation T12 : recette isolée Linux passée ; builds Rust release non
exécutés (Cargo absent de l'environnement isolé), macOS et Windows non
disponibles. La CI Rust existante ne lance pas de build release ni cette
recette ; ses résultats ne prouvent pas ces contrôles. Aucun déploiement.
