#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
root=$(cd -- "$root" && pwd -P)
export HOME="$root/profile with spaces"
mkdir -p "$HOME"
source_binary="$root/synthetic-host"
printf '#!/bin/sh\nexit 0\n' > "$source_binary"
chmod +x "$source_binary"
origin=chrome-extension://abcdefghijklmnopabcdefghijklmnop
case $(uname -s) in
  Linux) manifest="$HOME/.config/google-chrome/NativeMessagingHosts/com.dc-tech.keeweb.json"; binary="$HOME/.local/lib/keeweb/native-messaging/keeweb-native-host" ;;
  Darwin) manifest="$HOME/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.dc-tech.keeweb.json"; binary="$HOME/Library/Application Support/KeeWeb/native-messaging/keeweb-native-host" ;;
  *) printf 'ERREUR: unsupported test OS\n' >&2; exit 1 ;;
esac
if "$here/install.sh" --binary "$source_binary" --origin "$origin"; then
  printf 'ERREUR: invalid v1 host name accepted without preview\n' >&2; exit 1
fi
if "$here/install.sh" --contract-preview --binary "$source_binary" --origin '*'; then
  printf 'ERREUR: wildcard accepted\n' >&2; exit 1
fi
"$here/install.sh" --contract-preview --dry-run --binary "$source_binary" --origin "$origin"
[[ -z $(find "$HOME" -mindepth 1 -print) ]]
for _ in 1 2; do
  "$here/install.sh" --contract-preview --binary "$source_binary" --origin "$origin"
  python3 - "$manifest" "$binary" "$origin" <<'PY'
import json, pathlib, sys
manifest, binary, origin = sys.argv[1:]
data = json.loads(pathlib.Path(manifest).read_text())
assert data == dict(name="com.dc-tech.keeweb", description="KeeWeb native host",
                    path=binary, type="stdio", allowed_origins=[origin])
assert pathlib.Path(binary).is_absolute()
PY
  cmp "$source_binary" "$binary"
  [[ -x "$binary" ]]
done
"$here/uninstall.sh" --dry-run
[[ -f "$manifest" && -f "$binary" ]]
for _ in 1 2; do
  "$here/uninstall.sh"
  [[ ! -e "$manifest" && ! -e "$binary" ]]
done
[[ -z $(find "$HOME" -type f -print) ]]
printf 'OK: isolated lifecycle checks passed\n'
