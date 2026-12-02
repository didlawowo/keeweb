#!/usr/bin/env python3
"""Per-user Native Messaging packaging; never reads pairing secrets."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

NAME = "com.dc-tech.keeweb"
KEY = r"Software\Google\Chrome\NativeMessagingHosts" + "\\" + NAME
ORIGIN = re.compile(r"chrome-extension://[a-p]{32}/?")
CHROME_NAME = re.compile(r"[a-z0-9_]+(?:\.[a-z0-9_]+)*")


def paths():
    home = Path.home()
    if not home.is_absolute() or not home.is_dir():
        raise ValueError("HOME must be an existing absolute directory")
    home = home.resolve()
    if sys.platform == "darwin":
        base = home / "Library/Application Support"
        dest = base / "KeeWeb/native-messaging"
        manifests = base / "Google/Chrome/NativeMessagingHosts"
    elif sys.platform.startswith("linux"):
        dest = home / ".local/lib/keeweb/native-messaging"
        manifests = home / ".config/google-chrome/NativeMessagingHosts"
    elif sys.platform == "win32":
        base = Path(os.environ["LOCALAPPDATA"])
        if not base.is_absolute():
            raise ValueError("LOCALAPPDATA must be absolute")
        dest = base / "KeeWeb/native-messaging"
        manifests = dest
    else:
        raise ValueError("unsupported platform")
    for directory in (dest, manifests):
        if not directory.resolve().is_relative_to(home):
            raise ValueError("destination escapes the user profile")
    suffix = ".exe" if sys.platform == "win32" else ""
    return dest / ("keeweb-native-host" + suffix), manifests / (NAME + ".json")


def check_file(path):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError(f"not a regular managed file: {path}")


def registration(manifest, install, dry):
    if sys.platform != "win32":
        return
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY) as key:
            existing, kind = winreg.QueryValueEx(key, "")
            if kind != winreg.REG_SZ or Path(existing) != manifest:
                raise ValueError("HKCU registration points to a different manifest")
            present = True
    except FileNotFoundError:
        present = False
    if dry:
        return
    if install:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, KEY) as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, str(manifest))
    elif present:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, KEY)


def publish(path, writer, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, filename = tempfile.mkstemp(prefix=".keeweb-", dir=path.parent)
    os.close(fd)
    temporary = Path(filename)
    try:
        writer(temporary)
        temporary.chmod(mode)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, f"ERREUR: {message}\n")


def main():
    parser = Parser(description=__doc__)
    parser.add_argument("action", choices=("install", "uninstall"))
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--origin", help="exact Chrome extension origin")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--contract-preview", action="store_true",
                        help="allow an isolated preview of the invalid v1 host name")
    args = parser.parse_args()
    binary, manifest = paths()
    for path in (binary, manifest):
        check_file(path)
    if manifest.exists():
        previous = json.loads(manifest.read_text(encoding="utf-8"))
        if not isinstance(previous, dict) or previous.get("name") != NAME or previous.get("path") != str(binary):
            raise ValueError("existing manifest is not managed by this installer")
    registration(manifest, False, True)  # check ownership before changes
    if args.action == "uninstall":
        if args.binary is not None or args.origin is not None or args.contract_preview:
            raise ValueError("install options are not valid for uninstall")
        if not args.dry_run:
            registration(manifest, False, False)
            manifest.unlink(missing_ok=True)
            binary.unlink(missing_ok=True)
        print(f"OK: {'would remove' if args.dry_run else 'removed'} {manifest} and {binary}")
        return
    if args.binary is None or args.origin is None or not ORIGIN.fullmatch(args.origin):
        raise ValueError("--binary and exact --origin (32 letters a-p, optional final /) required")
    source = args.binary.resolve(strict=True)
    if not source.is_file() or (os.name != "nt" and not os.access(source, os.X_OK)):
        raise ValueError("source must be an executable regular file")
    if not CHROME_NAME.fullmatch(NAME):
        if not args.contract_preview:
            raise ValueError("v1 host name rejected by Chrome; isolated --contract-preview only")
        print("WARN: contract preview only; Chrome rejects the v1 host name", file=sys.stderr)
    data = json.loads(Path(__file__).with_name("manifest.json").read_text(encoding="utf-8"))
    data.update(path=str(binary), allowed_origins=[args.origin])
    if args.dry_run:
        print(f"OK: would install {binary} and {manifest}")
        return
    had_binary, had_manifest = binary.exists(), manifest.exists()
    try:
        publish(binary, lambda target: shutil.copyfile(source, target), 0o700)
        publish(manifest, lambda target: target.write_text(
            json.dumps(data, ensure_ascii=True, indent=2) + "\n", encoding="utf-8"), 0o600)
        registration(manifest, True, False)
    except (OSError, ValueError):
        if not had_manifest:
            manifest.unlink(missing_ok=True)
        if not had_binary:
            binary.unlink(missing_ok=True)
        raise
    print(f"OK: installed {binary} and {manifest}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as error:
        print(f"ERREUR: {error}", file=sys.stderr)
        sys.exit(1)
