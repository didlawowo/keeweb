"""Reject missing or empty CycloneDX output for any workspace member."""
import json
from pathlib import Path
import subprocess

metadata = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"]
))
members = set(metadata["workspace_members"])
for package in metadata["packages"]:
    if package["id"] not in members:
        continue
    directory = Path(package["manifest_path"]).parent
    outputs = list(directory.glob("*.cdx.json"))
    if not outputs:
        raise SystemExit(f"Missing CycloneDX SBOM for {package['name']}")
    for output in outputs:
        bom = json.loads(output.read_text())
        if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != "1.5":
            raise SystemExit(f"Invalid CycloneDX format: {output}")
        if bom.get("metadata", {}).get("component", {}).get("name") != package["name"]:
            raise SystemExit(f"Wrong SBOM component: {output}")
        print(f"Verified {output}")
