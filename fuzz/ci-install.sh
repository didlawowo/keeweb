#!/usr/bin/env bash
# Install versioned upstream release archives; digests from GitHub release metadata.
set -euo pipefail

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$HOME/.cargo/bin"

install_tool() {
  local name=$1 url=$2 sha=$3
  local archive="$tmp/$name.archive" unpack="$tmp/$name"
  mkdir -p "$unpack"
  curl --proto '=https' --tlsv1.2 --fail --location --retry 3 "$url" -o "$archive"
  echo "$sha  $archive" | sha256sum --check --strict
  tar -xf "$archive" -C "$unpack"
  local binary
  binary=$(find "$unpack" -type f -name "$name" -print -quit)
  test -n "$binary"
  install -m 0755 "$binary" "$HOME/.cargo/bin/$name"
  if [[ "$name" == cargo-cyclonedx ]]; then
    cargo cyclonedx --version
  else
    "$HOME/.cargo/bin/$name" --version
  fi
}

for tool in "$@"; do
  case "$tool" in
    audit)
      install_tool cargo-audit \
        https://github.com/rustsec/rustsec/releases/download/cargo-audit/v0.23.0/cargo-audit-x86_64-unknown-linux-gnu-v0.23.0.tgz \
        b77993532b253fcbf550996d7716465ec3d734d4e74e7f87bfb65a19add0fb59
      ;;
    deny)
      install_tool cargo-deny \
        https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.2/cargo-deny-0.22.2-x86_64-unknown-linux-musl.tar.gz \
        9f831cfb5d03a5093c0810091a7bd3b5e4724a1288cbe5718d8ce8cef2590adf
      ;;
    cyclonedx)
      install_tool cargo-cyclonedx \
        https://github.com/CycloneDX/cyclonedx-rust-cargo/releases/download/cargo-cyclonedx-0.5.10/cargo-cyclonedx-x86_64-unknown-linux-gnu.tar.xz \
        2e4ef64a53c0a38d4b7d805c593b5f47ecd29821e98d81e484d03abaa0edb95f
      ;;
    fuzz)
      install_tool cargo-fuzz \
        https://github.com/rust-fuzz/cargo-fuzz/releases/download/0.13.2/cargo-fuzz-0.13.2-x86_64-unknown-linux-musl.tar.gz \
        b5b704018b63e0f151c17a057ac53b5111e1db545d1b9f72fee79f08a545931c
      ;;
    *) echo "Unknown tool: $tool" >&2; exit 1 ;;
  esac
done
