#!/usr/bin/env bash
# Prepare an internal runner: unlike GitHub-hosted images, it ships neither
# rustup, nor a C toolchain, nor xz.
# Usage: setup-rust.sh <toolchain> [rustup toolchain install options...]
set -euo pipefail

readonly RUSTUP_VERSION=1.29.4
# Digest published at static.rust-lang.org/rustup/archive/<version>/x86_64-unknown-linux-gnu/
readonly RUSTUP_SHA256=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13

sudo apt-get update
sudo apt-get install -y --no-install-recommends build-essential pkg-config python3 xz-utils

export PATH="$HOME/.cargo/bin:$PATH"
echo "$HOME/.cargo/bin" >> "$GITHUB_PATH"

if ! command -v rustup > /dev/null; then
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --retry 3 \
    "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/x86_64-unknown-linux-gnu/rustup-init" \
    -o "$tmp/rustup-init"
  echo "$RUSTUP_SHA256  $tmp/rustup-init" | sha256sum --check --strict
  chmod +x "$tmp/rustup-init"
  "$tmp/rustup-init" -y --no-modify-path --profile minimal --default-toolchain none
fi

rustup toolchain install "$@"
rustup show
