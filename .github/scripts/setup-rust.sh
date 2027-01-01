#!/usr/bin/env bash
# Prepare an internal runner: unlike GitHub-hosted images, it ships neither
# rustup, nor a C toolchain, nor xz.
# Usage: setup-rust.sh <toolchain> [rustup toolchain install options...]
set -euo pipefail

readonly RUSTUP_VERSION=1.29.4
# Digest published at static.rust-lang.org/rustup/archive/<version>/x86_64-unknown-linux-gnu/
readonly RUSTUP_SHA256=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13

if [[ $(uname -m) != x86_64 ]]; then
  echo "setup-rust.sh only supports x86_64 runners, found $(uname -m)" >&2
  exit 1
fi

retry="$(dirname "${BASH_SOURCE[0]}")/retry.sh"
bash "$retry" sudo timeout --kill-after=10 120 apt-get update
bash "$retry" sudo timeout --kill-after=10 300 apt-get install -y --no-install-recommends build-essential pkg-config python3 xz-utils

export PATH="$HOME/.cargo/bin:$PATH"
if [[ -n "${GITHUB_PATH:-}" ]]; then
  echo "$HOME/.cargo/bin" >> "$GITHUB_PATH"
fi
# The runner work volume is capped at 2 GiB and the pod is evicted beyond it, so
# build in the container filesystem (10 GiB) and keep only line tables.
if [[ -n "${GITHUB_ENV:-}" ]]; then
  {
    echo "CARGO_TARGET_DIR=$HOME/cargo-target"
    echo "CARGO_PROFILE_DEV_DEBUG=line-tables-only"
    echo "CARGO_INCREMENTAL=0"
  } >> "$GITHUB_ENV"
fi

if ! command -v rustup > /dev/null; then
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --retry 3 \
    --connect-timeout 20 --max-time 120 \
    "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/x86_64-unknown-linux-gnu/rustup-init" \
    -o "$tmp/rustup-init"
  echo "$RUSTUP_SHA256  $tmp/rustup-init" | sha256sum --check --strict
  chmod +x "$tmp/rustup-init"
  "$tmp/rustup-init" -y --no-modify-path --profile minimal --default-toolchain none
fi

bash "$retry" timeout --kill-after=10 180 rustup toolchain install "$@"
rustup show
