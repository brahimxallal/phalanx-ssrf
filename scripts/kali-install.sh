#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required" >&2
  exit 1
fi

if ! command -v pipx >/dev/null 2>&1; then
  echo "pipx is required. On Kali: sudo apt install pipx && pipx ensurepath" >&2
  exit 1
fi

pipx install --force "${ROOT_DIR}"
echo "Installed phalanx. Run: phalanx doctor"
