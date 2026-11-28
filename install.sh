#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="${SCRIPT_DIR}/code-security-defense"
DST="${HOME}/.gemini/config/skills/code-security-defense"

mkdir -p "$(dirname "${DST}")"
rm -rf "${DST}"
cp -R "${SRC}" "${DST}"
echo "Installed code-security-defense skill to: ${DST}"
