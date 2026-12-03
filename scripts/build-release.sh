#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(python3 - "$ROOT/pyproject.toml" <<'PY'
import sys, tomllib
with open(sys.argv[1], "rb") as source:
    print(tomllib.load(source)["project"]["version"])
PY
)"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid project version: $VERSION" >&2; exit 1; }
OUT="${1:-$ROOT/dist}"
ASSET="mint-cua-relay-$VERSION.tar.gz"
WINDOWS_ASSET="mint-cua-relay-$VERSION-windows.zip"
PREFIX="mint-cua-relay-$VERSION"
mkdir -p "$OUT"
rm -f "$OUT/$ASSET" "$OUT/$ASSET.sha256" "$OUT/$ASSET.sha256.sig" \
  "$OUT/$WINDOWS_ASSET" "$OUT/$WINDOWS_ASSET.sha256" "$OUT/$WINDOWS_ASSET.sha256.sig"
tar --create --gzip --file "$OUT/$ASSET" --directory "$ROOT" \
  --sort=name --owner=0 --group=0 --numeric-owner \
  --exclude='*/__pycache__' --exclude='*.pyc' --exclude='*.egg-info' \
  --transform="s,^,$PREFIX/," \
  README.md install.sh install.ps1 pyproject.toml requirements.lock release-public-key.pem \
  src hermes-plugin packaging scripts windows
python3 "$ROOT/scripts/build-windows-release.py" "$OUT" >/dev/null
(cd "$OUT" && sha256sum "$ASSET" > "$ASSET.sha256")
(cd "$OUT" && sha256sum "$WINDOWS_ASSET" > "$WINDOWS_ASSET.sha256")
echo "$OUT/$ASSET"
echo "$OUT/$ASSET.sha256"
echo "$OUT/$WINDOWS_ASSET"
echo "$OUT/$WINDOWS_ASSET.sha256"
if [[ -n "${MINT_CUA_SIGNING_KEY:-}" ]]; then
  [[ -f "$MINT_CUA_SIGNING_KEY" ]] || { echo "MINT_CUA_SIGNING_KEY is not a file" >&2; exit 1; }
  openssl pkeyutl -sign -inkey "$MINT_CUA_SIGNING_KEY" -rawin \
    -in "$OUT/$ASSET.sha256" -out "$OUT/$ASSET.sha256.sig"
  openssl pkeyutl -sign -inkey "$MINT_CUA_SIGNING_KEY" -rawin \
    -in "$OUT/$WINDOWS_ASSET.sha256" -out "$OUT/$WINDOWS_ASSET.sha256.sig"
  echo "$OUT/$ASSET.sha256.sig"
  echo "$OUT/$WINDOWS_ASSET.sha256.sig"
fi
