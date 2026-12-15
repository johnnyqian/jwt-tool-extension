#!/usr/bin/env bash
#
# Package the JWT Studio extension into a distributable zip.
#
# - Windows (Git Bash): uses PowerShell Compress-Archive directly.
# - macOS/Linux: uses `zip`.
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [ ! -f manifest.json ]; then
  echo "Error: manifest.json not found in $SCRIPT_DIR" >&2
  exit 1
fi

VERSION="$(node -p "require('./manifest.json').version" 2>/dev/null || true)"
if [ -z "$VERSION" ]; then
  VERSION="$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' manifest.json | head -n1)"
fi
[ -z "$VERSION" ] && VERSION="0.0.0"

STAMP="$(date +%Y-%m-%d_%H%M%S)"
OUT_DIR="$SCRIPT_DIR/dist"
OUT="$OUT_DIR/jwt-studio-v${VERSION}_${STAMP}.zip"
mkdir -p "$OUT_DIR"
rm -f "$OUT"

case "$(uname -s 2>/dev/null || echo unknown)" in
  MINGW*|MSYS*|CYGWIN*)
    # Windows / Git Bash: use PowerShell directly.
    WIN_DIR="$(cygpath -w "$SCRIPT_DIR" 2>/dev/null || echo "$SCRIPT_DIR")"
    WIN_OUT="$(cygpath -w "$OUT" 2>/dev/null || echo "$OUT")"
    JWT_SRC="$WIN_DIR" JWT_DST="$WIN_OUT" powershell.exe -NoProfile -Command '
      $ErrorActionPreference = "Stop"
      $exclude = @("pack.sh", "pack.ps1", "dist", "images", ".git", ".gitignore", ".DS_Store")
      $items = Get-ChildItem -LiteralPath $env:JWT_SRC -Force | Where-Object {
        ($exclude -notcontains $_.Name) -and
        ($_.Name -notlike "__test*") -and
        ($_.Name -notlike "*.zip")
      }
      Compress-Archive -Path $items.FullName -DestinationPath $env:JWT_DST -Force
    '
    ;;
  *)
    zip -r "$OUT" . \
      -x "pack.sh" \
      -x ".gitignore" \
      -x "pack.ps1" \
      -x "dist/*" \
      -x "dist/" \
      -x "images/*" \
      -x "images/" \
      -x ".DS_Store" \
      -x "*.DS_Store" \
      -x "__test*" \
      -x ".git/*" \
      -x "*.zip" \
      > /dev/null
    ;;
esac

if [ ! -f "$OUT" ]; then
  echo "Error: archive was not created." >&2
  exit 1
fi

echo "Generated ${OUT##*/}"