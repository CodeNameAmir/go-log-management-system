#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.0.0}"
BINARY="${2:-dist/logbook-portable-linux-amd64}"
OUT="${3:-dist/logbook-${VERSION}-linux-amd64.AppImage}"

if [ ! -f "$BINARY" ]; then
  echo "error: binary not found: $BINARY" >&2
  exit 1
fi

APPDIR="$(mktemp -d)/LogBook.AppDir"
trap 'rm -rf "$(dirname "$APPDIR")"' EXIT

mkdir -p "$APPDIR/usr/bin"
mkdir -p "$APPDIR/usr/share/applications"
mkdir -p "$APPDIR/usr/share/icons/hicolor/128x128/apps"

cp "$BINARY" "$APPDIR/usr/bin/logbook"
chmod 0755 "$APPDIR/usr/bin/logbook"

cp packaging/linux/logbook.desktop "$APPDIR/logbook.desktop"
cp packaging/linux/logbook.desktop "$APPDIR/usr/share/applications/logbook.desktop"

cp web/static/logo.png "$APPDIR/logbook.png"
cp web/static/logo.png "$APPDIR/usr/share/icons/hicolor/128x128/apps/logbook.png"
ln -sf logbook.png "$APPDIR/.DirIcon"

cat > "$APPDIR/AppRun" <<'EOF'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
exec "$HERE/usr/bin/logbook" "$@"
EOF
chmod 0755 "$APPDIR/AppRun"

mkdir -p "$(dirname "$OUT")"

APPIMAGETOOL="${APPIMAGETOOL:-appimagetool}"
if ! command -v "$APPIMAGETOOL" >/dev/null 2>&1; then
  echo "error: appimagetool not found in PATH" >&2
  exit 1
fi

ARCH=x86_64 "$APPIMAGETOOL" --no-appstream "$APPDIR" "$OUT"
chmod 0755 "$OUT"
echo "Built AppImage: $OUT"
