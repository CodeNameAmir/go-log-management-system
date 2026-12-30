#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:?usage: update-aur.sh <version> <tarball-sha256> <desktop-sha256> <icon-sha256>}"
TARBALL_SHA="${2:?missing tarball sha256}"
DESKTOP_SHA="${3:?missing desktop sha256}"
ICON_SHA="${4:?missing icon sha256}"
OUT_DIR="${5:-packaging/aur}"

URL="https://github.com/CodeNameAmir/go-log-management-system"

mkdir -p "$OUT_DIR"

cat > "$OUT_DIR/PKGBUILD" <<EOF
# Maintainer: Amir <codenameamir@users.noreply.github.com>
pkgname=logbook-bin
pkgver=${VERSION}
pkgrel=1
pkgdesc="LogBook - Self-hosted and cloud-synced log management system with system tray"
arch=('x86_64')
url="${URL}"
license=('MIT')
depends=('gtk3' 'libayatana-appindicator')
provides=('logbook')
conflicts=('logbook')
source=("logbook-\${pkgver}-linux-amd64.tar.gz::\${url}/releases/download/v\${pkgver}/logbook-portable-linux-amd64.tar.gz"
        "logbook.desktop::https://raw.githubusercontent.com/CodeNameAmir/go-log-management-system/v\${pkgver}/packaging/linux/logbook.desktop"
        "logbook.png::https://raw.githubusercontent.com/CodeNameAmir/go-log-management-system/v\${pkgver}/web/static/logo.png")
sha256sums=('${TARBALL_SHA}'
            '${DESKTOP_SHA}'
            '${ICON_SHA}')

package() {
  install -Dm755 "\${srcdir}/logbook-portable-linux-amd64" "\${pkgdir}/usr/bin/logbook"
  install -Dm644 "\${srcdir}/logbook.desktop" "\${pkgdir}/usr/share/applications/logbook.desktop"
  install -Dm644 "\${srcdir}/logbook.png" "\${pkgdir}/usr/share/icons/hicolor/128x128/apps/logbook.png"
}
EOF

cat > "$OUT_DIR/.SRCINFO" <<EOF
pkgbase = logbook-bin
	pkgdesc = LogBook - Self-hosted and cloud-synced log management system with system tray
	pkgver = ${VERSION}
	pkgrel = 1
	url = ${URL}
	arch = x86_64
	license = MIT
	depends = gtk3
	depends = libayatana-appindicator
	provides = logbook
	conflicts = logbook
	source = logbook-${VERSION}-linux-amd64.tar.gz::${URL}/releases/download/v${VERSION}/logbook-portable-linux-amd64.tar.gz
	source = logbook.desktop::https://raw.githubusercontent.com/CodeNameAmir/go-log-management-system/v${VERSION}/packaging/linux/logbook.desktop
	source = logbook.png::https://raw.githubusercontent.com/CodeNameAmir/go-log-management-system/v${VERSION}/web/static/logo.png
	sha256sums = ${TARBALL_SHA}
	sha256sums = ${DESKTOP_SHA}
	sha256sums = ${ICON_SHA}

pkgname = logbook-bin
EOF

echo "Updated AUR files in $OUT_DIR for version $VERSION"
