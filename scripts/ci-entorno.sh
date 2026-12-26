#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
# The CI environment, shared by the workflows verificar and vigilancia: Debian's packages
# (ADR-0013) and a virtual environment that sees them; only pyHanko (not in Debian, SPK-05)
# and the development tools come from PyPI. Runs as root inside a debian container.
#
#   scripts/ci-entorno.sh            pyHanko 0.25.1, the one berigna is packaged with
#   scripts/ci-entorno.sh reciente   the latest pyHanko with its own dependencies (R-DES-08)
set -eu
PYHANKO=${1:-fija}
# Retries: run 40812048365 failed because deb.debian.org timed out, not because of the code.
echo 'Acquire::Retries "5";' > /etc/apt/apt.conf.d/80-retries
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  ca-certificates git gettext poppler-utils fonts-dejavu-core libpcsclite1 pcscd libccid \
  xmlsec1 \
  python3 python3-venv python3-packaging \
  python3-cryptography python3-asn1crypto python3-lxml python3-pyscard \
  python3-pyhanko-certvalidator python3-signxml python3-requests python3-reportlab \
  python3-qrcode python3-tzlocal python3-click python3-yaml python3-pil \
  meson ninja-build blueprint-compiler desktop-file-utils libglib2.0-bin libglib2.0-dev-bin xvfb xauth \
  appstream \
  python3-gi python3-gi-cairo gir1.2-gtk-4.0 gir1.2-adw-1 gir1.2-poppler-0.18 gir1.2-rsvg-2.0 gir1.2-secret-1 adwaita-icon-theme

git config --global --add safe.directory "$PWD"
python3 -m venv --system-site-packages .venv
.venv/bin/pip install --no-cache-dir -r scripts/requisitos-pruebas.txt \
  -r scripts/requisitos-desarrollo.txt
if [ "$PYHANKO" = reciente ]; then
  # with its dependencies: the latest pyHanko needs newer cryptography and certvalidator
  # than Debian 13 has (SPK-05); they go into the virtual environment, over Debian's
  .venv/bin/pip install --no-cache-dir --upgrade pyHanko
  # Debian 13's signxml 4.0.5 names binary curves that recent cryptography removed, and
  # fails on import; the last signxml 4 no longer does
  .venv/bin/pip install --no-cache-dir --upgrade 'signxml~=4.0'
else
  .venv/bin/pip install --no-cache-dir --no-deps 'pyHanko==0.25.1'
fi
.venv/bin/pip install --no-cache-dir --no-deps -e .
.venv/bin/pip list --format=freeze | grep -i -e '^pyhanko' -e '^cryptography' || true
