#!/bin/bash
# Builds the remote-keyfile-<version>-noarch.txz Slackware package from source/.
# Run this on Linux/macOS with bash + tar (no Unraid-specific tools needed).
set -euo pipefail

NAME="remote-keyfile"
VERSION="2026.12.04.2"
PKG="${NAME}-${VERSION}-noarch.txz"
SRC="source/${NAME}"
PLG="${NAME}.plg"

# Catch invalid XML in the .plg before it ever gets pushed/installed — a
# literal "<" in CHANGES text (e.g. "</body>", "<img>") parses as a real,
# unmatched tag and breaks the whole file for Unraid's plugin installer.
python3 - "${PLG}" <<'EOF'
import sys, xml.parsers.expat
p = xml.parsers.expat.ParserCreate()
p.DefaultHandler = lambda data: None
with open(sys.argv[1], 'rb') as f:
    data = f.read()
try:
    p.Parse(data, True)
except Exception as e:
    print(f"ERROR: {sys.argv[1]} is not well-formed XML: {e}", file=sys.stderr)
    sys.exit(1)
EOF

# Strip any macOS resource-fork / Finder metadata files (._*, .DS_Store) that
# accumulate under source/ when working on macOS, so they don't ship in the package.
find "${SRC}" \( -name '._*' -o -name '.DS_Store' \) -delete

rm -f "${PKG}"
TAR_OPTS=(--numeric-owner --owner=0 --group=0 --exclude='._*' --exclude='.DS_Store')
if tar --version 2>/dev/null | grep -q 'GNU tar'; then
  # Reproducible with GNU tar (Linux, the release workflow): sorted names, fixed mtime, single-threaded xz.
  # The same commit always gives the same bytes, so the MD5 in the .plg stays valid for a rebuilt package.
  EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}
  COPYFILE_DISABLE=1 tar "${TAR_OPTS[@]}" --format=gnu --sort=name --mtime="@${EPOCH}" \
      -cf - -C "${SRC}" . | xz -9 -T1 > "${PKG}"
else
  # BSD tar (macOS): fine for local testing; release packages come from the workflow.
  COPYFILE_DISABLE=1 tar "${TAR_OPTS[@]}" -cJf "${PKG}" -C "${SRC}" .
fi

echo "Built ${PKG}"
md5sum "${PKG}" 2>/dev/null || md5 "${PKG}"
