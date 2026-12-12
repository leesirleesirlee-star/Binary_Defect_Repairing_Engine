#!/usr/bin/env bash
# Reproducibly fetch the pinned NIST Juliet Test Suite for C/C++ v1.3 and
# select the B-line supported-class subset.
#
#   bash benchmark/b-line/fetch_juliet.sh
#
# The 145 MiB zip is downloaded once to a scratch directory (not committed),
# SHA-256 verified against the pinned digest, extracted, and filtered by
# select_juliet.py into benchmark/b-line/juliet/ (sources + support +
# selection.json + CC0 license text).  Set JULIET_WORKDIR to keep the download
# elsewhere; set JULIET_ZIP to reuse an existing zip without downloading.
#
# Provenance: https://samate.nist.gov/SARD/test-suites/112
# License: CC0 1.0 Universal (public domain dedication); see
# https://creativecommons.org/publicdomain/zero/1.0/
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
WORKDIR="${JULIET_WORKDIR:-/tmp/bline-juliet-work}"
ZIP="$WORKDIR/juliet-c-cpp-1.3.zip"
SUITE_DIR="$WORKDIR/suite"
URL="https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-c-cplusplus-v1-3.zip"
SHA256="ada9d7e1c323d283446df3f55bdee0d00bda1fed786785fe98764d58688f38eb"
LICENSE_URL="https://creativecommons.org/publicdomain/zero/1.0/legalcode.txt"
V_DEFAULT="/Users/huageorge/Desktop/AI驱动的二进制漏洞自动修复与正确性验证/binary-repair-gui/.venv/bin/python"
PY="${PYTHON:-}"
if [ -z "$PY" ]; then
    if [ -x "$V_DEFAULT" ]; then PY="$V_DEFAULT"; else PY="python3"; fi
fi
command -v "$PY" >/dev/null 2>&1 || { echo "error: python '$PY' not found" >&2; exit 2; }

mkdir -p "$WORKDIR"
if [ -n "${JULIET_ZIP:-}" ] && [ -z "${JULIET_WORKDIR:-}" ]; then
    ZIP="$JULIET_ZIP"
fi

echo "[1/4] Juliet C/C++ v1.3 zip"
if [ -f "$ZIP" ]; then
    echo "  using existing zip: $ZIP"
elif [ -f "${JULIET_ZIP:-/nonexistent}" ]; then
    ZIP="${JULIET_ZIP}"
    echo "  using existing zip: $ZIP"
else
    echo "  downloading: $URL"
    curl -fL --retry 3 --retry-delay 2 -o "$ZIP.part" "$URL"
    mv "$ZIP.part" "$ZIP"
fi
ACTUAL=$("$PY" -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$ZIP")
if [ "$ACTUAL" != "$SHA256" ]; then
    echo "error: SHA-256 mismatch for $ZIP" >&2
    echo "  expected: $SHA256" >&2
    echo "  actual:   $ACTUAL" >&2
    echo "  delete the zip and re-download (or set JULIET_ZIP to a verified copy)" >&2
    exit 3
fi
echo "  sha256 ok: $SHA256"

echo "[2/4] extracting C/ tree"
if [ ! -d "$SUITE_DIR/C" ]; then
    rm -rf "$SUITE_DIR"
    mkdir -p "$SUITE_DIR"
    unzip -q "$ZIP" -d "$SUITE_DIR"
fi
echo "  suite: $SUITE_DIR"

echo "[3/4] selecting supported-class C test cases"
"$PY" "$HERE/select_juliet.py" --suite-dir "$SUITE_DIR" --out "$HERE/juliet" --force

echo "[4/4] vendoring CC0 license text"
curl -fsS -m 30 -o "$HERE/juliet/LICENSE-CC0-1.0.txt" "$LICENSE_URL" || {
    echo "warning: could not refresh CC0 license text; keeping any existing copy" >&2
}
wc -c "$HERE/juliet/LICENSE-CC0-1.0.txt" 2>/dev/null | sed 's/^/  license bytes: /'

echo "done: $HERE/juliet (see selection.json)"
