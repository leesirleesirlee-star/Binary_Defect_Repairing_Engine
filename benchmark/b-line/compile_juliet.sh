#!/usr/bin/env bash
# B-line Juliet compile harness (host side).
#
# Compiles the pinned, vendored Juliet 1.3 subset into ELF64 ET_EXEC binaries
# inside the Lima guest (x86_64-linux-gnu-gcc under qemu-user binfmt), verifies
# each ELF there with readelf, proves a bit-identical rebuild, and brings the
# bytes back as base64.  The macOS host never executes an ELF; it only ships
# source text out and receives base64 back.
#
# Usage:
#   bash benchmark/b-line/compile_juliet.sh
#
# Environment:
#   LIMA_INSTANCE    Lima instance name            (default: binaryrepair)
#   LIMACTL          limactl binary                (default: limactl)
#   BLINE_GUEST_WORK guest scratch directory       (default: /tmp/bline-juliet-compile)
#   PYTHON           host Python 3 with stdlib     (default: repo V venv or python3)
#
# Prerequisite: bash benchmark/b-line/fetch_juliet.sh (creates juliet/selection.json).
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
JULIET_DIR="$HERE/juliet"
SELECTION="$JULIET_DIR/selection.json"
BINARIES="$HERE/binaries"
INSTANCE="${LIMA_INSTANCE:-binaryrepair}"
LIMACTL="${LIMACTL:-limactl}"
GUEST_WORK="${BLINE_GUEST_WORK:-/tmp/bline-juliet-compile}"
V_DEFAULT="/Users/huageorge/Desktop/AI驱动的二进制漏洞自动修复与正确性验证/binary-repair-gui/.venv/bin/python"
PY="${PYTHON:-}"
if [ -z "$PY" ]; then
    if [ -x "$V_DEFAULT" ]; then PY="$V_DEFAULT"; else PY="python3"; fi
fi

if [ ! -f "$SELECTION" ]; then
    echo "error: $SELECTION missing; run: bash $HERE/fetch_juliet.sh" >&2
    exit 2
fi
command -v "$LIMACTL" >/dev/null 2>&1 || { echo "error: limactl not found" >&2; exit 2; }
"$LIMACTL" shell "$INSTANCE" -- true >/dev/null 2>&1 || {
    echo "error: Lima instance '$INSTANCE' is not usable; start it with: limactl start $INSTANCE" >&2
    exit 2
}
command -v "$PY" >/dev/null 2>&1 || { echo "error: python '$PY' not found" >&2; exit 2; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/bline-compile.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

echo "[1/5] writing compile list from $SELECTION"
"$PY" - "$SELECTION" "$TMP/compile-list.tsv" <<'PYEOF'
import json
import sys

selection = json.load(open(sys.argv[1], encoding="utf-8"))
out = []
for case in selection["cases"]:
    out.append("\t".join([
        case["case_id"],
        case["vendored_path"],
        case["engine_cwe"],
        case["testcase_function"],
    ]))
with open(sys.argv[2], "w", encoding="utf-8") as handle:
    handle.write("\n".join(out) + "\n")
print("  cases: %d" % len(out))
PYEOF

echo "[2/5] packing sources + compile list"
# COPYFILE_DISABLE/--no-xattrs keeps macOS AppleDouble/xattr metadata out of the
# archive so the guest tar produces no warnings (bytes are not part of any hash).
COPYFILE_DISABLE=1 tar --no-xattrs -czf "$TMP/input.tgz" -C "$JULIET_DIR" sources support -C "$TMP" compile-list.tsv
base64 < "$TMP/input.tgz" > "$TMP/input.b64"
echo "  input.tgz: $(wc -c < "$TMP/input.tgz" | tr -d ' ') bytes"

echo "[3/5] uploading to Lima guest ($INSTANCE:$GUEST_WORK)"
"$LIMACTL" shell "$INSTANCE" -- bash -lc \
    "rm -rf '$GUEST_WORK' && mkdir -p '$GUEST_WORK' && base64 -d > '$GUEST_WORK/input.tar.gz' && tar xzf '$GUEST_WORK/input.tar.gz' -C '$GUEST_WORK' && ls '$GUEST_WORK'" \
    < "$TMP/input.b64" > /dev/null

echo "[4/5] compiling + readelf self-check inside the guest"
"$LIMACTL" shell "$INSTANCE" -- bash -s -- "$GUEST_WORK" \
    < "$HERE/tools/guest_compile.sh" > "$TMP/result.txt" 2> "$TMP/guest.stderr" || {
        echo "error: guest compile stage failed; stderr:" >&2
        sed -n '1,40p' "$TMP/guest.stderr" >&2
        exit 3
    }
if ! grep -q '^RESULT_END$' "$TMP/result.txt"; then
    echo "error: guest report is truncated; stderr:" >&2
    sed -n '1,40p' "$TMP/guest.stderr" >&2
    exit 3
fi

echo "[5/5] verifying and collecting binaries"
"$PY" "$HERE/tools/assemble_build_report.py" \
    --result "$TMP/result.txt" \
    --binaries "$BINARIES" \
    --selection "$SELECTION" \
    --juliet-dir "$JULIET_DIR" \
    --tmp-dir "$TMP"

echo "done: binaries under $BINARIES"
