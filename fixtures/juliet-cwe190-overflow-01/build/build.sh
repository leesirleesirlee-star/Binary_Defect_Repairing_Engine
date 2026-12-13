#!/usr/bin/env bash
# Rebuild fixtures/juliet-cwe190-overflow-01/vuln.elf and build/defect.s from the committed
# Juliet 1.3 source. Runs in the local Lima guest (limactl shell binaryrepair);
# the analysis host never executes an ELF.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
CC=$CROSS_CC
if [ -z "$CC" ]; then CC=x86_64-linux-gnu-gcc; fi
"$CC" -O0 -g -fno-pie -no-pie -fno-stack-protector -DINCLUDEMAIN \
    -I "$HERE/support" "$HERE/source.c" "$HERE/support/io.c" \
    -o "$HERE/../vuln.elf" -lpthread
"$CC" -S -O0 -fno-pie -fno-stack-protector -DINCLUDEMAIN \
    -I "$HERE/support" "$HERE/source.c" -o "$HERE/defect.s"
