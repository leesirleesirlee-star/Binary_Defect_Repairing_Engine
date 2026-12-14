#!/usr/bin/env bash
# Rebuild the synthetic parameterized CWE-416 case (task #234) on the local Lima
# guest. The analysis host never executes an ELF.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
CC=$CROSS_CC
if [ -z "$CC" ]; then CC=x86_64-linux-gnu-gcc; fi
"$CC" -O0 -g -fno-pie -no-pie -fno-stack-protector "$HERE/source.c" -o "$HERE/../vuln.elf"
