#!/bin/sh
# Exact build recipe for fixtures/double-free-01 (independent C build).
#
# BUILD-ONLY. Runs on the local Lima guest (Ubuntu 24.04 aarch64) with the
# x86-64 cross toolchain; the analysis host never executes or builds the ELF.
#
# Verified guest environment (2026-12-12):
#   uname -m                                aarch64
#   uname -r                                6.8.0-149-generic
#   /usr/bin/x86_64-linux-gnu-gcc-13 --version
#     x86_64-linux-gnu-gcc-13 (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0
#   /usr/bin/x86_64-linux-gnu-ld --version
#     GNU ld (GNU Binutils for Ubuntu) 2.42
#   glibc (guest python platform.libc_ver)  2.39
#
# The output is a non-PIE ET_EXEC x86-64 ELF with a symbol table, no stack
# protector, no build-id and no PIE, so two runs produce byte-identical bytes
# (recorded as binary.sha256 == second_sha256 in fixture-manifest.json).
#
# Execution evidence (guests/CI only) runs the ELF through qemu-x86_64:
#   qemu-x86_64 --version -> 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.18)
set -eu
cd "$(dirname "$0")"

CC=/usr/bin/x86_64-linux-gnu-gcc-13
"$CC" -O0 -g0 -fno-stack-protector -fno-pie -no-pie -fno-builtin \
    -m64 -Wall -Wextra -Wl,-z,noexecstack -Wl,--build-id=none \
    -o ../vuln.elf defect.c

# Regenerate the checked-in compiler listing (build/defect.s); it is NOT input
# to the build - the ELF above is compiled from defect.c directly.
"$CC" -O0 -g0 -fno-stack-protector -fno-pie -no-pie -fno-builtin \
    -m64 -Wall -Wextra -S -o defect.s defect.c

chmod +x ../vuln.elf 2>/dev/null || true
