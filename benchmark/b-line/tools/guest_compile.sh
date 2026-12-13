#!/usr/bin/env bash
# Guest-side half of the B-line Juliet compile harness.
#
# This script runs ONLY inside the Lima guest (x86_64-linux-gnu-gcc + qemu
# binfmt).  It builds each selected Juliet 1.3 test case into a non-PIE,
# unstripped ELF64 ET_EXEC, verifies the ELF with readelf, proves a
# bit-identical rebuild, and streams the passing binaries back to the host as
# base64 so the host never executes or needs to understand an ELF.
#
# Input (prepared by ../compile_juliet.sh and extracted here):
#   $WORK_DIR/compile-list.tsv   case_id <TAB> source <TAB> engine-cwe <TAB> function
#   $WORK_DIR/sources/...        vendored Juliet sources
#   $WORK_DIR/support/           std_testcase.h, io.c, ...
#
# Output on stdout:
#   RESULT_BEGIN ... RESULT_END   TSV report (one CASE line per test case)
#   TAR_BEGIN ... TAR_END         base64 of a tar.gz holding passing ELFs
set -uo pipefail

WORK_DIR="${1:?usage: guest_compile.sh WORK_DIR}"
cd "$WORK_DIR" || exit 2

CC="${CROSS_CC:-x86_64-linux-gnu-gcc}"
CFLAGS="-O0 -g -fno-pie -no-pie -fno-stack-protector -DINCLUDEMAIN -I support"
LDFLAGS="-lpthread"

rm -rf out1 out2 package report.tsv
mkdir -p out1 out2 package

GCC_ID=$("$CC" --version | head -1 | tr -d '\r' | tr '\t' ' ')
READELF_ID=$(readelf --version | head -1 | tr -d '\r' | tr '\t' ' ')
UNAME_M=$(uname -m)

echo "RESULT_BEGIN"
printf 'META\tuname_m\t%s\n' "$UNAME_M"
printf 'META\tgcc\t%s\n' "$GCC_ID"
printf 'META\treadelf\t%s\n' "$READELF_ID"
printf 'META\tcflags\t%s\n' "$CFLAGS"
printf 'META\tldflags\t%s\n' "$LDFLAGS"

while IFS="$(printf '\t')" read -r case_id src_rel engine_cwe function_name; do
    [ -z "${case_id:-}" ] && continue
    [ -z "${src_rel:-}" ] && continue
    err_file="out1/$case_id.stderr"
    if "$CC" $CFLAGS "$src_rel" support/io.c -o "out1/$case_id.elf" $LDFLAGS 2>"$err_file"; then
        "$CC" $CFLAGS "$src_rel" support/io.c -o "out2/$case_id.elf" $LDFLAGS 2>/dev/null
        sha1=$(sha256sum "out1/$case_id.elf" | cut -d' ' -f1)
        if [ -f "out2/$case_id.elf" ]; then
            sha2=$(sha256sum "out2/$case_id.elf" | cut -d' ' -f1)
        else
            sha2="missing"
        fi
        bytes=$(wc -c < "out1/$case_id.elf" | tr -d ' ')
        hdr=$(readelf -h "out1/$case_id.elf" 2>/dev/null)
        elf_class=$(printf '%s\n' "$hdr" | awk -F: '/Class:/{gsub(/ /,"",$2); print $2}')
        elf_type=$(printf '%s\n' "$hdr" | awk -F: '/Type:/{print $2}' | awk '{print $1}')
        elf_machine=$(printf '%s\n' "$hdr" | awk -F: '/Machine:/{print $2}' | sed 's/^ *//; s/ *$//')
        syms=$(readelf -sW "out1/$case_id.elf" 2>/dev/null)
        bad_sym=$(printf '%s\n' "$syms" | grep -c " ${function_name}_bad$")
        good_sym=$(printf '%s\n' "$syms" | grep -c " ${function_name}_good$")
        main_sym=$(printf '%s\n' "$syms" | grep -c " main$")
        if readelf -S "out1/$case_id.elf" 2>/dev/null | grep -q '\.debug_info'; then
            debug_info=1
        else
            debug_info=0
        fi
        if [ "$sha1" = "$sha2" ]; then det=1; else det=0; fi
        status=FAIL
        if [ "$elf_class" = "ELF64" ] && [ "$elf_type" = "EXEC" ] \
           && [ "$elf_machine" = "Advanced Micro Devices X86-64" ] \
           && [ "$bad_sym" -ge 1 ] && [ "$good_sym" -ge 1 ] && [ "$main_sym" -ge 1 ] \
           && [ "$debug_info" = "1" ] && [ "$det" = "1" ]; then
            status=PASS
        fi
        mkdir -p "package/${engine_cwe,,}"
        if [ "$status" = "PASS" ]; then
            cp "out1/$case_id.elf" "package/${engine_cwe,,}/$case_id.elf"
        fi
        printf 'CASE\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t\n' \
            "$case_id" "$status" "$sha1" "$bytes" "$elf_class" "$elf_type" \
            "$elf_machine" "$bad_sym" "$good_sym" "$main_sym" "$debug_info" "$det"
    else
        shakey=$(sha256sum "$err_file" | cut -d' ' -f1)
        hint=$(head -n 3 "$err_file" | tr '\t\n' '  ' | cut -c1-180)
        printf 'CASE\t%s\tFAIL\t%s\t0\t-\t-\t-\t0\t0\t0\t0\t0\t%s\n' \
            "$case_id" "$shakey" "$hint"
    fi
done < compile-list.tsv

echo "RESULT_END"
tar czf elfs.tgz package
echo "TAR_BEGIN"
base64 elfs.tgz
echo "TAR_END"
