#!/usr/bin/env python3
"""Deterministically select B-line Juliet test cases from a pinned Juliet 1.3 tree.

The NIST Juliet Test Suite for C/C++ v1.3 is downloaded once by
fetch_juliet.sh (URL + zip SHA-256 pinned there and here). This script copies
only the supported-class C test cases we intend to compile for the B-line
corpus, plus the shared testcasesupport files they need, into
benchmark/b-line/juliet/. It never executes a test case and never needs a
compiler; compile verification happens in compile_juliet.sh (Lima guest).

Selection rules (documented so the subset is auditable and reproducible):

* language: C (C/ tree only; the C++ tree is not copied);
* platform: intended Linux x86-64 (compile-verified by the guest harness);
  test cases that are Windows-only (*_w32_*) are excluded by construction;
* defect classes supported by this branch's engine: CWE-121, CWE-122,
  CWE-125, CWE-134, CWE-416, CWE-476;
* Juliet 1.3 has no CWE125_* directory. Its over-read class is
  CWE126_Buffer_Overread (read past the end of a buffer), which is the Juliet
  counterpart of this engine's CWE-125 over-read fixture. The mapping is
  recorded per case as juliet_cwe != engine_cwe;
* CWE-415 (double free) exists in Juliet 1.3 but this branch has no CWE-415
  fixture yet, so it is listed as deferred and not selected.

The curated list below is explicit (not a glob of everything): deterministic
output, bounded size, and one simple not-input-driven sink family per class
where possible. If a pinned path is missing the script fails instead of
silently shrinking the corpus.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

NEWLINE = chr(10)

JULIET_VERSION = "1.3"
JULIET_DATE = "2017-10-01"
JULIET_ZIP_URL = (
    "https://samate.nist.gov/SARD/downloads/test-suites/"
    "2017-10-01-juliet-test-suite-for-c-cplusplus-v1-3.zip"
)
JULIET_SARD_PAGE = "https://samate.nist.gov/SARD/test-suites/112"
JULIET_ZIP_SHA256 = "ada9d7e1c323d283446df3f55bdee0d00bda1fed786785fe98764d58688f38eb"
JULIET_LICENSE = "CC0 1.0 Universal (Public Domain Dedication)"
JULIET_LICENSE_URL = "https://creativecommons.org/publicdomain/zero/1.0/"
JULIET_LICENSE_NOTE = (
    "NIST states: the Juliet Test Suite for C/C++ version 1.3 is not subject "
    "to copyright protection in the United States; to the extent NIST may "
    "claim foreign rights it is made available under the CC0 1.0 Public "
    "Domain License."
)

SUPPORT_FILES = (
    "std_testcase.h",
    "std_testcase_io.h",
    "io.c",
    "std_thread.c",
    "std_thread.h",
)

# engine CWE -> (juliet directory, defect_class, [(case suffix, file glob suffix), ...])
CURATED = {
    "CWE-121": (
        "CWE121_Stack_Based_Buffer_Overflow",
        "stack-buffer-overflow",
        [
            ("char_type_overrun_memcpy-01", "char_type_overrun_memcpy_01.c"),
            ("char_type_overrun_memmove-01", "char_type_overrun_memmove_01.c"),
            ("src_char_declare_cpy-01", "src_char_declare_cpy_01.c"),
            ("dest_char_declare_cpy-01", "dest_char_declare_cpy_01.c"),
            ("CWE129_large-01", "CWE129_large_01.c"),
        ],
    ),
    "CWE-122": (
        "CWE122_Heap_Based_Buffer_Overflow",
        "heap-buffer-overflow",
        [
            ("char_type_overrun_memcpy-01", "char_type_overrun_memcpy_01.c"),
            ("char_type_overrun_memmove-01", "char_type_overrun_memmove_01.c"),
            ("c_dest_char_cpy-01", "c_dest_char_cpy_01.c"),
            ("c_src_char_cpy-01", "c_src_char_cpy_01.c"),
            ("sizeof_struct-01", "sizeof_struct_01.c"),
        ],
    ),
    "CWE-125": (
        "CWE126_Buffer_Overread",
        "buffer-over-read",
        [
            ("char_declare_loop-01", "char_declare_loop_01.c"),
            ("char_declare_memcpy-01", "char_declare_memcpy_01.c"),
            ("malloc_char_memmove-01", "malloc_char_memmove_01.c"),
            ("char_alloca_loop-01", "char_alloca_loop_01.c"),
            ("CWE170_char_strncpy-01", "CWE170_char_strncpy_01.c"),
        ],
    ),
    "CWE-134": (
        "CWE134_Uncontrolled_Format_String",
        "uncontrolled-format-string",
        [
            ("char_environment_printf-01", "char_environment_printf_01.c"),
            ("char_environment_fprintf-01", "char_environment_fprintf_01.c"),
            ("char_environment_snprintf-01", "char_environment_snprintf_01.c"),
            ("char_environment_vprintf-01", "char_environment_vprintf_01.c"),
            ("char_environment_vfprintf-01", "char_environment_vfprintf_01.c"),
        ],
    ),
    "CWE-416": (
        "CWE416_Use_After_Free",
        "use-after-free",
        [
            ("malloc_free_char-01", "malloc_free_char_01.c"),
            ("malloc_free_int-01", "malloc_free_int_01.c"),
            ("malloc_free_struct-01", "malloc_free_struct_01.c"),
            ("malloc_free_long-01", "malloc_free_long_01.c"),
            ("return_freed_ptr-01", "return_freed_ptr_01.c"),
        ],
    ),
    "CWE-476": (
        "CWE476_NULL_Pointer_Dereference",
        "null-pointer-dereference",
        [
            ("char-01", "char_01.c"),
            ("int-01", "int_01.c"),
            ("struct-01", "struct_01.c"),
            ("null_check_after_deref-01", "null_check_after_deref_01.c"),
            ("deref_after_check-01", "deref_after_check_01.c"),
        ],
    ),
}

DEFERRED = {
    "CWE-415": (
        "CWE415_Double_Free",
        "double-free",
        "Juliet 1.3 ships CWE415_Double_Free, but this branch has no CWE-415 "
        "fixture (double-free lands with PR #113). Listed, not compiled.",
    ),
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def locate_c_root(suite_dir: Path) -> Path:
    """Accept either the zip extraction root or the C/ tree itself."""
    for candidate in (suite_dir / "C", suite_dir):
        if (candidate / "testcases").is_dir():
            return candidate.resolve()
    raise SystemExit(
        "error: " + str(suite_dir) + " does not look like an extracted Juliet "
        "C tree (expected testcases/ and testcasesupport/)"
    )


def find_one(c_root: Path, juliet_dir: str, suffix: str) -> Path:
    testcases = c_root / "testcases"
    # Juliet file names carry the class prefix, e.g.
    # CWE121_Stack_Based_Buffer_Overflow__char_type_overrun_memcpy_01.c,
    # so match by suffix anywhere below the class directory.
    matches = sorted(
        path for path in (testcases / juliet_dir).rglob("*" + suffix) if path.is_file()
    )
    if len(matches) != 1:
        raise SystemExit(
            "error: expected exactly one "
            + juliet_dir
            + "/**/"
            + suffix
            + ", found "
            + str(len(matches))
        )
    return matches[0]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--suite-dir", required=True, help="extracted Juliet 1.3 tree (root or C/ directory)"
    )
    parser.add_argument(
        "--out", required=True, help="output juliet/ directory, e.g. benchmark/b-line/juliet"
    )
    parser.add_argument(
        "--pin-zip-sha256",
        default=JULIET_ZIP_SHA256,
        help="expected SHA-256 of the Juliet zip (recorded)",
    )
    parser.add_argument("--force", action="store_true", help="replace an existing output directory")
    args = parser.parse_args(argv)

    suite_dir = Path(args.suite_dir)
    out = Path(args.out)
    c_root = locate_c_root(suite_dir)
    support_src_dir = c_root / "testcasesupport"

    sources_out = out / "sources"
    support_out = out / "support"
    if out.exists() and not args.force:
        raise SystemExit("error: " + str(out) + " exists; pass --force to replace")
    # Only generated artefacts are replaced; a vendored LICENSE file survives.
    for generated in (sources_out, support_out):
        if generated.exists():
            shutil.rmtree(generated)
    selection_old = out / "selection.json"
    if selection_old.is_file():
        selection_old.unlink()
    sources_out.mkdir(parents=True, exist_ok=True)
    support_out.mkdir(parents=True, exist_ok=True)

    support_entries = []
    for name in SUPPORT_FILES:
        src = support_src_dir / name
        if not src.is_file():
            raise SystemExit("error: missing support file " + str(src))
        dst = support_out / name
        shutil.copyfile(src, dst)
        support_entries.append(
            {
                "path": "support/" + name,
                "source_rel": "testcasesupport/" + name,
                "sha256": sha256_file(dst),
                "bytes": dst.stat().st_size,
            }
        )

    cases = []
    for engine_cwe in sorted(CURATED):
        juliet_dir, defect_class, items = CURATED[engine_cwe]
        for case_suffix, file_suffix in items:
            src = find_one(c_root, juliet_dir, file_suffix)
            rel = src.relative_to(c_root)
            rel_posix = rel.as_posix()
            case_id = "juliet-" + engine_cwe.lower().replace("-", "") + "-" + case_suffix
            dst = sources_out / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            function = src.name[: -len(".c")]
            cases.append(
                {
                    "case_id": case_id,
                    "engine_cwe": engine_cwe,
                    "juliet_cwe": juliet_dir.split("_")[0],
                    "juliet_class_dir": juliet_dir,
                    "defect_class": defect_class,
                    "flow_variant": file_suffix.rsplit("_", 1)[-1].replace(".c", ""),
                    "source_rel": rel_posix,
                    "vendored_path": "sources/" + rel_posix,
                    "testcase_function": function,
                    "binary_rel": "binaries/" + engine_cwe.lower() + "/" + case_id + ".elf",
                    "sha256": sha256_file(dst),
                    "bytes": dst.stat().st_size,
                }
            )

    cases.sort(key=lambda item: item["case_id"])
    counts: dict[str, int] = {}
    for item in cases:
        counts[item["engine_cwe"]] = counts.get(item["engine_cwe"], 0) + 1

    # How much do we leave on the table? Count every C test case in each
    # selected Juliet class directory (all sinks/flows), not just the curated
    # subset.  These are full-suite expansion candidates for the B-line run.
    suite_counts: dict[str, int] = {}
    for engine_cwe in sorted(CURATED):
        juliet_dir = CURATED[engine_cwe][0]
        class_dir = c_root / "testcases" / juliet_dir
        suite_counts[engine_cwe] = sum(1 for path in class_dir.rglob("*.c") if path.is_file())

    payload = {
        "schema_version": 1,
        "corpus": "b-line",
        "selection_tool": "benchmark/b-line/select_juliet.py",
        "source": {
            "name": "NIST Juliet Test Suite for C/C++",
            "version": JULIET_VERSION,
            "release_date": JULIET_DATE,
            "language_tree": "C",
            "zip_url": JULIET_ZIP_URL,
            "zip_sha256": args.pin_zip_sha256,
            "sard_page": JULIET_SARD_PAGE,
            "license": JULIET_LICENSE,
            "license_url": JULIET_LICENSE_URL,
            "license_text_file": "LICENSE-CC0-1.0.txt",
            "license_note": JULIET_LICENSE_NOTE,
        },
        "filter": {
            "language": "C",
            "platform": "Linux x86-64 (compile-verified in the Lima guest)",
            "engine_supported_classes": {
                "CWE-121": "stack-buffer-overflow",
                "CWE-122": "heap-buffer-overflow",
                "CWE-125": "buffer-over-read",
                "CWE-134": "uncontrolled-format-string",
                "CWE-416": "use-after-free",
                "CWE-476": "null-pointer-dereference",
            },
            "cwe125_mapping_note": (
                "Juliet 1.3 has no CWE125_* tree. CWE126_Buffer_Overread "
                "(read past the end of a buffer) is the Juliet counterpart of "
                "this engine's CWE-125 over-read fixture; every CWE-125 case "
                "below records juliet_cwe=CWE126."
            ),
            "windows_only_excluded": "test case filenames containing _w32_ are never selected",
            "deferred": {
                key: {
                    "juliet_dir": value[0],
                    "defect_class": value[1],
                    "reason": value[2],
                }
                for key, value in DEFERRED.items()
            },
        },
        "support_files": support_entries,
        "cwe_summary": dict(sorted(counts.items())),
        "full_suite_c_file_counts": dict(sorted(suite_counts.items())),
        "full_suite_count_note": (
            "counts of every .c file under the Juliet class directory "
            "(all sinks and flow variants); only the curated cases above are "
            "vendored and compiled in this preparation pass"
        ),
        "cases": cases,
        "case_count": len(cases),
    }

    selection_path = out / "selection.json"
    selection_path.write_text(
        json.dumps(payload, indent=2, sort_keys=False) + NEWLINE, encoding="utf-8"
    )
    print("selected " + str(len(cases)) + " cases from " + str(c_root))
    print("counts: " + json.dumps(dict(sorted(counts.items()))))
    print("wrote " + str(selection_path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
