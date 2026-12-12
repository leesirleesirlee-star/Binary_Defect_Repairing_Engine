#!/usr/bin/env python3
"""Compose benchmark/b-line/manifest.json from the pinned inputs.

Inputs (all committed):
  juliet/selection.json        pinned Juliet 1.3 source + selected/compiled cases
  binaries/build-report.json   guest compile + readelf self-check evidence
  cve/candidates-spec.json     curated real-CVE candidate list (chosen PoC repo)
  cve/poc-evidence.json        GitHub availability evidence for each PoC link
  cve/nvd-cve-2.0.json         NVD CVE API 2.0 snapshot (affected versions, CWE)

The manifest is deterministic: same inputs produce byte-identical output (no
generation timestamps; network observations carry their recorded date).
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

NEWLINE = chr(10)

ENGINE_CLASSES = {
    "CWE-121": "stack-buffer-overflow",
    "CWE-122": "heap-buffer-overflow",
    "CWE-125": "buffer-over-read",
    "CWE-134": "uncontrolled-format-string",
    "CWE-416": "use-after-free",
    "CWE-476": "null-pointer-dereference",
}

# NVD CWE ids that are related to, but not directly covered by, this branch's
# engine classes.  Recorded so the candidate list is honest about alignment.
RELATED_CWES = {
    "CWE-119": "improper restriction of operations within a memory buffer (umbrella)",
    "CWE-190": "integer overflow or wraparound (root cause)",
    "CWE-191": "integer underflow (root cause)",
    "CWE-195": "signed to unsigned conversion",
    "CWE-197": "numeric truncation",
    "CWE-362": "concurrent execution / race condition",
    "CWE-415": "double free (engine fixture pending PR #113 on this branch)",
    "CWE-476": "null pointer dereference",
    "CWE-590": "free of memory not on the heap",
    "CWE-665": "improper initialization",
    "CWE-787": "out-of-bounds write (no dedicated engine fixture on this branch)",
    "CWE-824": "access of uninitialized pointer",
    "CWE-843": "type confusion",
    "CWE-862": "missing authorization",
    "CWE-863": "incorrect authorization",
    "CWE-269": "improper privilege management",
    "CWE-59": "link following",
}

BLINE_FIT = {
    # target_kind -> fit label
    "userland-elf": "direct-elf64-target",
    "library-elf": "direct-elf64-target (shared library)",
    "kernel": (
        "kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF)"
    ),
    "android-kernel": "android-kernel-target-only",
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def engine_alignment(cwe_ids: list[str]) -> dict:
    direct = []
    related = []
    for cwe in cwe_ids:
        if cwe in ENGINE_CLASSES:
            direct.append({"cwe": cwe, "class": ENGINE_CLASSES[cwe]})
        elif cwe in RELATED_CWES:
            related.append({"cwe": cwe, "relation": RELATED_CWES[cwe]})
        else:
            related.append({"cwe": cwe, "relation": "not mapped by this preparation pass"})
    return {"direct": direct, "related": related, "direct_supported": bool(direct)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parents[1]),
        help="benchmark/b-line directory",
    )
    parser.add_argument("--out", default=None, help="manifest path (default <root>/manifest.json)")
    args = parser.parse_args(argv)

    root = Path(args.root)
    out = Path(args.out) if args.out else root / "manifest.json"

    selection = load(root / "juliet" / "selection.json")
    build = load(root / "binaries" / "build-report.json")
    spec = load(root / "cve" / "candidates-spec.json")
    poc = load(root / "cve" / "poc-evidence.json")
    nvd = load(root / "cve" / "nvd-cve-2.0.json")

    build_by_id = {case["case_id"]: case for case in build["cases"]}
    poc_by_cve = {record["cve"]: record for record in poc["records"]}
    nvd_by_cve = {record["cve"]: record for record in nvd["records"]}

    license_path = root / "juliet" / "LICENSE-CC0-1.0.txt"

    juliet_cases = []
    for case in selection["cases"]:
        built = build_by_id.get(case["case_id"], {})
        juliet_cases.append(
            {
                "case_id": case["case_id"],
                "corpus": "juliet-1.3",
                "engine_cwe": case["engine_cwe"],
                "juliet_cwe": case["juliet_cwe"],
                "defect_class": case["defect_class"],
                "flow_variant": case["flow_variant"],
                "status": "compiled" if built.get("status") == "PASS" else "todo",
                "source": {
                    "path": "juliet/" + case["vendored_path"],
                    "juliet_rel": case["source_rel"],
                    "sha256": case["sha256"],
                    "bytes": case["bytes"],
                },
                "binary": {
                    "path": built.get("binary_rel", case["binary_rel"]),
                    "sha256": built.get("sha256"),
                    "bytes": built.get("bytes"),
                    "elf_class": built.get("elf", {}).get("class"),
                    "elf_type": built.get("elf", {}).get("type"),
                    "elf_machine": built.get("elf", {}).get("machine"),
                    "pie": built.get("elf", {}).get("pie"),
                    "debug_info": built.get("elf", {}).get("debug_info"),
                },
                "compile_evidence": {
                    "where": build["compile"]["where"],
                    "gcc": build["compile"]["gcc"],
                    "readelf_self_check": built.get("readelf_self_check"),
                    "deterministic_rebuild": built.get("deterministic_rebuild"),
                    "transfer_integrity": built.get("transfer_integrity"),
                },
            }
        )

    # Full-suite expansion rows: everything in the supported Juliet classes that
    # the preparation pass did not vendor/compile yet.
    juliet_todo = []
    for engine_cwe, total in sorted(selection.get("full_suite_c_file_counts", {}).items()):
        selected = selection["cwe_summary"].get(engine_cwe, 0)
        juliet_todo.append(
            {
                "corpus": "juliet-1.3",
                "engine_cwe": engine_cwe,
                "defect_class": ENGINE_CLASSES[engine_cwe],
                "status": "todo",
                "full_suite_c_files": total,
                "selected_and_compiled": selected,
                "remaining_candidates": total - selected,
                "todo_reason": (
                    "preparation pass only; widen the curated list and re-run "
                    "compile_juliet.sh for the B-line full run after the "
                    "2026-12-14 acceptance"
                ),
            }
        )

    cve_candidates = []
    for entry in sorted(spec, key=lambda item: item["cve"]):
        cve = entry["cve"]
        poc_record = poc_by_cve.get(cve, {})
        nvd_record = nvd_by_cve.get(cve, {})
        cwe_ids = nvd_record.get("cwe_ids", [])
        alignment = (
            engine_alignment(cwe_ids)
            if cwe_ids
            else {
                "direct": [],
                "related": [],
                "direct_supported": False,
                "note": "NVD record unavailable in the committed snapshot",
            }
        )
        fit = BLINE_FIT.get(entry["target_kind"], "unknown")
        if "aarch64" in entry["elf64"]:
            fit = "non-x86_64-poc"
        cve_candidates.append(
            {
                "cve": cve,
                "product": entry["product"],
                "target_kind": entry["target_kind"],
                "b_line_fit": fit,
                "elf64": entry["elf64"],
                "status": "todo",
                "todo_reason": (
                    "PoC link recorded and verified; PoC acquisition, build and "
                    "contract authoring are deferred to the B-line full run after "
                    "the 2026-12-14 acceptance (preparation-only task #125)"
                ),
                "poc": {
                    "repo": entry["poc_repo"],
                    "url": poc_record.get("poc", {}).get("url"),
                    "language": entry["poc_language"],
                    "stars": poc_record.get("poc", {}).get("stars"),
                    "license": poc_record.get("poc", {}).get("license"),
                    "archived": poc_record.get("poc", {}).get("archived"),
                    "pushed_at": poc_record.get("poc", {}).get("pushed_at"),
                    "evidence": poc_record.get("poc", {}).get("evidence"),
                    "content_check": poc_record.get("poc", {}).get("content_check"),
                },
                "nvd": {
                    "url": nvd_record.get("nvd_url", "https://nvd.nist.gov/vuln/detail/" + cve),
                    "published": nvd_record.get("published"),
                    "cvss_base_score": nvd_record.get("cvss_base_score"),
                    "cvss_severity": nvd_record.get("cvss_severity"),
                    "cwe_ids": cwe_ids,
                    "description": nvd_record.get("description"),
                    "cpe_matches": nvd_record.get("cpe_matches", []),
                    "observed_on": nvd.get("observed_on") if nvd_record else None,
                },
                "engine_alignment": alignment,
                "notes": entry["notes"],
            }
        )

    direct = [item for item in cve_candidates if item["engine_alignment"]["direct_supported"]]
    userland = [item for item in cve_candidates if item["b_line_fit"].startswith("direct-elf64")]
    kernel = [item for item in cve_candidates if item["target_kind"] == "kernel"]
    class_counts: dict[str, int] = {}
    for item in direct:
        for mapped in item["engine_alignment"]["direct"]:
            class_counts[mapped["cwe"]] = class_counts.get(mapped["cwe"], 0) + 1

    manifest = {
        "schema_version": 1,
        "corpus": "b-line",
        "task": "GitHub issue #125 - B-line corpus preparation (PREPARATION ONLY)",
        "generated_by": "benchmark/b-line/tools/build_manifest.py",
        "run_policy": (
            "No full sweep is run by this task. Juliet sources/binaries and "
            "the CVE candidate list are prepared and hash-bound here; the "
            "full B-line run happens after the 2026-12-14 acceptance."
        ),
        "engine_supported_classes": ENGINE_CLASSES,
        "sources": {
            "juliet": {
                "name": selection["source"]["name"],
                "version": selection["source"]["version"],
                "release_date": selection["source"]["release_date"],
                "language_tree": selection["source"]["language_tree"],
                "url": selection["source"]["zip_url"],
                "sha256": selection["source"]["zip_sha256"],
                "sard_page": selection["source"]["sard_page"],
                "license": selection["source"]["license"],
                "license_url": selection["source"]["license_url"],
                "license_note": selection["source"]["license_note"],
                "license_text": {
                    "path": "juliet/LICENSE-CC0-1.0.txt",
                    "sha256": sha256_file(license_path) if license_path.is_file() else None,
                    "source_url": "https://creativecommons.org/publicdomain/zero/1.0/legalcode.txt",
                },
                "selection": {
                    "tool": "benchmark/b-line/select_juliet.py",
                    "case_count": selection["case_count"],
                    "cwe_summary": selection["cwe_summary"],
                    "full_suite_c_file_counts": selection.get("full_suite_c_file_counts"),
                    "deferred": selection["filter"]["deferred"],
                    "cwe125_mapping_note": selection["filter"]["cwe125_mapping_note"],
                },
            },
            "nvd": {
                "api": nvd["api"],
                "observed_on": nvd["observed_on"],
                "record_count": nvd["record_count"],
                "unresolved": nvd["unresolved"],
            },
            "poc_evidence": {
                "providers": [
                    "GitHub REST GET /repos/{owner}/{repo}",
                    "GitHub REST GET /search/repositories?q=<CVE>+in:name&sort=stars",
                    "GitHub REST GET /repos/{owner}/{repo}/contents",
                ],
                "observed_on": poc["observed_on"],
                "poc_count": poc["poc_count"],
                "unresolved": poc["unresolved"],
            },
        },
        "juliet_cases": juliet_cases,
        "juliet_summary": {
            "case_count": len(juliet_cases),
            "compiled": sum(1 for case in juliet_cases if case["status"] == "compiled"),
            "cwe_summary": selection["cwe_summary"],
        },
        "juliet_todo": juliet_todo,
        "cve_candidates": cve_candidates,
        "cve_summary": {
            "candidate_count": len(cve_candidates),
            "direct_elf64_target_count": len(userland),
            "kernel_target_count": len(kernel),
            "engine_class_aligned_count": len(direct),
            "engine_class_alignment_by_cwe": dict(sorted(class_counts.items())),
            "class_gaps": [
                (
                    "No verified ELF64 CWE-134 (format-string) real-CVE PoC "
                    "repository was found in this preparation pass; Juliet "
                    "CWE134 supplies format-string coverage for B-line."
                ),
                (
                    "CWE-121 (stack buffer overflow) real-CVE PoCs are rare "
                    "in this list because most public Linux PoCs are kernel "
                    "heap/UAF exploits; Juliet CWE121 supplies controlled "
                    "stack-overflow coverage."
                ),
                (
                    "Most public real-CVE PoCs in this list target the Linux "
                    "kernel (the vulnerable artifact is the kernel image, "
                    "not an ELF shared object), so they are technique "
                    "references for B-line rather than directly repairable "
                    "ELF targets."
                ),
            ],
        },
        "blockers_and_limitations": [
            (
                "PREPARATION ONLY: no external corpus case was executed; only "
                "compilation/readelf verification happened (inside the Lima guest)."
            ),
            (
                "Juliet 1.3 ships no CWE125_* tree; the over-read class is "
                "mapped to CWE126_Buffer_Overread and recorded per case as "
                "juliet_cwe=CWE126."
            ),
            (
                "CWE-415 Double Free exists in Juliet 1.3 but this branch has "
                "no CWE-415 fixture (it lands with PR #113), so it is listed "
                "as deferred and not compiled."
            ),
            (
                "The 30 compiled Juliet binaries are dynamically linked non-PIE "
                "ELF64 ET_EXEC built with x86_64-linux-gnu-gcc 13.3.0 in the "
                "Lima guest; the host never executed an ELF."
            ),
            (
                "Real-CVE PoC links are referenced, not vendored or "
                "re-licensed; each record keeps its repository-declared "
                "license (many declare none), so the full run must respect "
                "those terms and download them itself."
            ),
            (
                "NVD/PoC observations are dated network snapshots "
                "(2026-12-12); they can rot and are not verdicts."
            ),
        ],
    }

    out.write_text(json.dumps(manifest, indent=2) + NEWLINE, encoding="utf-8")
    print("wrote " + str(out))
    juliet_summary = manifest["juliet_summary"]
    print(
        f"  juliet cases: {juliet_summary['compiled']} compiled / "
        f"{juliet_summary['case_count']} total"
    )
    print(f"  juliet todo rows: {len(juliet_todo)}")
    print(
        f"  cve candidates: {len(cve_candidates)} "
        f"(direct ELF64 targets: {len(userland)}, "
        f"kernel-target: {len(kernel)}, class-aligned: {len(direct)})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
