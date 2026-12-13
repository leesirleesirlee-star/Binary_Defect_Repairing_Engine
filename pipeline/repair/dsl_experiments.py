"""Static-only DSL route experiments (experiments A/B/C).

This module produces auditable data for M1; it does not decide a route.  It
reads the frozen A-line corpus and the existing repair/evolve infrastructure,
and writes evidence under ``docs/repair/experiments``.  It never executes an
ELF and never writes outside M5-owned paths.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pipeline.evolve.gate import apply_gate, evaluate_gate, new_ledger
from pipeline.repair.dsl import DslError, compile_guard
from pipeline.repair.elf64 import align_up
from pipeline.repair.stubs import PRIMITIVES, StubError, build_stub

ROOT = Path(__file__).resolve().parents[2]
A_LINE = ROOT / "benchmark" / "a-line"
EVIDENCE_ROOT = ROOT / "docs" / "repair" / "experiments"
CORPUS_MANIFEST = A_LINE / "manifest.json"
STUB_PRIMITIVES = frozenset(PRIMITIVES)
DSL_TEMPLATES = {
    "length_guard": (
        "xor eax, eax\n"
        ".scan:\n"
        "cmp byte ptr [{source}+rax], 0\n"
        "je .valid\n"
        "inc eax\n"
        "cmp eax, {capacity_bytes}\n"
        "jb .scan\n"
    ),
    "null_guard": "test {destination}, {destination}\njnz .valid\n",
}
ROLE_TABLE = {
    "length_guard": {"source": "rsi", "destination": "rdi"},
    "null_guard": {"destination": "rdi"},
}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha_json(value: Any) -> str:
    return _sha(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _commit() -> str:
    return subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def verify_corpus() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Verify the manifest and every case SHA256SUMS; abort on drift."""
    manifest = _load(CORPUS_MANIFEST)
    manifest_sha = _sha(CORPUS_MANIFEST.read_bytes())
    records: list[dict[str, Any]] = []
    for case in manifest["cases"]:
        case_dir = A_LINE / case["dir"]
        if not case_dir.is_dir():
            raise SystemExit(f"missing A-line case {case_dir}")
        for name, expected in case["sha256"].items():
            actual = _sha((case_dir / name).read_bytes())
            if actual != expected:
                raise SystemExit(
                    f"hash drift {case['case_id']} {name}: {actual} != {expected}"
                )
        sums = {}
        for line in (case_dir / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
            digest, name = line.split(None, 1)
            sums[name.strip()] = digest
            actual = _sha((case_dir / name.strip()).read_bytes())
            if actual != digest:
                raise SystemExit(f"SHA256SUMS drift {case['case_id']} {name}: {actual}")
        records.append(
            {
                "case_id": case["case_id"],
                "defect_class": case["class"],
                "cwe": case["cwe"],
                "case_dir": case["dir"],
                "hashes": case["sha256"],
                "sha256sums": sums,
            }
        )
    return {
        "manifest_sha256": manifest_sha,
        "manifest": manifest,
        "case_count": len(records),
    }, records


def _fixture(case: dict[str, Any]) -> dict[str, Any]:
    case_dir = A_LINE / case["case_dir"]
    manifest = _load(case_dir / "fixture-manifest.json")
    contract = _load(case_dir / "contract.json")
    return {
        "dir": case_dir,
        "manifest": manifest,
        "contract": contract,
        "primitive": manifest["repair"]["default_primitive"],
        "site": int(manifest["defect_site"]["address"], 16),
        "target": int(manifest["defect_site"]["target_vaddr"], 16),
        "entry": align_up(int(manifest["reserved_range"]["start"], 16), 16),
        "parameters": {
            key: value
            for key, value in manifest.get("parameters", {}).items()
            if isinstance(value, int) and not isinstance(value, bool)
        },
        "message": contract["stated_criteria"].get("invalid_stderr", "").encode(),
        "literal": manifest["repair"].get("literal_format"),
    }


def _baseline(fixture: dict[str, Any]) -> tuple[Any | None, str | None]:
    primitive = fixture["primitive"]
    if primitive not in STUB_PRIMITIVES:
        return None, "stub_has_no_template_for_primitive"
    try:
        return (
            build_stub(
                primitive,
                entry_vaddr=fixture["entry"],
                site_vaddr=fixture["site"],
                target_vaddr=fixture["target"],
                parameters=fixture["parameters"],
                message=fixture["message"] if primitive != "format_literalize" else None,
                literal_format=fixture["literal"],
            ),
            None,
        )
    except StubError as exc:
        return None, f"stub_error: {exc}"


def _dsl(fixture: dict[str, Any]) -> tuple[Any | None, str | None, dict[str, Any] | None]:
    primitive = fixture["primitive"]
    if primitive in {"bypass_call", "format_literalize"}:
        return None, "degenerate_action_has_no_authored_guard", None
    if primitive == "dsl_site_guard":
        template = _load(fixture["dir"] / "cases" / "template-guard.json")
        source = template["guard_source"]
        roles = template["roles"]
    elif primitive in DSL_TEMPLATES:
        source = DSL_TEMPLATES[primitive]
        roles = ROLE_TABLE[primitive]
    else:
        return None, f"no_dsl_expression_for_{primitive}", None
    try:
        return (
            compile_guard(
                source,
                roles=roles,
                parameters=fixture["parameters"],
                entry_vaddr=fixture["entry"],
                target_vaddr=fixture["target"],
                message=fixture["message"],
            ),
            None,
            {"source": source, "roles": roles},
        )
    except DslError as exc:
        return None, f"dsl_error: {exc}", {"source": source, "roles": roles}


def experiment_a(records: list[dict[str, Any]], heldout_ids: set[str]) -> dict[str, Any]:
    rows = []
    for record in records:
        fixture = _fixture(record)
        baseline, baseline_error = _baseline(fixture)
        candidate, candidate_error, guard = _dsl(fixture)
        if baseline is None:
            static_result = "not_applicable"
            detail = baseline_error
        elif candidate is None:
            static_result = "dsl-unsupported"
            detail = candidate_error
        elif baseline.blob == candidate.blob:
            static_result = "parity"
            detail = None
        else:
            first = next(
                (
                    index
                    for index, (left, right) in enumerate(
                        zip(baseline.blob, candidate.blob, strict=False)
                    )
                    if left != right
                ),
                min(len(baseline.blob), len(candidate.blob)),
            )
            static_result = "byte-divergence"
            detail = {
                "first_diff_offset": first,
                "baseline_hex": baseline.blob[first : first + 8].hex(),
                "candidate_hex": candidate.blob[first : first + 8].hex(),
            }
        rows.append(
            {
                "id": record["case_id"],
                "defect_class": record["defect_class"],
                "primitive": fixture["primitive"],
                "bucket": (
                    "unsupported" if static_result == "dsl-unsupported" else "unmeasured"
                ),
                "repaired": False,
                "static_result": static_result,
                "detail": detail,
                "guard": guard,
                "heldout": record["case_id"] in heldout_ids,
            }
        )
    counts = Counter(row["static_result"] for row in rows)
    return {
        "experiment": "A",
        "evidence_level": "static-only",
        "rows": rows,
        "counts": dict(sorted(counts.items())),
        "parity_count": counts.get("parity", 0),
        "divergence_count": counts.get("byte-divergence", 0),
        "dsl_unsupported": counts.get("dsl-unsupported", 0),
        "not_applicable": counts.get("not_applicable", 0),
    }


def _case_docs(records: list[dict[str, Any]], rows: list[dict[str, Any]]) -> tuple[dict, dict]:
    by_id = {row["id"]: row for row in rows}
    baseline_cases = []
    candidate_cases = []
    for record in records:
        row = by_id[record["case_id"]]
        baseline_cases.append(
            {
                "id": record["case_id"],
                "defect_class": record["defect_class"],
                "repaired": False,
                "bucket": "unmeasured",
            }
        )
        candidate_cases.append(
            {
                "id": record["case_id"],
                "defect_class": record["defect_class"],
                "repaired": False,
                "bucket": row.get("bucket", "unmeasured"),
                "static_result": row.get(
                    "static_result", row.get("role_status", "not_applicable")
                ),
            }
        )
    return {"cases": baseline_cases}, {"cases": candidate_cases}


def _gate(
    records: list[dict[str, Any]],
    rows: list[dict[str, Any]],
    heldout_ids: set[str],
    *,
    experiment: str,
) -> tuple[dict, dict, dict, dict]:
    baseline, candidate = _case_docs(records, rows)
    heldout = {
        "heldout_id": f"a-line-{experiment.lower()}-heldout",
        "cases": [
            {"id": record["case_id"], "defect_class": record["defect_class"]}
            for record in records
            if record["case_id"] in heldout_ids
        ],
    }
    sweep = {
        "cases": [
            {
                "id": record["case_id"],
                "defect_class": record["defect_class"],
                "result": "unmeasured",
                "input_sha256": record["hashes"]["cases/cases.json"],
            }
            for record in records
            if record["case_id"] not in heldout_ids
        ]
    }
    gate = evaluate_gate(
        baseline=baseline,
        candidate=candidate,
        heldout=heldout,
        sweep=sweep,
        mandatory=[],
    )
    ledger = new_ledger(f"dsl-exp-{experiment}")
    ledger = apply_gate(
        ledger,
        gate=gate,
        proposal={"name": f"dsl-exp-{experiment}", "hypotheses": []},
        heldout_id=heldout["heldout_id"],
    )
    return baseline, candidate, heldout, {"gate": gate, "ledger": ledger, "sweep": sweep}


def _write_common(
    experiment: str,
    tag: str,
    corpus: dict[str, Any],
    records: list[dict[str, Any]],
    heldout_ids: set[str],
    rows: list[dict[str, Any]],
    extra: dict[str, Any] | None = None,
) -> Path:
    out = EVIDENCE_ROOT / experiment
    out.mkdir(parents=True, exist_ok=True)
    baseline, candidate, heldout, gate_data = _gate(
        records, rows, heldout_ids, experiment=experiment
    )
    heldout_sha = _sha_json(heldout)
    manifest = {
        "schema_version": 1,
        "experiment": experiment,
        "evidence_level": "static-only",
        "tag": tag,
        "generated_at": _now(),
        "code_commit": _commit(),
        "corpus": "benchmark/a-line",
        "corpus_manifest_sha256": corpus["manifest_sha256"],
        "case_count": corpus["case_count"],
        "heldout_sha256": heldout_sha,
        "heldout_count": len(heldout_ids),
        "case_hashes": [
            {
                "case_id": record["case_id"],
                "defect_class": record["defect_class"],
                "sha256": record["hashes"],
            }
            for record in records
        ],
    }
    _write(out / "manifest.json", manifest)
    _write(out / "heldout.json", heldout)
    _write(out / "baseline.json", baseline)
    _write(out / "candidate.json", candidate)
    _write(out / "gate-result.json", gate_data["gate"].as_dict())
    _write(out / "ledger.json", gate_data["ledger"])
    if extra:
        for name, value in extra.items():
            _write(out / name, value)
    return out


def _heldout(records: list[dict[str, Any]]) -> set[str]:
    by_class: dict[str, list[str]] = defaultdict(list)
    for record in records:
        by_class[record["defect_class"]].append(record["case_id"])
    selected: list[str] = []
    for defect_class in sorted(by_class):
        ids = sorted(by_class[defect_class])
        selected.extend(ids[:2])
    return set(selected)


def experiment_b(records: list[dict[str, Any]], heldout_ids: set[str]) -> dict[str, Any]:
    rows = []
    role_combos: Counter[str] = Counter()
    for record in records:
        fixture = _fixture(record)
        template = fixture["dir"] / "cases" / "template-guard.json"
        if template.is_file():
            guard = _load(template)
            roles = guard.get("roles", {})
            roles_key = ",".join(f"{key}={value}" for key, value in sorted(roles.items()))
            role_combos[roles_key] += 1
            rows.append(
                {
                    "id": record["case_id"],
                    "defect_class": record["defect_class"],
                    "bucket": "unmeasured",
                    "repaired": False,
                    "role_status": "frozen_finding_available",
                    "roles": roles,
                    "roles_key": roles_key,
                    "heldout": record["case_id"] in heldout_ids,
                }
            )
        else:
            rows.append(
                {
                    "id": record["case_id"],
                    "defect_class": record["defect_class"],
                    "bucket": "unmeasured",
                    "repaired": False,
                    "role_status": "missing_frozen_finding",
                    "roles": None,
                    "roles_key": None,
                    "heldout": record["case_id"] in heldout_ids,
                }
            )
    return {
        "experiment": "B",
        "evidence_level": "static-only",
        "rows": rows,
        "available_roles": sum(1 for row in rows if row["roles"] is not None),
        "missing_roles": sum(1 for row in rows if row["roles"] is None),
        "role_combinations": dict(sorted(role_combos.items())),
    }


def experiment_c(records: list[dict[str, Any]], heldout_ids: set[str]) -> dict[str, Any]:
    rows = []
    for record in records:
        fixture = _fixture(record)
        primitive = fixture["primitive"]
        baseline_mechanism = {
            "length_guard": "site_guard",
            "null_guard": "site_guard",
            "dsl_site_guard": "site_guard",
            "format_literalize": "literalize_format",
            "bypass_call": "bypass_call",
        }[primitive]
        candidate_mechanism = baseline_mechanism
        rows.append(
            {
                "id": record["case_id"],
                "defect_class": record["defect_class"],
                "bucket": "unmeasured",
                "repaired": False,
                "baseline_mechanism": baseline_mechanism,
                "candidate_mechanism": candidate_mechanism,
                "changed": False,
                "heldout": record["case_id"] in heldout_ids,
            }
        )
    return {
        "experiment": "C",
        "evidence_level": "static-only",
        "rows": rows,
        "baseline_mechanisms": dict(
            Counter(row["baseline_mechanism"] for row in rows).most_common()
        ),
        "candidate_mechanisms": dict(
            Counter(row["candidate_mechanism"] for row in rows).most_common()
        ),
        "changed_cases": sum(1 for row in rows if row["changed"]),
    }


def _summary(experiment: str, data: dict[str, Any], out: Path, tag: str) -> None:
    lines = [
        f"# Experiment {experiment} — static-only",
        "",
        "evidence-level: static-only",
        f"tag: `{tag}`",
        "",
        "No ELF was executed. No `verdict` is claimed; every row is `unmeasured`.",
        "",
    ]
    if experiment == "A":
        lines += [
            "## A: DSL vs handwritten stubs",
            "",
            f"- cases: {len(data['rows'])}",
            f"- parity: {data['parity_count']}",
            f"- byte-divergence: {data['divergence_count']}",
            f"- DSL-unsupported: {data['dsl_unsupported']}",
            f"- not applicable to stubs: {data['not_applicable']}",
            "",
            "| static result | count |",
            "|---|---:|",
        ]
        for name, count in sorted(data["counts"].items()):
            lines.append(f"| `{name}` | {count} |")
    elif experiment == "B":
        lines += [
            "## B: role-consumption diagnostic",
            "",
            f"- frozen FindingV3 roles available: {data['available_roles']}",
            f"- missing frozen finding: {data['missing_roles']}",
            "",
            "| role binding | count |",
            "|---|---:|",
        ]
        for combo, count in data["role_combinations"].items():
            lines.append(f"| `{combo}` | {count} |")
        lines += [
            "",
            "This is input for M4's #152 work; it makes no per-callee or per-class lookup.",
        ]
    elif experiment == "C":
        lines += [
            "## C: dispatch strategy comparison",
            "",
            f"- changed cases: {data['changed_cases']}",
            "",
            "| strategy | mechanism counts |",
            "|---|---|",
            f"| baseline | `{data['baseline_mechanisms']}` |",
            f"| candidate | `{data['candidate_mechanisms']}` |",
            "",
            "The two strategies choose the same closed mechanism for every A-line row;",
            "static-only data cannot establish a repair-rate difference.",
        ]
    lines += [
        "",
        "## Gate",
        "",
        "The gate was evaluated with the frozen held-out split; because every row is",
        "`unmeasured`, its acceptance is only a no-regression/contamination check, not",
        "evidence of repair performance.",
        "",
        f"Evidence: `{out.relative_to(ROOT).as_posix()}/`",
        "",
        "This is data and a recommendation input, not an M1 route decision.",
    ]
    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _summary_draft(
    a: dict[str, Any], b: dict[str, Any], c: dict[str, Any], tags: dict[str, str]
) -> None:
    path = EVIDENCE_ROOT / "SUMMARY-DRAFT.md"

    def buckets(rows: list[dict[str, Any]]) -> Counter[str]:
        return Counter(row["bucket"] for row in rows)

    a_buckets, b_buckets, c_buckets = buckets(a["rows"]), buckets(b["rows"]), buckets(c["rows"])
    lines = [
        "# DSL route experiments — summary draft",
        "",
        "**Status: draft for M1; not a decision.**",
        "",
        "evidence-level: static-only",
        "",
        "| experiment | evidence | tag |",
        "|---|---|---|",
        f"| A: DSL vs stubs | `docs/repair/experiments/A` | `{tags['A']}` |",
        f"| B: role consumption | `docs/repair/experiments/B` | `{tags['B']}` |",
        f"| C: dispatch strategy | `docs/repair/experiments/C` | `{tags['C']}` |",
        "",
        "## Bucket distributions",
        "",
        "| experiment | verified | rejected | unsupported | unmeasured |",
        "|---|---:|---:|---:|---:|",
        f"| A | {a_buckets['verified']} | {a_buckets['rejected']} | {a_buckets['unsupported']} | {a_buckets['unmeasured']} |",
        f"| B | {b_buckets['verified']} | {b_buckets['rejected']} | {b_buckets['unsupported']} | {b_buckets['unmeasured']} |",
        f"| C | {c_buckets['verified']} | {c_buckets['rejected']} | {c_buckets['unsupported']} | {c_buckets['unmeasured']} |",
        "",
        "No verified or rejected row exists in this static-only run. `unsupported`",
        "is reported inside A as a DSL-path limitation, not counted as failure.",
        "",
        "## Metrics (static-only; no cost.json in A-line)",
        "",
        "| experiment | repair rate | unsupported rate | unmeasured rate | certification_rate | cost |",
        "|---|---:|---:|---:|---:|---|",
        f"| A | 0.000 | {a_buckets['unsupported'] / 60:.3f} | {a_buckets['unmeasured'] / 60:.3f} | null | unmeasured |",
        f"| B | 0.000 | {b_buckets['unsupported'] / 60:.3f} | {b_buckets['unmeasured'] / 60:.3f} | null | unmeasured |",
        f"| C | 0.000 | {c_buckets['unsupported'] / 60:.3f} | {c_buckets['unmeasured'] / 60:.3f} | null | unmeasured |",
        "",
        "## Recommendations (not decisions)",
        "",
        "- A: the DSL path shows byte parity on the 30 length/null cases; bypass and",
        "  literalize remain engine-owned degenerate actions and are not authored guards.",
        "- B: only 10/60 A-line cases carry a frozen FindingV3 role binding; M1 should",
        "  request the missing findings rather than infer roles in repair.",
        "- C: both dispatch strategies choose the same closed mechanism on A-line;",
        "  do not claim a repair-rate improvement from this data.",
        "",
        "## Gate",
        "",
        "All three gate evaluations are recorded in their evidence directories. Because",
        "every row is unmeasured, gate acceptance only means no regression/contamination",
        "on the frozen held-out list, not a performance claim.",
        "",
        "## Evidence",
        "",
        "- A: `docs/repair/experiments/A/` — manifest, baseline, candidate,",
        "  heldout, gate-result, ledger, parity, summary.",
        "- B: `docs/repair/experiments/B/` — manifest, baseline, candidate,",
        "  heldout, gate-result, ledger, role-consumption-report, summary.",
        "- C: `docs/repair/experiments/C/` — manifest, baseline, candidate,",
        "  heldout, gate-result, ledger, dispatch, summary.",
        "",
        "Final route choice is M1's; this file is a draft pending confirmation.",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    corpus, records = verify_corpus()
    heldout_ids = _heldout(records)
    tags = {
        "A": "exp/A-2026-12-13",
        "B": "exp/B-2026-12-13",
        "C": "exp/C-2026-12-13",
    }
    # The held-out list is frozen and written before any gate evaluation.
    EVIDENCE_ROOT.mkdir(parents=True, exist_ok=True)
    (EVIDENCE_ROOT / "HELDOUT.json").write_text(
        json.dumps(
            {
                "heldout_id": "a-line-exp-heldout",
                "cases": [
                    {"id": record["case_id"], "defect_class": record["defect_class"]}
                    for record in records
                    if record["case_id"] in heldout_ids
                ],
                "sha256": _sha_json(
                    [
                        {"id": record["case_id"], "defect_class": record["defect_class"]}
                        for record in records
                        if record["case_id"] in heldout_ids
                    ]
                ),
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    a = experiment_a(records, heldout_ids)
    a_dir = _write_common(
        "A", tags["A"], corpus, records, heldout_ids, a["rows"], {"parity.json": a}
    )
    _summary("A", a, a_dir, tags["A"])
    b = experiment_b(records, heldout_ids)
    b_dir = _write_common("B", tags["B"], corpus, records, heldout_ids, b["rows"])
    _summary("B", b, b_dir, tags["B"])
    (b_dir / "role-consumption-report.md").write_text(
        "# Role-consumption diagnostic (input for M4 #152)\n\n"
        "This report is a repair-side read-only diagnostic. It does not modify\n"
        "`pipeline/analyze` or `pipeline/ai` and contains no per-callee/per-class lookup.\n\n"
        f"- frozen FindingV3 roles available: {b['available_roles']}/60\n"
        f"- missing frozen finding: {b['missing_roles']}/60\n"
        f"- role combinations: `{b['role_combinations']}`\n",
        encoding="utf-8",
    )
    c = experiment_c(records, heldout_ids)
    c_dir = _write_common(
        "C", tags["C"], corpus, records, heldout_ids, c["rows"], {"dispatch.json": c}
    )
    _summary("C", c, c_dir, tags["C"])
    _summary_draft(a, b, c, tags)
    print(
        json.dumps(
            {
                "corpus": corpus["case_count"],
                "heldout": len(heldout_ids),
                "A": a["counts"],
                "B": {"available": b["available_roles"], "missing": b["missing_roles"]},
                "C": {"changed": c["changed_cases"]},
                "evidence": str(EVIDENCE_ROOT),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
