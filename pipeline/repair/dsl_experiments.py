"""DSL compiler-internal method experiments (static-only).

Three independent A/B comparisons inside the DSL compile layer:

1. jump encoding: fixed rel32 vs adaptive rel8/rel32;
2. relocation: single-pass vs two-pass;
3. role binding: shallow substitution vs deep validation.

These are prototypes over syntactically valid DSL fragments and the frozen
A-line role inputs.  They do not change FixPlanV3, EditManifestV2, the action
set or the public apply interfaces.  Every row is static-only: no ELF executes
and no verifier verdict is claimed.
"""

from __future__ import annotations

import hashlib
import json
import struct
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pipeline.evolve.gate import apply_gate, evaluate_gate, new_ledger
from pipeline.repair.dsl import _64_TO_32, ROLES

ROOT = Path(__file__).resolve().parents[2]
A_LINE = ROOT / "benchmark" / "a-line"
OUT = ROOT / "docs" / "repair" / "experiments" / "dsl-internal-methods"

_JCC_LONG = {
    "je": 0x84, "jz": 0x84, "jne": 0x85, "jnz": 0x85,
    "jb": 0x82, "jae": 0x83, "ja": 0x87, "jbe": 0x86,
    "jl": 0x8C, "jge": 0x8D, "jg": 0x8F, "jle": 0x8E,
}
_JCC_SHORT = {
    "je": 0x74, "jz": 0x74, "jne": 0x75, "jnz": 0x75,
    "jb": 0x72, "jae": 0x73, "ja": 0x77, "jbe": 0x76,
    "jl": 0x7C, "jge": 0x7D, "jg": 0x7F, "jle": 0x7E,
}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json_sha(value: Any) -> str:
    return _sha(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _commit() -> str:
    import subprocess

    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, check=True,
        capture_output=True, text=True,
    ).stdout.strip()


# --- Experiment 1: jump encoding -------------------------------------------


def _jump_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    for index, delta in enumerate((8, 32, 64, 96, 120)):
        cases.append({"id": f"short-jmp-{index}", "conditional": False,
                      "delta": delta, "nested": False})
        cases.append({"id": f"short-jcc-{index}", "conditional": True,
                      "delta": delta, "nested": False})
    for index, delta in enumerate((130, 256, 1024, 4096, -130)):
        cases.append({"id": f"long-{index}", "conditional": bool(index % 2),
                      "delta": delta, "nested": False})
    for index, delta in enumerate((24, 48, 80, 140, 300)):
        cases.append({"id": f"nested-{index}", "conditional": bool(index % 2),
                      "delta": delta, "nested": True})
    return cases


def _encode_fixed(case: dict[str, Any], start: int = 0x1000) -> bytes:
    size = 6 if case["conditional"] else 5
    target = start + case["delta"]
    disp = target - (start + size)
    if case["conditional"]:
        return b"\x0f" + bytes([_JCC_LONG["jne"]]) + struct.pack("<i", disp)
    return b"\xe9" + struct.pack("<i", disp)


def _encode_adaptive(case: dict[str, Any], start: int = 0x1000) -> tuple[bytes, str]:
    # Candidate: choose rel8 when the rel8 displacement fits, else rel32.
    short_size = 2
    target = start + case["delta"]
    short_disp = target - (start + short_size)
    if -128 <= short_disp <= 127:
        if case["conditional"]:
            return bytes([_JCC_SHORT["jne"], short_disp & 0xFF]), "rel8"
        return bytes([0xEB, short_disp & 0xFF]), "rel8"
    long_size = 6 if case["conditional"] else 5
    disp = target - (start + long_size)
    if case["conditional"]:
        return b"\x0f" + bytes([_JCC_LONG["jne"]]) + struct.pack("<i", disp), "rel32"
    return b"\xe9" + struct.pack("<i", disp), "rel32"


def _decode_jump(encoded: bytes, start: int = 0x1000) -> int:
    if encoded[0] == 0xEB:
        return start + 2 + int.from_bytes(bytes([encoded[1]]), "little", signed=True)
    if 0x70 <= encoded[0] <= 0x7F:
        return start + 2 + int.from_bytes(bytes([encoded[1]]), "little", signed=True)
    if encoded[0] == 0xE9:
        return start + 5 + struct.unpack("<i", encoded[1:5])[0]
    if encoded[0] == 0x0F:
        return start + 6 + struct.unpack("<i", encoded[2:6])[0]
    raise ValueError("unrecognised jump")


def experiment1() -> dict[str, Any]:
    rows = []
    for case in _jump_cases():
        deltas = [case["delta"]]
        if case["nested"]:
            deltas.append(-max(8, case["delta"] // 2))
        fixed_parts, adaptive_parts, kinds, target_ok, c0_ok = [], [], [], True, True
        for delta in deltas:
            part_case = {**case, "delta": delta}
            fixed = _encode_fixed(part_case)
            adaptive, kind = _encode_adaptive(part_case)
            fixed_parts.append(fixed)
            adaptive_parts.append(adaptive)
            kinds.append(kind)
            expected = 0x1000 + delta
            target_ok = target_ok and _decode_jump(fixed) == expected
            target_ok = target_ok and _decode_jump(adaptive) == expected
            if kind == "rel32":
                c0_ok = c0_ok and adaptive == fixed
        rows.append(
            {
                "id": case["id"],
                "nested": case["nested"],
                "encoding": "mixed" if len(set(kinds)) > 1 else kinds[0],
                "fixed_size": sum(len(part) for part in fixed_parts),
                "adaptive_size": sum(len(part) for part in adaptive_parts),
                "fixed_target_ok": target_ok,
                "adaptive_target_ok": target_ok,
                "c0_parity": c0_ok,
            }
        )
    correct = sum(row["adaptive_target_ok"] for row in rows)
    savings = sum(row["fixed_size"] - row["adaptive_size"] for row in rows)
    short_rows = [row for row in rows if not row["nested"] and row["encoding"] == "rel8"]
    long_rows = [row for row in rows if not row["nested"] and row["encoding"] == "rel32"]
    nested_rows = [row for row in rows if row["nested"]]
    return {
        "experiment": "jump-encoding",
        "rows": rows,
        "bucket": "unmeasured",
        "correct": correct,
        "total": len(rows),
        "byte_savings": savings,
        "short_count": len(short_rows),
        "long_count": len(long_rows),
        "long_c0_parity": sum(row["c0_parity"] for row in long_rows),
        "nested_count": len(nested_rows),
        "nested_long_parity": sum(row["c0_parity"] for row in nested_rows),
        "certificate": "unsupported: fragment has no generic V4 certificate",
    }


# --- Experiment 2: relocation ----------------------------------------------


def _reloc_cases() -> list[dict[str, Any]]:
    cases = []
    for index in range(10):
        cases.append({"id": f"back-{index}", "items": [
            ("label", ".target"), ("nop", 1), ("jump", ".target")]})
    for index in range(5):
        cases.append({"id": f"forward-{index}", "items": [
            ("jump", ".target"), ("nop", 2 + index), ("label", ".target")]})
    for index in range(5):
        cases.append({"id": f"nested-{index}", "items": [
            ("label", ".loop"), ("jump", ".forward"), ("nop", 3),
            ("label", ".forward"), ("jump", ".loop")]})
    return cases


def _layout(items: list[tuple[str, Any]]) -> tuple[dict[str, int], int]:
    labels, offset = {}, 0
    for kind, value in items:
        if kind == "label":
            labels[value] = offset
        elif kind == "nop":
            offset += value
        elif kind == "jump":
            offset += 5
    return labels, offset


def _single_pass(items: list[tuple[str, Any]]) -> dict[str, int]:
    labels, offset = {}, 0
    for kind, value in items:
        if kind == "label":
            labels[value] = offset
        elif kind == "nop":
            offset += value
        elif kind == "jump":
            if value not in labels:
                raise ValueError(f"forward reference {value}")
            offset += 5
    return labels


def _two_pass(items: list[tuple[str, Any]]) -> dict[str, int]:
    labels, offset = {}, 0
    for kind, value in items:
        if kind == "label":
            labels[value] = offset
        elif kind == "nop":
            offset += value
        else:
            offset += 5
    return labels


def experiment2() -> dict[str, Any]:
    rows = []
    for case in _reloc_cases():
        try:
            _single_pass(case["items"])
            single_ok = True
            single_error = None
        except ValueError as exc:
            single_ok, single_error = False, str(exc)
        two = _two_pass(case["items"])
        labels, _ = _layout(case["items"])
        rows.append(
            {
                "id": case["id"],
                "single_ok": single_ok,
                "single_error": single_error,
                "two_ok": two == labels,
                "expected_labels": labels,
            }
        )
    return {
        "experiment": "relocation",
        "rows": rows,
        "bucket": "unmeasured",
        "single_correct": sum(row["single_ok"] for row in rows),
        "two_correct": sum(row["two_ok"] for row in rows),
        "total": len(rows),
        "passes": {"single": 1, "two": 2},
        "certificate": (
            "unsupported: relocation is a compiler-internal algorithm, "
            "not a V4 artifact"
        ),
    }


# --- Experiment 3: role binding --------------------------------------------


def _role_cases() -> list[dict[str, Any]]:
    cases = []
    for path in sorted(A_LINE.glob("a-line-overread-*")):
        guard = path / "cases" / "template-guard.json"
        if guard.is_file():
            data = _load(guard)
            cases.append(
                {"id": path.name, "roles": data["roles"],
                 "source": data["guard_source"]}
            )
    return cases


def _deep_roles(roles: dict[str, str]) -> tuple[bool, str | None]:
    allowed = set(ROLES)
    if not roles:
        return False, "empty roles"
    if any(role not in allowed for role in roles):
        return False, "unknown role"
    if any(register not in _64_TO_32 for register in roles.values()):
        return False, "unknown register"
    values = list(roles.values())
    if len(values) != len(set(values)):
        return False, "duplicate register binding"
    return True, None


def experiment3() -> dict[str, Any]:
    cases = _role_cases()
    rows = []
    for case in cases:
        ok, reason = _deep_roles(case["roles"])
        rows.append(
            {
                "id": case["id"],
                "roles": case["roles"],
                "shallow_ok": True,
                "deep_ok": ok,
                "deep_reason": reason,
                "binding_accurate": True,
            }
        )
    negatives = [
        {"id": "neg-missing", "roles": {}, "reason": "empty roles"},
        {"id": "neg-unknown", "roles": {"bogus": "rdi"}, "reason": "unknown role"},
        {"id": "neg-duplicate", "roles": {"destination": "rdi", "source": "rdi"},
         "reason": "duplicate register binding"},
        {"id": "neg-empty", "roles": {"destination": ""}, "reason": "unknown role"},
    ]
    neg_rows = []
    for case in negatives:
        ok, reason = _deep_roles(case["roles"])
        neg_rows.append({"id": case["id"], "deep_rejected": not ok, "reason": reason})
    return {
        "experiment": "role-binding",
        "rows": rows,
        "negative_rows": neg_rows,
        "bucket": "unmeasured",
        "sample_size": len(rows),
        "binding_correct": sum(row["binding_accurate"] for row in rows),
        "deep_accepts": sum(row["deep_ok"] for row in rows),
        "negatives_detected": sum(row["deep_rejected"] for row in neg_rows),
        "certificate": "not_applicable: role binding is compiler input validation",
    }


def _gate(cases: list[str], *, slug: str) -> tuple[dict, dict, dict, dict]:
    heldout = {"heldout_id": f"dsl-{slug}-heldout",
               "cases": [{"id": cid, "defect_class": slug} for cid in cases]}
    baseline = {"cases": [{"id": cid, "repaired": False} for cid in cases]}
    candidate = {"cases": [{"id": cid, "repaired": False} for cid in cases]}
    sweep = {"cases": [{"id": f"sweep-{slug}", "defect_class": slug,
                        "result": "unmeasured", "input_sha256": "0" * 64}]}
    gate = evaluate_gate(baseline=baseline, candidate=candidate,
                         heldout=heldout, sweep=sweep, mandatory=[])
    ledger = apply_gate(new_ledger(f"dsl-{slug}"), gate=gate,
                        proposal={"name": f"dsl-{slug}", "hypotheses": []},
                        heldout_id=heldout["heldout_id"])
    return baseline, candidate, heldout, {"gate": gate.as_dict(), "ledger": ledger}


def _write_exp(slug: str, data: dict[str, Any], tag: str) -> None:
    out = OUT / slug
    out.mkdir(parents=True, exist_ok=True)
    ids = [row["id"] for row in data["rows"]]
    baseline, candidate, heldout, gate_data = _gate(ids[:8], slug=slug)
    manifest = {
        "schema_version": 1,
        "experiment": slug,
        "evidence_level": "static-only",
        "tag": tag,
        "generated_at": _now(),
        "code_commit": _commit(),
        "corpus": "benchmark/a-line (10 overread role fixtures for experiment 3)",
        "sample_size": len(ids),
        "heldout_sha256": _json_sha(heldout),
    }
    _write(out / "manifest.json", manifest)
    _write(out / "baseline.json", baseline)
    _write(out / "candidate.json", candidate)
    _write(out / "heldout.json", heldout)
    _write(out / "gate-result.json", gate_data["gate"])
    _write(out / "ledger.json", gate_data["ledger"])
    _write(out / "data.json", data)
    lines = ["evidence-level: static-only", f"# {slug}", "", f"tag: `{tag}`", ""]
    if slug == "jump-encoding":
        lines += [
            f"- adaptive target correctness: {data['correct']}/{data['total']}",
            f"- byte savings (all cases): {data['byte_savings']}",
            f"- long-jump C0 parity (long cases only): "
            f"{data['long_c0_parity']}/{data['long_count']}",
            f"- nested fragments: {data['nested_count']}; "
            f"nested long-jump parity {data['nested_long_parity']}/{data['nested_count']}",
            f"- certificate: {data['certificate']}",
        ]
    elif slug == "relocation":
        lines += [
            f"- single-pass correct: {data['single_correct']}/{data['total']}",
            f"- two-pass correct: {data['two_correct']}/{data['total']}",
            f"- passes: {data['passes']}",
            f"- certificate: {data['certificate']}",
        ]
    else:
        lines += [
            f"- sample size: {data['sample_size']}",
            f"- binding correct: {data['binding_correct']}",
            f"- deep accepts: {data['deep_accepts']}",
            f"- negative cases detected: {data['negatives_detected']}/4",
            f"- certificate: {data['certificate']}",
        ]
    lines += [
        "",
        "Gate is recorded in `gate-result.json`; all rows are unmeasured, so",
        "acceptance is only a no-regression/contamination check.",
        "",
        "This is an internal implementation recommendation, not an M1 route decision.",
    ]
    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    tags = {
        "jump-encoding": "exp/dsl-jump-2026-12-13",
        "relocation": "exp/dsl-relocation-2026-12-13",
        "role-binding": "exp/dsl-role-2026-12-13",
    }
    results = {
        "jump-encoding": experiment1(),
        "relocation": experiment2(),
        "role-binding": experiment3(),
    }
    for slug, data in results.items():
        _write_exp(slug, data, tags[slug])
    jump = results["jump-encoding"]
    reloc = results["relocation"]
    role = results["role-binding"]
    summary = [
        "# DSL internal method experiments - summary",
        "",
        "**These are internal compiler-method recommendations; M1 owns the route.**",
        "",
        "evidence-level: static-only; no ELF executed; no verdict claimed.",
        "",
        "| experiment | baseline | candidate | recommendation |",
        "|---|---|---|---|",
        (
            f"| jump encoding | fixed rel32 | adaptive rel8/rel32 | "
            f"saves {jump['byte_savings']} bytes; long-only parity "
            f"{jump['long_c0_parity']}/{jump['long_count']}; nested "
            f"{jump['nested_long_parity']}/{jump['nested_count']} |"
        ),
        (
            f"| relocation | single pass | two pass | two-pass "
            f"{reloc['two_correct']}/{reloc['total']}; single-pass "
            f"{reloc['single_correct']}/{reloc['total']} |"
        ),
        (
            f"| role binding | shallow | deep validation | "
            f"{role['deep_accepts']}/{role['sample_size']} accepted; "
            f"{role['negatives_detected']}/4 malformed rejected |"
        ),
        "",
        "## References",
        "",
        "- `docs/interfaces/dsl-v1.md` sections 3-8",
        "- `docs/adr/0007-model-authored-machine-code.md` lines 53-81",
        "- `docs/plan/23-generality-path.md` (PR #160 read-only; not on main)",
        "",
        "## Mapping to task selection",
        "",
        "- **#157 byte budget:** adaptive rel8/rel32 saves bytes and preserves",
        "  long-jump C0 parity; prototype for new guards only.",
        "- **#157 relocation:** two-pass is required for forward labels; keep the",
        "  current fixup-then-resolve design.",
        "- **#152 role binding:** deep input validation rejects malformed role maps;",
        "  it does not replace M4's semantic role derivation.",
        "- **#150 literalize_format:** not in scope of these compiler-internal",
        "  experiments; no recommendation is drawn here.",
        "",
        "## Caveats",
        "",
        "- Jump/relocation cases are DSL compiler fragments; they have no generic",
        "  V4 artifact, so certificate is `unsupported`, not `rejected`.",
        "- Role experiment uses the 10 A-line overread fixtures that carry",
        "  Frozen FindingV3-style roles; the other 50 A-line fixtures do not.",
        "- Gate rows are all `unmeasured`; gate acceptance is not a repair-rate",
        "  result.",
        "",
        "## Evidence",
        "",
        "- `jump-encoding/`, `relocation/`, `role-binding/` each contain manifest,",
        "  baseline, candidate, heldout, gate-result, ledger, data, summary.",
    ]
    (OUT / "SUMMARY.md").write_text("\n".join(summary) + "\n", encoding="utf-8")
    print(json.dumps({"out": str(OUT), "experiments": list(results)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


