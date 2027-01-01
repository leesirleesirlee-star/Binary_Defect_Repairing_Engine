"""Tests for the automated proposer (P0-B)."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import pytest

from pipeline.evolve import proposer as proposer_module
from pipeline.evolve.gate import (
    EvolveError,
    apply_gate,
    evaluate_gate,
    extract_mandatory_cases,
    new_ledger,
)
from pipeline.evolve.proposer import (
    ProposeContext,
    extract_failures,
    offline_placeholder_writer,
    propose,
)

ROOT = Path(__file__).resolve().parents[2]
SWEEP_EVIDENCE = (
    ROOT / "docs" / "plan" / "evidence" / "self-improve-2026-12-12" / "sweep.json"
)


def _synthetic_sweep() -> dict[str, Any]:
    """Two recorded failures plus one verified success (mirrors the real record)."""
    return {
        "corpus_id": "synthetic-2026-12-12",
        "schema_version": 1,
        "cases": [
            {
                "id": "sweep-fmt-01",
                "defect_class": "uncontrolled-format-string",
                "result": "rejected",
                "reject_reason": "V3-invalid-response mismatch",
                "input_sha256": "a" * 64,
            },
            {
                "id": "sweep-oob-02",
                "defect_class": "buffer-over-read",
                "result": "unsupported",
                "input_sha256": "b" * 64,
            },
            {
                "id": "sweep-null-03",
                "defect_class": "null-pointer-dereference",
                "result": "verified",
                "input_sha256": "c" * 64,
            },
        ],
    }


def _stub_writer_two_hypotheses(_context: ProposeContext) -> list[dict[str, Any]]:
    return [
        {
            "id": "skill-oob-nul-scan",
            "defect_class": "buffer-over-read",
            "precondition": "read length can exceed destination capacity",
            "behavior_change": "scan for NUL within capacity before the call",
            "evidence": ["sweep-oob-02"],
            "binary_sha256": "1111111111111111111111111111111111111111111111111111111111111111",
            "contract_sha256": "2222222222222222222222222222222222222222222222222222222222222222",
        },
        {
            "id": "skill-fmt-capacity",
            "defect_class": "uncontrolled-format-string",
            "precondition": "format specifier reads beyond the argument list",
            "behavior_change": "cap format specifier expansion at the argument count",
            "evidence": ["sweep-fmt-01"],
            "binary_sha256": "1111111111111111111111111111111111111111111111111111111111111111",
            "contract_sha256": "2222222222222222222222222222222222222222222222222222222222222222",
        },
    ]


def _accepting_gate(sweep: dict[str, Any]):
    heldout_ids = ["held-01", "held-02", "held-03"]
    heldout = {
        "heldout_id": "heldout-handoff",
        "cases": [{"id": case_id, "defect_class": "x"} for case_id in heldout_ids],
    }
    baseline = {
        "cases": [
            {"id": case_id, "defect_class": "x", "repaired": case_id in {"held-01", "held-02"}}
            for case_id in heldout_ids
        ]
    }
    candidate = {
        "cases": [
            {"id": case_id, "defect_class": "x", "repaired": True} for case_id in heldout_ids
        ]
    }
    mandatory = extract_mandatory_cases(sweep)
    gate = evaluate_gate(
        baseline=baseline,
        candidate=candidate,
        heldout=heldout,
        sweep=sweep,
        mandatory=mandatory,
        mandatory_results={str(case["id"]): True for case in mandatory},
    )
    assert gate.accepted is True
    return gate


def test_extract_failures_from_synthetic_sweep() -> None:
    failures = extract_failures(_synthetic_sweep())
    assert [failure.case_id for failure in failures] == ["sweep-fmt-01", "sweep-oob-02"]
    assert [failure.result for failure in failures] == ["rejected", "unsupported"]
    assert failures[0].reject_reason == "V3-invalid-response mismatch"
    assert failures[0].reason == "V3-invalid-response mismatch"
    assert failures[1].reject_reason is None
    assert failures[1].reason == "unsupported"
    assert failures[0].input_sha256 == "a" * 64


def test_extract_failures_mirrors_gate_classifier() -> None:
    for result in ("rejected", "unsupported", "crashed"):
        sweep = {"cases": [{"id": "f1", "result": result, "input_sha256": "a" * 64}]}
        assert [f.case_id for f in extract_failures(sweep)] == ["f1"]
    for result in ("verified", "passed", "skipped"):
        sweep = {"cases": [{"id": "ok", "result": result}]}
        assert extract_failures(sweep) == []


def test_extract_failures_requires_failing_input_digest() -> None:
    with pytest.raises(EvolveError, match="no input_sha256"):
        extract_failures({"cases": [{"id": "f1", "result": "rejected"}]})


def test_extract_failures_rejects_malformed_documents() -> None:
    with pytest.raises(EvolveError, match="no cases list"):
        extract_failures({})
    with pytest.raises(EvolveError, match="no cases list"):
        extract_failures({"cases": "not-a-list"})
    with pytest.raises(EvolveError, match="is empty"):
        extract_failures({"cases": []})
    with pytest.raises(EvolveError, match="duplicate"):
        extract_failures(
            {
                "cases": [
                    {"id": "f1", "result": "rejected", "input_sha256": "a" * 64},
                    {"id": "f1", "result": "rejected", "input_sha256": "b" * 64},
                ]
            }
        )
    with pytest.raises(EvolveError, match="non-string reject_reason"):
        extract_failures(
            {
                "cases": [
                    {"id": "f1", "result": "rejected", "reject_reason": 3, "input_sha256": "a" * 64}
                ]
            }
        )


def test_real_recorded_sweep_extracts_the_two_failures() -> None:
    sweep = json.loads(SWEEP_EVIDENCE.read_text(encoding="utf-8"))
    failures = extract_failures(sweep)
    assert [f.case_id for f in failures] == [
        "sweep-cwe-125-overread",
        "sweep-cwe-415-double-free",
    ]
    assert [f.result for f in failures] == ["rejected", "unsupported"]
    # The record has no reject_reason field; the reason falls back to result.
    assert [f.reason for f in failures] == ["rejected", "unsupported"]
    assert [f.defect_class for f in failures] == ["buffer-over-read", "double-free"]
    # Cross-check: the gate's mandatory-case extraction sees the same rows.
    mandatory = extract_mandatory_cases(sweep)
    assert [case["from_sweep_case"] for case in mandatory] == [
        f.case_id for f in failures
    ]


def test_propose_produces_schema_valid_hypotheses() -> None:
    proposal = propose(_synthetic_sweep(), writer=_stub_writer_two_hypotheses)
    assert proposal["schema_version"] == 1
    assert proposal["proposal_id"].startswith("propose-")
    assert [h["id"] for h in proposal["hypotheses"]] == [
        "skill-fmt-capacity",
        "skill-oob-nul-scan",
    ]
    for hypothesis in proposal["hypotheses"]:
        assert set(hypothesis) == {
            "id",
            "defect_class",
            "precondition",
            "behavior_change",
            "evidence",
            "binary_sha256",
            "contract_sha256",
        }
        assert hypothesis["defect_class"] in {"buffer-over-read", "uncontrolled-format-string"}
        assert isinstance(hypothesis["precondition"], str) and hypothesis["precondition"]
        assert isinstance(hypothesis["behavior_change"], str) and hypothesis["behavior_change"]
        assert hypothesis["evidence"]


def test_propose_is_deterministic() -> None:
    first = json.dumps(
        propose(_synthetic_sweep(), writer=_stub_writer_two_hypotheses), sort_keys=True
    )
    second = json.dumps(
        propose(_synthetic_sweep(), writer=_stub_writer_two_hypotheses), sort_keys=True
    )
    assert first == second
    assert json.loads(first)["proposal_id"] == json.loads(second)["proposal_id"]


def test_writer_receives_canonical_sorted_failure_context() -> None:
    captured: list[dict[str, Any]] = []

    def writer(context: ProposeContext) -> list[dict[str, Any]]:
        captured.append(context.as_dict())
        return []

    propose(_synthetic_sweep(), writer=writer)
    assert len(captured) == 1
    rows = captured[0]["failures"]
    assert [row["case_id"] for row in rows] == ["sweep-fmt-01", "sweep-oob-02"]
    assert rows[0]["reject_reason"] == "V3-invalid-response mismatch"
    assert rows[1]["reject_reason"] is None
    assert rows[1]["reason"] == "unsupported"
    assert captured[0]["sweep_id"] == "synthetic-2026-12-12"


def test_propose_rejects_malformed_writer_output() -> None:
    sweep = _synthetic_sweep()
    with pytest.raises(EvolveError, match="did not return a list"):
        propose(sweep, writer=lambda _context: {"hypotheses": []})
    with pytest.raises(EvolveError, match="is not an object"):
        propose(sweep, writer=lambda _context: ["not-a-dict"])
    with pytest.raises(EvolveError, match="invalid id"):
        propose(
            sweep,
            writer=lambda _context: [
                {"id": "has space", "defect_class": "buffer-over-read"}
            ],
        )
    with pytest.raises(EvolveError, match="invalid precondition"):
        propose(
            sweep,
            writer=lambda _context: [
                {
                    "id": "skill-x",
                    "defect_class": "buffer-over-read",
                    "precondition": "",
                    "behavior_change": "b",
                }
            ],
        )
    with pytest.raises(EvolveError, match="duplicate hypothesis id"):
        propose(
            sweep,
            writer=lambda _context: [
                {
                    "id": "skill-x",
                    "defect_class": "buffer-over-read",
                    "precondition": "p",
                    "behavior_change": "b",
                },
                {
                    "id": "skill-x",
                    "defect_class": "buffer-over-read",
                    "precondition": "p",
                    "behavior_change": "b",
                },
            ],
        )


def test_propose_rejects_ungrounded_hypotheses() -> None:
    sweep = _synthetic_sweep()
    with pytest.raises(EvolveError, match="not grounded"):
        propose(
            sweep,
            writer=lambda _context: [
                {
                    "id": "skill-heap",
                    "defect_class": "heap-overflow",
                    "precondition": "p",
                    "behavior_change": "b",
                }
            ],
        )
    # Evidence may only cite failing sweep cases, not verified rows.
    with pytest.raises(EvolveError, match="unknown sweep cases"):
        propose(
            sweep,
            writer=lambda _context: [
                {
                    "id": "skill-oob",
                    "defect_class": "buffer-over-read",
                    "precondition": "p",
                    "behavior_change": "b",
                    "evidence": ["sweep-null-03"],
                }
            ],
        )


def test_propose_requires_an_explicit_writer() -> None:
    with pytest.raises(TypeError):
        propose(_synthetic_sweep())  # type: ignore[call-arg]


def test_offline_placeholder_writer_is_schema_valid_and_deterministic() -> None:
    sweep = _synthetic_sweep()
    first = propose(sweep, writer=offline_placeholder_writer)
    second = propose(sweep, writer=offline_placeholder_writer)
    assert first == second
    assert [h["defect_class"] for h in first["hypotheses"]] == [
        "buffer-over-read",
        "uncontrolled-format-string",
    ]
    for hypothesis in first["hypotheses"]:
        assert "offline-placeholder" in hypothesis["id"]
        assert hypothesis["evidence"]


def test_proposal_feeds_the_gate_without_touching_the_ledger() -> None:
    sweep = _synthetic_sweep()
    proposal = propose(sweep, writer=_stub_writer_two_hypotheses)
    ledger_before = new_ledger("handoff")
    assert ledger_before["revision"] == 0
    ledger = apply_gate(
        ledger_before,
        gate=_accepting_gate(sweep),
        proposal=proposal,
        heldout_id="heldout-handoff",
    )
    assert ledger_before["revision"] == 0  # the proposer never mutated the ledger
    assert ledger["revision"] == 1  # only apply_gate advances it
    skills = {skill["id"]: skill for skill in ledger["active_skills"]}
    assert set(skills) == {h["id"] for h in proposal["hypotheses"]}
    for hypothesis in proposal["hypotheses"]:
        skill = skills[hypothesis["id"]]
        assert skill["defect_class"] == hypothesis["defect_class"]
        assert skill["precondition"] == hypothesis["precondition"]
        assert skill["behavior_change"] == hypothesis["behavior_change"]


def test_evolve_disabled_by_default_has_no_side_effects(tmp_path: Path) -> None:
    """Empty-ledger regression: with the evolve path off, nothing changes.

    The proposer is not wired into the repair pipeline (nothing imports
    it), and proposing over a sweep without failures yields an empty
    proposal without mutating the ledger or the filesystem. The repair
    pipeline output therefore stays byte-identical to today.
    """
    ledger = new_ledger("regression")
    sweep = {"corpus_id": "all-green", "cases": [{"id": "ok-1", "result": "verified"}]}
    proposal = propose(sweep, writer=lambda _context: [])
    assert proposal["schema_version"] == 1
    assert proposal["hypotheses"] == []
    assert "revision" not in proposal
    assert ledger == new_ledger("regression")
    assert list(tmp_path.iterdir()) == []


def test_proposer_is_opt_in_and_not_wired_into_the_repair_pipeline() -> None:
    """Nothing under pipeline/ imports the proposer: the path stays off by default."""
    pipeline_dir = Path(proposer_module.__file__).resolve().parents[1]
    needles = (
        "import pipeline.evolve.proposer",
        "from pipeline.evolve.proposer",
        "from pipeline.evolve import proposer",
    )
    wired: list[str] = []
    for path in sorted(pipeline_dir.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        for needle in needles:
            if needle in source:
                wired.append(f"{path.relative_to(pipeline_dir).as_posix()} ({needle})")
    allowed = {"evolve/evolution_loop.py"}
    unexpected = [item for item in wired if item.split(" ", 1)[0] not in allowed]
    assert unexpected == []
    assert all(item.startswith("evolve/evolution_loop.py ") for item in wired)


def test_proposer_module_performs_no_filesystem_access() -> None:
    """The proposer reads only the sweep dict it is handed; no file or contract access."""
    source = Path(proposer_module.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imports = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imports.append(node.module or "")
    for banned in ("os", "sys", "subprocess", "shutil", "pathlib", "io", "builtins"):
        assert banned not in imports
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == "open":
            pytest.fail("proposer must not open files")
        if isinstance(node, ast.Attribute) and node.attr in (
            "read_text",
            "write_text",
            "unlink",
            "mkdir",
        ):
            pytest.fail("proposer must not touch the filesystem")


def test_gate_is_the_only_ledger_writer_in_the_evolve_module() -> None:
    """The gate module is the only ledger writer; the proposer never writes it."""
    evolve_dir = Path(proposer_module.__file__).parent
    sources = {
        path.name: path.read_text(encoding="utf-8")
        for path in sorted(evolve_dir.glob("*.py"))
    }
    writers = [
        name
        for name, source in sources.items()
        if any(
            marker in source
            for marker in ("new_ledger(", "apply_gate(", "record_rejection(")
        )
    ]
    assert writers == ["evolution_loop.py", "gate.py"]
    assert "new_ledger(" not in sources["evolution_loop.py"]
    assert "apply_gate(" not in sources["merge.py"]
    assert "record_rejection(" not in sources["merge.py"]
    assert "new_ledger(" not in sources["merge.py"]
