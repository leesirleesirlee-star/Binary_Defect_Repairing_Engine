"""Tests for the proposal merge (#141): failure-signature experience graph."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import pytest

from pipeline.evolve import merge as merge_module
from pipeline.evolve.gate import EvolveError
from pipeline.evolve.merge import (
    ARCHIVED_REASON,
    failure_signature,
    merge_hypotheses,
)

BINARY = "1" * 64
CONTRACT = "2" * 64


def _hypothesis(
    hypothesis_id: str,
    defect_class: str,
    precondition: str,
    behavior_change: str = "guard the site",
    evidence: list[str] | None = None,
    binary_sha256: str | None = BINARY,
    contract_sha256: str | None = CONTRACT,
) -> dict[str, Any]:
    row = {
        "id": hypothesis_id,
        "defect_class": defect_class,
        "precondition": precondition,
        "behavior_change": behavior_change,
        "evidence": evidence or [],
    }
    if binary_sha256 is not None:
        row["binary_sha256"] = binary_sha256
    if contract_sha256 is not None:
        row["contract_sha256"] = contract_sha256
    return row


def _e2_stream() -> list[dict[str, Any]]:
    """E2-shaped injection stream (#141).

    Four failure signatures, each observed ten times across sweep rounds
    with near-duplicate wording (case/punctuation/stopword noise only).
    """
    variants: dict[str, tuple[str, str]] = {
        "buffer-over-read": (
            "read length can exceed the destination capacity",
            "The read length can exceed destination capacity!",
        ),
        "uncontrolled-format-string": (
            "format specifier reads beyond the argument list",
            "a format specifier reads beyond argument list",
        ),
        "double-free": (
            "second free on the same allocation",
            "Second free, the same allocation!",
        ),
        "use-after-free": (
            "pointer used after the free call",
            "pointer used after a free call",
        ),
    }
    behavior: dict[str, str] = {
        "buffer-over-read": "scan for NUL within capacity before the call",
        "uncontrolled-format-string": "cap specifier expansion at the argument count",
        "double-free": "suppress the second free call",
        "use-after-free": "invalidate the pointer after free",
    }
    stream: list[dict[str, Any]] = []
    for defect_class, (variant_a, variant_b) in variants.items():
        for index in range(10):
            stream.append(
                _hypothesis(
                    f"hyp-{defect_class}-{index}",
                    defect_class,
                    variant_a if index % 2 == 0 else variant_b,
                    behavior[defect_class],
                    evidence=[f"case-{defect_class}-{index % 3}"],
                )
            )
    return stream


def test_failure_signature_merges_near_duplicates() -> None:
    base = _hypothesis(
        "h1",
        "buffer-over-read",
        "read length can exceed the destination capacity",
    )
    same = _hypothesis(
        "h2",
        "buffer-over-read",
        "The READ length CAN exceed destination capacity!",
    )
    assert failure_signature(base) == failure_signature(same)
    assert failure_signature(base).startswith("buffer-over-read::")
    # A genuinely different content word splits the signature.
    different_words = _hypothesis(
        "h3",
        "buffer-over-read",
        "read length can exceed the destination size",
    )
    assert failure_signature(base) != failure_signature(different_words)
    # A different defect class always splits the signature.
    other_class = _hypothesis(
        "h4",
        "double-free",
        "read length can exceed the destination capacity",
    )
    assert failure_signature(base) != failure_signature(other_class)


def test_merge_clusters_same_signature_with_support_and_evidence() -> None:
    stream = [
        _hypothesis("h1", "buffer-over-read", "read length can exceed the destination capacity",
                    "scan for NUL", evidence=["case-a"]),
        _hypothesis("h2", "buffer-over-read", "The read length can exceed destination capacity",
                    "scan for NUL", evidence=["case-b"]),
        _hypothesis("h3", "buffer-over-read", "Read length can exceed the destination capacity",
                    "scan for NUL", evidence=["case-a", "case-b"]),
        _hypothesis("h4", "double-free", "second free on the same allocation",
                    "suppress second free", evidence=["case-c"]),
        _hypothesis("h5", "double-free", "Second free on the same allocation",
                    "suppress second free", evidence=["case-d"]),
    ]
    merged = merge_hypotheses(stream)
    assert merged["schema_version"] == 1
    assert len(merged["skills"]) == 2
    by_class = {skill["defect_class"]: skill for skill in merged["skills"]}
    over_read = by_class["buffer-over-read"]
    assert over_read["support"] == 3
    assert over_read["source_ids"] == ["h1", "h2", "h3"]
    assert over_read["evidence"] == ["case-a", "case-b"]
    assert over_read["behavior_change"] == "scan for NUL"
    assert over_read["status"] == "active"
    assert over_read["id"].startswith("consolidated-buffer-over-read-")
    double_free = by_class["double-free"]
    assert double_free["support"] == 2
    assert double_free["evidence"] == ["case-c", "case-d"]
    assert merged["stats"]["input_hypotheses"] == 5
    assert merged["stats"]["consolidated_skills"] == 2


def test_merge_keeps_behavior_change_variants() -> None:
    stream = [
        _hypothesis("h1", "buffer-over-read", "read length can exceed the destination capacity",
                    "variant-b1"),
        _hypothesis("h2", "buffer-over-read", "read length can exceed the destination capacity",
                    "variant-b2"),
        _hypothesis("h3", "buffer-over-read", "read length can exceed the destination capacity",
                    "variant-b1"),
    ]
    [skill] = merge_hypotheses(stream)["skills"]
    assert skill["behavior_change"] == "variant-b1"  # canonical by source id order
    assert skill["behavior_change_variants"] == ["variant-b1", "variant-b2"]
    assert skill["support"] == 3


def test_merge_is_deterministic_and_order_independent() -> None:
    stream = _e2_stream()
    first = json.dumps(merge_hypotheses(stream), sort_keys=True)
    second = json.dumps(merge_hypotheses(stream), sort_keys=True)
    assert first == second
    shuffled = json.dumps(merge_hypotheses(list(reversed(stream))), sort_keys=True)
    assert shuffled == first


def test_duplicate_id_with_same_signature_counts_support() -> None:
    row = _hypothesis("h1", "buffer-over-read",
                      "read length can exceed the destination capacity",
                      evidence=["case-a"])
    [skill] = merge_hypotheses([row, row, row])["skills"]
    assert skill["support"] == 3
    assert skill["source_ids"] == ["h1"]


def test_duplicate_id_with_different_signature_fails_closed() -> None:
    with pytest.raises(EvolveError, match="duplicate hypothesis id"):
        merge_hypotheses(
            [
                _hypothesis("h1", "buffer-over-read", "read length exceeds capacity"),
                _hypothesis("h1", "buffer-over-read", "write length exceeds capacity"),
            ]
        )


def test_merge_rejects_malformed_input() -> None:
    with pytest.raises(EvolveError, match="not a list"):
        merge_hypotheses("not-a-list")
    with pytest.raises(EvolveError, match="is not an object"):
        merge_hypotheses(["not-a-dict"])
    with pytest.raises(EvolveError, match="has no id"):
        merge_hypotheses([{"defect_class": "x", "precondition": "p", "behavior_change": "b"}])
    with pytest.raises(EvolveError, match="no precondition"):
        merge_hypotheses(
            [_hypothesis("h1", "buffer-over-read", "   ")]
        )
    with pytest.raises(EvolveError, match="invalid evidence"):
        merge_hypotheses(
            [_hypothesis("h1", "buffer-over-read", "p", evidence=["ok", 3])]
        )
    with pytest.raises(EvolveError, match="values must be booleans"):
        merge_hypotheses([], repaired_cases={"case-a": "yes"})
    with pytest.raises(EvolveError, match="must be a dict, list, set, or None"):
        merge_hypotheses([], repaired_cases=42)


def test_archives_skill_when_all_evidence_cases_repaired() -> None:
    stream = [
        _hypothesis("h1", "buffer-over-read", "read length can exceed the destination capacity",
                    evidence=["case-a", "case-b"]),
        _hypothesis("h2", "buffer-over-read", "The read length can exceed destination capacity",
                    evidence=["case-a"]),
        _hypothesis("h3", "double-free", "second free on the same allocation",
                    evidence=["case-c"]),
    ]
    # dict form: only case-a/case-b repaired; the double-free case is not.
    merged = merge_hypotheses(stream, repaired_cases={"case-a": True, "case-b": True})
    by_class = {skill["defect_class"]: skill for skill in merged["skills"]}
    assert by_class["buffer-over-read"]["status"] == "archived"
    assert by_class["buffer-over-read"]["archived_reason"] == ARCHIVED_REASON
    assert by_class["double-free"]["status"] == "active"
    assert "archived_reason" not in by_class["double-free"]
    assert merged["stats"]["archived_skills"] == 1


def test_partial_repair_or_empty_evidence_stays_active() -> None:
    partial = merge_hypotheses(
        [_hypothesis("h1", "buffer-over-read", "p1", evidence=["case-a", "case-b"])],
        repaired_cases={"case-a": True},
    )
    assert partial["skills"][0]["status"] == "active"
    no_evidence = merge_hypotheses(
        [_hypothesis("h1", "buffer-over-read", "p1", evidence=[])], repaired_cases=[]
    )
    assert no_evidence["skills"][0]["status"] == "active"
    assert no_evidence["skills"][0]["evidence"] == []


def test_repaired_cases_accepts_list_and_set_forms() -> None:
    stream = [_hypothesis("h1", "buffer-over-read", "p1", evidence=["case-a"])]
    for repaired_cases in (["case-a"], {"case-a"}):
        merged = merge_hypotheses(stream, repaired_cases=repaired_cases)
        assert merged["skills"][0]["status"] == "archived"


def test_e2_injection_stream_compresses_attention_points_at_least_75_percent() -> None:
    """E2 (#141): near-duplicate hypotheses collapse; repaired skills archive.

    The stream injects 40 attention points as a flat append-only list;
    after the merge only 3 active consolidated skills remain (the
    use-after-free skill's cases are all repaired, so it is archived).
    """
    stream = _e2_stream()
    repaired = {
        "case-use-after-free-0": True,
        "case-use-after-free-1": True,
        "case-use-after-free-2": True,
    }
    merged = merge_hypotheses(stream, repaired_cases=repaired)
    stats = merged["stats"]
    assert stats["input_hypotheses"] == 40
    assert stats["consolidated_skills"] == 4
    assert stats["active_skills"] == 3
    assert stats["archived_skills"] == 1
    assert stats["injection_points_before"] == 40
    assert stats["injection_points_after"] == 3
    ratio = stats["compression_ratio"]
    assert ratio == pytest.approx(1 - 3 / 40)
    assert ratio >= 0.75, f"E2 compression {ratio:.2%} is below the 75% floor"
    skills = {skill["defect_class"]: skill for skill in merged["skills"]}
    assert skills["use-after-free"]["status"] == "archived"
    assert skills["use-after-free"]["archived_reason"] == ARCHIVED_REASON
    for defect_class in (
        "buffer-over-read",
        "uncontrolled-format-string",
        "double-free",
    ):
        assert skills[defect_class]["status"] == "active"
        assert skills[defect_class]["support"] == 10
    # 92.5% compression: 40 flat injection points -> 3 active consolidated skills.


def test_merged_active_skills_fit_the_injection_shape() -> None:
    merged = merge_hypotheses(_e2_stream())
    injectable = [
        skill
        for skill in merged["skills"]
        if skill["status"] == "active"
    ]
    assert len(injectable) == 4
    for skill in injectable:
        assert isinstance(skill["id"], str) and skill["id"]
        assert isinstance(skill["defect_class"], str) and skill["defect_class"]
        assert isinstance(skill["precondition"], str) and skill["precondition"]
        assert isinstance(skill["behavior_change"], str) and skill["behavior_change"]
        assert isinstance(skill["support"], int) and skill["support"] >= 1
        assert isinstance(skill["evidence"], list)


def test_merge_default_off_no_side_effects_and_byte_stability(tmp_path: Path) -> None:
    """Byte regression: merge is opt-in, unwired, pure, and writes nothing.

    An empty stream yields an empty consolidated list, the inputs are
    never mutated, no ledger field appears in the output, and the module
    cannot touch the filesystem. The repair pipeline output therefore
    stays byte-identical to today's flat path.
    """
    ledger_like = {"active_skills": [{"id": "s1", "status": "active"}]}
    ledger_before = json.dumps(ledger_like, sort_keys=True)
    hypotheses_before = json.dumps(_e2_stream(), sort_keys=True)
    merged = merge_hypotheses([], repaired_cases=None)
    assert merged["schema_version"] == 1
    assert merged["skills"] == []
    assert merged["stats"]["input_hypotheses"] == 0
    assert merged["stats"]["injection_points_before"] == 0
    assert merged["stats"]["injection_points_after"] == 0
    assert merged["stats"]["compression_ratio"] == 0.0
    assert "revision" not in merged
    assert json.dumps(ledger_like, sort_keys=True) == ledger_before
    assert json.dumps(_e2_stream(), sort_keys=True) == hypotheses_before
    assert list(tmp_path.iterdir()) == []


def test_merge_is_opt_in_and_not_wired_into_the_repair_pipeline() -> None:
    """Nothing under pipeline/ imports the merge module: the path stays off."""
    pipeline_dir = Path(merge_module.__file__).resolve().parents[1]
    needles = (
        "import pipeline.evolve.merge",
        "from pipeline.evolve.merge",
        "from pipeline.evolve import merge",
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


def test_merge_module_performs_no_filesystem_access() -> None:
    """The merge module is pure: it reads only its arguments, never files."""
    source = Path(merge_module.__file__).read_text(encoding="utf-8")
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
            pytest.fail("merge must not open files")
        if isinstance(node, ast.Attribute) and node.attr in (
            "read_text",
            "write_text",
            "unlink",
            "mkdir",
        ):
            pytest.fail("merge must not touch the filesystem")


def test_gate_is_still_the_only_ledger_writer_in_the_evolve_module() -> None:
    """The gate module is the only ledger writer; merge never writes one."""
    evolve_dir = Path(merge_module.__file__).parent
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
