"""Content checks for the P0 evidence docs deliverables (module:infra, 2026-12-24)."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ACCEPTANCE = ROOT / "docs" / "acceptance"
REGISTER_DOC = ACCEPTANCE / "cross-stage-residual-risk-register.md"
LEGACY_DOC = ACCEPTANCE / "legacy-retirement-checklist.md"
P08_DOC = ACCEPTANCE / "p0-8-residual-register.md"
ATTACK_MATRIX = ACCEPTANCE / "p0-attack-matrix.json"


def test_cross_stage_register_links_p0_8_r001_to_r010_only() -> None:
    text = REGISTER_DOC.read_text(encoding="utf-8")
    assert "link only" in text.lower()
    assert "not acceptance" in text.lower()
    assert "No acceptance claims" in text
    for number in range(1, 11):
        rid = f"P08-R{number:03d}"
        assert f"[{rid}](p0-8-residual-register.md#p08-r{number:03d})" in text
        assert rid in P08_DOC.read_text(encoding="utf-8")
    # The P0-8 register itself remains the authoritative source; this register
    # references it without rewriting its frozen counts.
    p08 = P08_DOC.read_text(encoding="utf-8")
    assert "denominator=36; PASS=18; PARTIAL=9; REPRODUCED=4; NOT_RUN=5" in p08


def test_cross_stage_register_covers_required_residual_topics_and_fields() -> None:
    text = REGISTER_DOC.read_text(encoding="utf-8")
    for field in (
        "severity",
        "owner",
        "gate",
        "evidence",
        "acceptance_owner",
        "status",
        "post_merge_revalidation",
    ):
        assert field in text, field
    for topic in (
        "P0-09",
        "Approval file",
        "SQLite",
        "non-atomic",
        "at-most-once",
        "E03",
        "P0-10",
        "Trust Root",
        "#429",
        "read-only",
        "CLJ1",
        "V1/V2",
        "CompilerManifestV1",
        "#448",
        "36410187",
        "1943914c",
        "#454",
        "capture",
        "api_capture_verified",
        "trusted_capture_attested",
        "#442",
        "#443",
        "#444",
        "P1",
        "D-03",
        "2026-12-31 23:59:59 SGT",
        "D-01A",
        "ADR-0019",
        "ADR-0017",
        "R1",
        "#395",
        "#397",
        "R-W2",
        "#414",
        "#455",
    ):
        assert topic in text, topic

    forbidden_statuses = {"PASS", "ACCEPTED", "APPROVED", "VERIFIED", "RELEASED"}
    rows = [line for line in text.splitlines() if line.startswith("| CSR-")]
    assert len(rows) == 9
    for row in rows:
        cells = [cell.strip() for cell in row.strip("|").split("|")]
        assert len(cells) == 9, row
        status = cells[7]
        assert status not in forbidden_statuses, (row, status)
        assert cells[3], row  # severity
        assert cells[4], row  # owner
        assert cells[5], row  # gate
        assert cells[6], row  # evidence
        assert cells[8], row  # post_merge_revalidation
        assert cells[0].startswith("CSR-")


def test_cross_stage_register_has_no_acceptance_or_closure_claims() -> None:
    text = REGISTER_DOC.read_text(encoding="utf-8")
    assert "Explicit non-claims" in text
    assert "does **not** accept, approve, merge, close, or upgrade" in text
    assert "#354 remains OPEN" in text
    assert "ADR-0019 is not effective" in text
    assert "m1_acceptance" in text and "PENDING" in text
    assert "P0 Gate A–E remain unaccepted" in text
    # Only the cited non-claim/rules lines may say PASS; ensure no status cell does.
    assert "| PASS |" not in text
    assert "| ACCEPTED |" not in text
    assert "**Status:** M2-authored cross-stage residual register; **not acceptance**" in text


def test_legacy_retirement_checklist_references_prs_and_keeps_354_open() -> None:
    text = LEGACY_DOC.read_text(encoding="utf-8")
    for token in ("#460", "#462", "#354", "#355", "OPEN", "not acceptance"):
        assert token in text, token
    assert "#354 is OPEN" in text
    assert "#355 is CLOSED" in text
    assert "not completion" in text
    assert "preview=1" in text
    assert "9ea835d34941fec59b5ff58e4d6d4e63ad2ece94" in text
    assert "be46f55295b7e288bf63456c71adbaf8795eebce" in text
    assert "8003483761" in text
    assert "**OPEN**" in text
    assert "Explicit non-claims" in text
    assert "does **not** approve, accept, merge, or close" in text
    assert "Gate A–E PASS" in text
    assert "P0 Gate A–E remain unaccepted" in text


def test_p0_attack_matrix_evidence_refs_exist_and_reference_new_register() -> None:
    import json

    data = json.loads(ATTACK_MATRIX.read_text(encoding="utf-8"))
    refs = {case["evidence_ref"] for case in data["cases"]}
    for ref in refs:
        if ref == "NOT_RUN":
            continue
        assert (ROOT / ref).is_file(), ref
    assert "docs/acceptance/cross-stage-residual-risk-register.md" in refs
    assert "docs/acceptance/p0-8-residual-register.md" in refs
