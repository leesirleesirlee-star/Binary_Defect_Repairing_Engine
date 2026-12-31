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
    assert "#354 is CLOSED" in text
    assert "ADR-0019 is not effective" in text
    assert "m1_acceptance" in text and "PENDING" in text
    assert "P0 Gate A–E remain unaccepted" in text
    assert "**P0-09 is not closed**" in text
    # No CSR residual row may carry a forbidden acceptance status; the DEFECT
    # table may record main_status PASS as current-main test evidence only.
    assert "| ACCEPTED |" not in text
    for row in [line for line in text.splitlines() if line.startswith("| CSR-")]:
        cells = [cell.strip() for cell in row.strip("|").split("|")]
        assert cells[7] not in {"PASS", "ACCEPTED", "APPROVED", "VERIFIED", "RELEASED"}, row
    assert "**Status:** M2-authored cross-stage residual register; **not acceptance**" in text


def test_cross_stage_register_a414_defects_fixed_vs_residuals_open() -> None:
    text = REGISTER_DOC.read_text(encoding="utf-8")
    for defect in ("DEFECT-1", "DEFECT-2", "DEFECT-3", "DEFECT-4", "OBS-1", "OBS-2"):
        assert defect in text, defect
    for token in (
        "1cc2139",
        "0c69af42ed0218a59213f72ae73e4ab23dc9c124",
        "PR_HEAD_OBSERVED",
        "main_status",
        "PASS",
        "NOT_RUN",
        "acceptance_status",
        "PENDING",
        "FIXED_ON_PR_HEAD",
        "FIXED_ON_MAIN",
        "ACCEPTED_NON_PRODUCTION_BY_M1_6497344569",
        "6497344569",
        "39f4da49",
        "NOT pending re-review",
        "T1 implementation is PENDING / not implemented",
        "Option A strict explicit registration/migration",
        "module:gui writer T2",
        "P0-10 trust root",
        "6492448066",
        "test_g01_concurrent_duplicate_must_not_quarantine_inflight_claim",
        "test_g05_previously_revoked_approval_binding_must_not_be_resurrected",
        "test_g05_fresh_approval_record_same_binding_is_a_new_authorization",
        "test_g08_schema_reopen_must_detect_missing_immutability_triggers",
        "test_crash_malformed_executor_result_must_quarantine",
        "test_auth04_a_formal_revoke_before_record_intent_applies_zero",
        "test_g09_record_intent_must_reject_mismatched_embedded_intent_identity",
        "test_g13_guard_rejects_provider_binding_mismatch_and_change",
        "test_g13_guard_should_reject_provider_binding_for_different_strategy",
    ):
        assert token in text, token
    a414_topics = {
        "A414-01": ("Approval/SQLite", "ACCEPTED_NON_PRODUCTION_BY_M1_6497344569"),
        "A414-02": ("issuer unsigned", "OPEN_PRODUCTION_ACCEPTED_NON_PRODUCTION_BY_M1_6492448066"),
        "A414-03": (
            "raw SQLite tamper",
            "OPEN_PRODUCTION_ACCEPTED_NON_PRODUCTION_BY_M1_6492448066",
        ),
        "A414-04": (
            "E03 engine primitive",
            "OPEN_PRODUCTION_ACCEPTED_NON_PRODUCTION_BY_M1_6492448066",
        ),
    }
    rows = [line for line in text.splitlines() if line.startswith("| A414-")]
    assert len(rows) == 4
    for row in rows:
        cells = [cell.strip() for cell in row.strip("|").split("|")]
        assert len(cells) == 9, row
        residual_id = cells[0]
        assert residual_id in a414_topics, residual_id
        topic, status = a414_topics[residual_id]
        assert topic.lower() in cells[1].lower(), (residual_id, topic)
        assert cells[7] == status, (residual_id, cells[7])
        assert cells[3], row
        assert cells[4], row
        assert cells[5], row
        assert cells[6], row
        assert cells[8], row
    assert "| A414-01 " in text and "| A414-04 " in text


def test_cross_stage_register_auth04_residual_classification() -> None:
    text = REGISTER_DOC.read_text(encoding="utf-8")
    for token in (
        "AUTH-04",
        "EXPECTED_RESIDUAL_REPRODUCTION",
        "EXPECTED_SAFE_REJECTION",
        "POSITIVE_CONTROL",
        "NOT_RUN",
        "RESIDUAL_REPRODUCED",
        "residual_ref=A414-01",
        "residual_status=OPEN",
        "apply_count_required=1",
        "NOT a safe rejection",
        "NOT remediation",
        "NOT a fix",
        "apply_count_required=0",
        "test_auth04_a_formal_revoke_before_record_intent_applies_zero",
    ):
        assert token in text, token
    for forbidden in ("AUTH-04 is fixed", "AUTH-04 fixed", "A414-01 resolved", "A414-01 FIXED"):
        assert forbidden not in text, forbidden
    # A414-01 row records the current-main fix pending M1 re-review and the
    # historical old-PR residual-reproduction classification as history only.
    row = next(line for line in text.splitlines() if line.startswith("| A414-01 "))
    cells = [cell.strip() for cell in row.strip("|").split("|")]
    assert "EXPECTED_RESIDUAL_REPRODUCTION" in cells[1]
    assert "RESIDUAL_REPRODUCED" in cells[1]
    assert "residual_ref=A414-01" in cells[1]
    assert "residual_status=OPEN" in cells[1]
    assert "apply_count_required=1" in cells[1]
    assert "EXPECTED_SAFE_REJECTION" in cells[1]
    assert cells[7] == "ACCEPTED_NON_PRODUCTION_BY_M1_6497344569"
    tooling = next(line for line in text.splitlines() if line.startswith("- Result classes:"))
    assert "AUTH-04 on current main is `EXPECTED_SAFE_REJECTION`" in tooling
    assert "apply_count_required=0" in tooling


def test_legacy_retirement_checklist_references_current_main_and_354_closure() -> None:
    text = LEGACY_DOC.read_text(encoding="utf-8")
    for token in (
        "#460",
        "#462",
        "#354",
        "#355",
        "OPEN",
        "CLOSED",
        "MERGED",
        "not acceptance",
        "dd6bc071",
    ):
        assert token in text, token
    assert "#354 is CLOSED" in text
    assert "#460 is MERGED" in text
    assert "#462 is OPEN" in text
    assert "#355 is CLOSED" in text
    assert "not completion" in text
    assert "preview=1" in text
    assert "98939f0a6360dc6f73f6ae3b4dbb012a49e1c960" in text
    assert "9ea835d3" in text
    assert "be46f55295b7e288bf63456c71adbaf8795eebce" in text
    assert "8003483761" in text
    assert "17 tests" in text
    assert "evidence-only" in text
    assert (
        "[legacy-retirement-current-main-audit.md]"
        "(legacy-retirement-current-main-audit.md)"
    ) in text
    assert "present on main" in text
    assert "not P0 Gate A–E/P0-8/P0-09 acceptance" in text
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


def test_current_main_live_facts_and_36_case_boundary_recorded() -> None:
    text = REGISTER_DOC.read_text(encoding="utf-8")
    for token in (
        "febc6936746b6b856f29bef5a063d802f11c35a1",
        "66 open PRs",
        "26 open non-PR issues",
        "P0 33 / P1 23 / P2 7",
        "Batch 2A was 13 PRs",
        "#414 `1cc2139`",
        "#461 `dd6bc07`",
        "#460 `3e85fa1`",
        "#354 issue CLOSED",
        "#445–#453",
        "0 formal reviews",
        "#288–#299",
        "#360/#361/#364/#366",
        "#469/#470/#471",
        "#469/#470/#471 merged",
        "#442/#443/#444 closed unmerged as superseded",
        "#420 closed",
        "#411 accepted/closed",
        "#468 T1 design merged",
        "39f4da49",
        "T1 implementation is PENDING / not implemented",
        "Option A strict explicit registration/migration",
        "module:gui writer T2",
        "P0-10 trust root",
        "Replay stack **DEFERRED / NOT ACTIVATED**",
        "8062697815",
        "#473",
        "G0 / #466",
        "NOT ADOPTED as drafted / Owner decision required / NOT EFFECTIVE",
        "2026-12-31 23:59:59 SGT",
        "8024303940",
        "P0-8 register unchanged",
        "36 cases",
        "18 PASS / 9 PARTIAL / 4 REPRODUCED / 5 NOT_RUN",
        "P08-R001–R010",
        "P0-10 remains BLOCKED",
        "2026-12-25T11:53:33Z",
    ):
        assert token in text, token
    legacy = LEGACY_DOC.read_text(encoding="utf-8")
    for token in (
        "#354 is CLOSED",
        "#460 is MERGED",
        "#462 is OPEN",
        "current main febc693",
        "17 tests evidence-only",
        "#469 `95d63e94`",
        "#470 `b216fa54`",
        "#471 `21f26eef`",
        "#442/#443/#444 closed unmerged as superseded",
        "DEFERRED / NOT ACTIVATED",
        "G0/#466 is **NOT ADOPTED",
        "T1 design merged",
        "66 open PRs",
    ):
        assert token in legacy, token


def test_current_snapshot_and_no_stale_m1_or_open_original_claims() -> None:
    import json

    snapshot = json.loads(
        (ACCEPTANCE / "p0-current-state-snapshot-2026-12-25.json").read_text(encoding="utf-8")
    )
    assert snapshot["base_main_sha"] == "febc6936746b6b856f29bef5a063d802f11c35a1"
    assert snapshot["cutoff_at_utc"] == "2026-12-25T11:53:33Z"
    assert snapshot["open_pr_count"] == 66
    assert snapshot["open_non_pr_issue_count"] == 26
    assert snapshot["open_pr_priorities"] == {
        "priority:P0": 33,
        "priority:P1": 23,
        "priority:P2": 7,
        "unlabeled": 3,
    }
    assert snapshot["merged_pr_count"] == 245
    assert snapshot["closed_unmerged_pr_count"] == 38
    for number in (414, 460, 461, 468, 469, 470, 471, 473, 476, 416, 417, 464, 465, 475):
        assert number in snapshot["merged_pr_numbers"]
    for number in (442, 443, 444, 420, 437):
        assert number in snapshot["closed_unmerged_pr_numbers"]

    # Regression guard: M1 review 6506792999 found superseded decisions recorded
    # as pending/current. These stale claims must not silently recur in the
    # refresh docs, matrix, runner, or gate map.
    stale = (
        "pending M1 re-review",
        "IMPLEMENTED_PENDING_M1_REREVIEW",
        "PENDING_M1_REREVIEW",
        "77 open PRs",
        "27 open non-PR issues",
        "P0 37 / P1 24 / P2 7",
        "#442–#444 remain open",
        "#469/#470/#471 open",
        "Replay stack **PENDING ACTIVATION**",
        "D6 questions are pending",
        "T1 design remains awaiting a decision",
    )
    files = [
        ACCEPTANCE / "cross-stage-residual-risk-register.md",
        ACCEPTANCE / "legacy-retirement-checklist.md",
        ACCEPTANCE / "clj1-stack-version-audit-2026-12-24.md",
        ACCEPTANCE / "compiler-runtime-snapshot-negative-audit-2026-12-24.md",
        ACCEPTANCE / "replay-v2-compatibility-matrix-2026-12-24.md",
        ACCEPTANCE / "p0-8-current-main-four-surface-audit.md",
        ACCEPTANCE / "gui-preview-policy-decision-brief-2026-12-24.md",
        ACCEPTANCE / "production-trust-root-operations.md",
        ACCEPTANCE / "p0-attack-matrix.json",
        ACCEPTANCE / "p0-current-state-snapshot-2026-12-25.json",
        ROOT / "scripts" / "audit" / "p0_attack_matrix.py",
        ROOT / "scripts" / "audit" / "p0_gate_a_e_evidence_map.py",
    ]
    for path in files:
        text = path.read_text(encoding="utf-8")
        for token in stale:
            assert token not in text, (path.name, token)

    # Gate A-E evidence status vocabulary is UNKNOWN/PENDING/FAIL only; test-node
    # PASS in the attack matrix is local evidence, never Gate/acceptance PASS.
    gate = (ROOT / "scripts" / "audit" / "p0_gate_a_e_evidence_map.py").read_text(encoding="utf-8")
    assert 'DEFAULT_MAIN_COMMIT = "febc6936746b6b856f29bef5a063d802f11c35a1"' in gate
    assert 'statuses are restricted to UNKNOWN/PENDING/FAIL' in REGISTER_DOC.read_text(
        encoding="utf-8"
    )
    matrix = (ACCEPTANCE / "p0-attack-matrix.json").read_text(encoding="utf-8")
    assert "ACCEPTED_NON_PRODUCTION_BY_M1_6497344569" in matrix or "6497344569" in matrix
