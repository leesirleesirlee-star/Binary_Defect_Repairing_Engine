from __future__ import annotations

from app.workspaces import LEGACY_S1_SCOPE_LABEL, _apply_bounded_legacy_scope


def _claim(**overrides):
    base = {
        "status": "verified",
        "state": "VERIFIED",
        "verification_label": "BINARY_REPAIR_VERIFIED",
        "verified_scope": {
            "scope_label": "VERIFIED within declared scope",
            "artifact_kind": "binary_repair",
            "required_checks": ["behaviour", "compliance"],
        },
        "persisted_verification_label": "BINARY_REPAIR_VERIFIED",
    }
    base.update(overrides)
    return base


def test_eligible_legacy_scope_gets_bounded_label():
    claim = _claim()
    integrity = {"ok": True, "legacy_scope": LEGACY_S1_SCOPE_LABEL}
    out = _apply_bounded_legacy_scope(claim, integrity)
    assert out is not claim
    assert out["legacy_scope"] == LEGACY_S1_SCOPE_LABEL
    assert out["verification_label"] == LEGACY_S1_SCOPE_LABEL
    assert out["verified_scope"]["scope_label"] == LEGACY_S1_SCOPE_LABEL
    assert out["verified_scope"]["artifact_kind"] == "binary_repair"
    assert "not general production VERIFIED" in " ".join(out["verified_scope"]["limitations"])
    assert out["status"] == "verified"
    assert claim["verification_label"] == "BINARY_REPAIR_VERIFIED"


def test_missing_legacy_scope_leaves_claim_unchanged():
    claim = _claim()
    out = _apply_bounded_legacy_scope(claim, {"ok": True})
    assert out == claim


def test_failed_integrity_does_not_get_bounded_legacy_label():
    claim = _claim()
    out = _apply_bounded_legacy_scope(
        claim, {"ok": False, "legacy_scope": LEGACY_S1_SCOPE_LABEL}
    )
    assert out == claim


def test_unverified_claim_does_not_get_bounded_legacy_label():
    claim = _claim(status="unverified")
    out = _apply_bounded_legacy_scope(
        claim, {"ok": True, "legacy_scope": LEGACY_S1_SCOPE_LABEL}
    )
    assert out == claim


def test_unknown_scope_value_is_not_treated_as_legacy_eligible():
    claim = _claim()
    out = _apply_bounded_legacy_scope(claim, {"ok": True, "legacy_scope": "other_scope"})
    assert out == claim
