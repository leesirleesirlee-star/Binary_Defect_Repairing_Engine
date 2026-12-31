# ruff: noqa: E501
"""Content and boundary checks for Wave B-2 W4 read-only audit docs (module:infra, 2026-12-24; current-main refresh 2026-12-25)."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ACCEPTANCE = ROOT / "docs" / "acceptance"

DOCS = {
    "snapshot": ACCEPTANCE / "compiler-runtime-snapshot-negative-audit-2026-12-24.md",
    "stack": ACCEPTANCE / "clj1-stack-version-audit-2026-12-24.md",
    "replay": ACCEPTANCE / "replay-v2-compatibility-matrix-2026-12-24.md",
    "gui": ACCEPTANCE / "gui-preview-policy-decision-brief-2026-12-24.md",
    "trust": ACCEPTANCE / "production-trust-root-operations.md",
}

P08_JSON = ACCEPTANCE / "p0-8-residual-register.json"
P08_MD = ACCEPTANCE / "p0-8-residual-register.md"
# Frozen hashes of the authoritative P0-8 register at the Wave B-2 baseline
# (same bytes as origin/main dd6bc071). This wave must not modify the register.
P08_JSON_SHA256 = "29110a58455f569efcec85fe0049612b20402b432c60d0a7d46d3aadcbdca9b7"
P08_MD_SHA256 = "ae913cbf503661a4aab5eb7c2006435fd7e41f7500b7e6d804850e15d5cb1cea"

LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
FORBIDDEN_CLAIM_TOKENS = ("PASS", "ACCEPTED", "trusted")
NEGATION_RE = re.compile(
    r"(?i)\b(?:not|no|never|without|pending|non-claims?|does not|do not|cannot|none|neither)\b"
)

REQUIRED_TOKENS = {
    "snapshot": (
        "1943914c",
        "PENDING M1",
        "does not modify #448",
        "M1 exact-head review",
        "6497344569",
        "39f4da49",
        "DEFERRED / NOT ACTIVATED",
        "8062697815",
        "Input-change hash matrix",
        "Python",
        "Host environment",
        "Target OS / arch / ABI",
        "Compiler / linker / assembler toolchain",
        "Critical dependencies / lockfile",
        "Canonical serializer",
        "Schema bundle",
        "Compiler / rules / manifest identity",
        "Secret / path hygiene",
        "historical V1/V2 canonical vectors remain unchanged",
        "old no-snapshot records are historical-only",
        "missing/incomplete snapshot is not bypassed by a test flag",
        "test_only_injection",
        "environment_mismatch",
        "policy_registries.py",
        "ResourceBudgetV1",
        "OraclePrecheckBundleV1",
    ),
    "stack": (
        "#445",
        "#446",
        "#447",
        "#448",
        "#449",
        "#450",
        "#451",
        "#452",
        "#453",
        "36410187",
        "1943914c",
        "CompilerManifestV1",
        "duplicate/deprecated",
        "V1/V2",
        "trust_context",
        "#414",
        "service_guard",
        "OraclePrecheckBundleV1",
        "not Guest proof",
        "historical frozen",
        "new authoritative",
        "test-only",
        "deprecated",
        "not-reviewed",
        "Proposed rebuild order only",
        "no code changes",
        "6497344569",
        "39f4da49",
        "T1 implementation PENDING",
        "DEFERRED / NOT ACTIVATED",
    ),
    "replay": (
        "e882d284",
        "matched",
        "not_run",
        "unsupported",
        "invalid",
        "hash_mismatch",
        "missing historical Outcome",
        "EvidenceBundle",
        "Unknown historical Outcome schema",
        "Environment / toolchain mismatch",
        "HermeticReplayFixtureV1",
        "HermeticReplayFixtureV2",
        "V1 to V2 compatibility",
        "Zero read-only invariants",
        "provider_calls",
        "apply_calls",
        "candidate_writes",
        "verifier_calls",
        "outcome_written",
        "evidence_bundle_written",
        "release_envelope_created",
        "DEFERRED / NOT ACTIVATED",
        "8062697815",
        "#473",
        "audit record only",
        "not activation",
        "future reactivation",
        "single-module proposal",
        "exact-head review",
        "e882d284",
        "environment_mismatch",
    ),
    "gui": (
        "be46f552",
        "#462",
        "preview=1",
        "Option A",
        "Option B",
        "M2 recommendation: Option A",
        "M1 decision REQUIRED (PENDING)",
        "M1 decision on preview=1 semantics is PENDING",
        "ece49b62c4eb",
        "#477",
        "6497344569",
        "39f4da49",
        "8062697815",
        "legacy_demo_route_separate",
        "mode=legacy",
        "previewMode",
        "chatPreview",
        "Compatibility and test matrix",
        "No #462 change",
        "62/62",
    ),
    "trust": (
        "Approval -> Provider -> TrustContext -> EvidenceBundle -> ReleaseEnvelope -> Signature -> Verification",
        "Purpose separation",
        "Root trust anchor",
        "intermediate",
        "Operational signing keys",
        "release key",
        "Custodian",
        "Operator / release operator",
        "Reviewer / approver",
        "Auditor",
        "Generate / bootstrap",
        "Rotate",
        "Revoke",
        "Recover",
        "Fail-closed requirements",
        "KMS/HSM and custody criteria",
        "No private keys in Git, CI, logs",
        "no production keys generated",
        "no production Trust Root exists",
        "test-only",
        "6497344569",
        "39f4da49",
        "8062697815",
    ),
}


def _text(name: str) -> str:
    return DOCS[name].read_text(encoding="utf-8")


def test_wave_b2_docs_exist_and_links_resolve() -> None:
    for name, path in DOCS.items():
        assert path.is_file(), name
        text = path.read_text(encoding="utf-8")
        assert len(text) > 4000, (name, len(text))
        assert "p0-8-residual-register.md" in text, name
        local_links = []
        for match in LINK_RE.finditer(text):
            target = match.group(1).strip()
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target = target.split("#", 1)[0]
            local_links.append(target)
            resolved = (path.parent / target).resolve()
            assert resolved.is_file(), (name, target, resolved)
        assert local_links, name


def test_wave_b2_docs_have_required_sections_and_content() -> None:
    for name, tokens in REQUIRED_TOKENS.items():
        text = _text(name)
        for token in tokens:
            assert token in text, (name, token)
        assert "non-claims" in text.lower(), name
        if name == "replay":
            assert "DEFERRED / NOT ACTIVATED" in text, name
        else:
            assert "PENDING" in text, name


def test_wave_b2_docs_make_no_positive_acceptance_or_trust_claims() -> None:
    for name in DOCS:
        text = _text(name)
        for forbidden in (
            "| PASS |",
            "| ACCEPTED |",
            "| APPROVED |",
            "| VERIFIED |",
            "| RELEASED |",
        ):
            assert forbidden not in text, (name, forbidden)
        for lineno, line in enumerate(text.splitlines(), start=1):
            for token in FORBIDDEN_CLAIM_TOKENS:
                if token in line:
                    assert NEGATION_RE.search(line), (
                        name,
                        lineno,
                        token,
                        line[:160],
                    )
        assert any(
            phrase in text.lower()
            for phrase in (
                "not an approval",
                "not a review verdict",
                "does not approve",
                "not an authorization",
            )
        ), name


def test_p0_8_register_is_untouched_by_wave_b2() -> None:
    json_bytes = P08_JSON.read_bytes()
    md_bytes = P08_MD.read_bytes()
    assert hashlib.sha256(json_bytes).hexdigest() == P08_JSON_SHA256
    assert hashlib.sha256(md_bytes).hexdigest() == P08_MD_SHA256
    md_text = md_bytes.decode("utf-8")
    assert "denominator=36; PASS=18; PARTIAL=9; REPRODUCED=4; NOT_RUN=5" in md_text
    assert "m1_acceptance: PENDING" in md_text
    # The register's own validator/test suite remains the authority; this wave
    # only links it and never rewrites counts or statuses.
    assert (ROOT / "scripts" / "validate_p0_8_residual_register.py").is_file()
    assert (ROOT / "tests" / "test_p0_8_residual_register.py").is_file()
