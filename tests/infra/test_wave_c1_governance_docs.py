"""Validation tests for Wave C1 / G0 two-person execution governance docs (docs-only).

These tests are read-only: they inspect the committed markdown/JSON governance
artifacts and the current governance baseline files; they never execute the
fixture, a candidate or model code and never mutate repository state.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GOVERNANCE = ROOT / "docs" / "governance"
PROPOSAL = GOVERNANCE / "whole-project-two-person-execution-delegation-proposal.md"
MATRIX = GOVERNANCE / "module-delegation-matrix-2026-12-24.md"
CHECKLIST = GOVERNANCE / "d03-closeout-checklist.md"
LEGACY = GOVERNANCE / "legacy-pr-disposition-proposal.md"
REVIEW = ROOT / "docs" / "acceptance" / "current-head-review-packet-2026-12-24.md"
GOVERNANCE_DOCS = (PROPOSAL, MATRIX, CHECKLIST, LEGACY, REVIEW)

BASE_MAIN = "3e85fa1cfa2fe66bc23f20d4cb55596f084f5bb7"
EXPECTED_MODULE_IDS = (
    "contract",
    "infra",
    "fixture",
    "guest",
    "verify",
    "analysis",
    "ai",
    "audit",
    "repair",
    "gui",
    "jobs",
    "evolve",
)
EXPECTED_OWNERS = {
    "contract": "@huajinyao",
    "infra": "@huajinyao",
    "fixture": "@leesirleesirlee-star",
    "guest": "@leesirleesirlee-star",
    "verify": "@leesirleesirlee-star",
    "analysis": "@hxw64",
    "ai": "@hxw64",
    "audit": "@hxw64",
    "repair": "@huajinyao",
    "gui": "@huajinyao",
    "jobs": "@huajinyao",
    "evolve": "@huajinyao",
}
M1_OWNED = {"fixture", "guest", "verify"}
M4_OWNED = {"analysis", "ai", "audit"}
M2_OWNED = set(EXPECTED_MODULE_IDS) - M1_OWNED - M4_OWNED
APPROVAL_POOL = (
    "@leesirleesirlee-star",
    "@chenfanaichifan",
    "@hxw64",
    "@lyz200807",
)
CURRENT_HEADS = {
    414: "1106b39b",
    448: "1943914c",
    454: "1dc7b37c",
    461: "751e4031",
    463: "68393b5b",
    417: "175ec344",
    465: "7f96766b",
    464: "931e1ddc",
    342: "326abff2",
}
LEGACY_ITEMS = (416, 420, 395, 396, 373, 405, 348, 411, 459, 438)
# SHA-256 of the governance baseline files at base main 3e85fa1c. These
# files must not change in this docs-only G0 PR. The same values are checked
# against origin/main when the ref is available (shallow CI may omit it).
BASELINE_SHA256 = {
    "modules.json": "d878814a57b5fa6bf47c6f4750e216891f10a1a1558d278f284b48e04f4520d4",
    ".github/CODEOWNERS": "3ce48c6ecf71caa9fe6339f4d17df14025dfa69bf1b816b82deb44ee12a54780",
    "docs/adr/ADR-0018-review-policy-clarification.md": (
        "cfada3720859183507c6aeb24ce033adc2cbf4ad594483a4b92891d66a39c82b"
    ),
    "AGENTS.md": "282668db2b2b041fa8489ef0b13722729883188a3342cc6a2be02a64d9fa4610",
    "CONTRIBUTING.md": "949fdb2f112e5e861d7349c1c58a588e4a2a1f1bd3d2a259e9ee09b0201769c3",
    ".github/workflows/build-fixture.yml": (
        "1e90364dbc316ab112619c703f590fa2e8249f9c223aaf857fad0e7e9c25930c"
    ),
    ".github/workflows/ci.yml": (
        "4eea8737ac90bc5492a66aed42b22be39d7d2db019c518f90dc4f66978b16699"
    ),
    ".github/workflows/cloud-acceptance.yml": (
        "ea8bf1b8b757ba61dc894a90822a4774ed49de0423f497a15dd57ceaab1225b7"
    ),
    ".github/workflows/guest-evidence.yml": (
        "e5917a778227024b8c6d7a55c38764c6f7005a53d3762797ef5e5a2654d20a75"
    ),
}
WORKFLOW_FILES = (
    "build-fixture.yml",
    "ci.yml",
    "cloud-acceptance.yml",
    "guest-evidence.yml",
)


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _git(args: list[str]) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(
            ["git", "-C", str(ROOT), *args],
            capture_output=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _matrix_rows(text: str, module_ids: list[str]) -> dict[str, list[str]]:
    rows: dict[str, list[str]] = {}
    for line in text.splitlines():
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) != 6:
            continue
        module = cells[0].strip("` ")
        if module in module_ids:
            rows[module] = cells
    return rows


def test_governance_docs_exist_and_are_substantive() -> None:
    for path in GOVERNANCE_DOCS:
        assert path.is_file(), path
        assert len(_text(path)) > 2000, path
    assert PROPOSAL in GOVERNANCE_DOCS
    assert MATRIX in GOVERNANCE_DOCS
    assert CHECKLIST in GOVERNANCE_DOCS
    assert LEGACY in GOVERNANCE_DOCS
    assert REVIEW in GOVERNANCE_DOCS
    for path in GOVERNANCE_DOCS:
        assert "73 open PRs" in _text(path), path
    assert "73 open PRs (audit baseline 72 + this PR #466)" in _text(PROPOSAL)


def test_proposal_roles_and_distinctions() -> None:
    text = _text(PROPOSAL)
    required = (
        "M2 (@huajinyao)",
        "sole engineering implementer",
        "all 12 modules",
        "sole project-designated independent reviewer, approver and merger authorizer",
        "M1 (@leesirleesirlee-star)",
        "owner_of_record",
        "implementation_delegate",
        "approval_owner",
        "formal approval pool remains M1/M3/M4/M5",
        "M1 exact-head APPROVED",
        "does NOT create authorization",
        "written decision",
        "effective date",
        "revocation",
        "M1 must not approve based only on CI",
        "old head",
        "COMMENTED",
        "positive design feedback",
        "M1 must not approve M1-authored work",
        "M2 must not self-approve",
    )
    missing = [item for item in required if item not in text]
    assert not missing, missing
    assert "G0 is NOT EFFECTIVE" in text
    assert BASE_MAIN in text
    assert "#460" in text and "#354 remains OPEN" in text
    assert "#414" in text and "1106b39b" in text
    assert "AUTH-04 SQLite authority rework" in text
    assert "6492448066" in text and "CHANGES_REQUESTED" in text
    assert "ee74c2f6" in text and "REQUEST_CHANGES" in text
    assert "51582843848" in text and "0 formal reviews at new head" in text
    assert "17/17 passed" in text and "8032289415" in text
    assert "#354 remains OPEN pending M1 acceptance" in text


def test_proposal_independent_verification_controls() -> None:
    text = _text(PROPOSAL)
    required = (
        "original binary and the frozen contract",
        "No AI StrategyArtifact as truth",
        "manifest is a claim, not authority",
        "No Repair import",
        "Verify must not import Repair internals",
        "Repair must not import",
        "Repair cannot read hidden Case/Verifier",
        "M1 adversarial review of Verify",
        "Frozen expectation changes are separately approved",
        "One person writing both modules is NOT two-person independent implementation",
        "not two-person independent implementation",
        "separate single-module PR(s)",
        "M1 exact-head APPROVED",
    )
    missing = [item for item in required if item not in text]
    assert not missing, missing


def test_proposal_one_pr_one_module_and_d03_boundaries() -> None:
    proposal = _text(PROPOSAL)
    matrix = _text(MATRIX)
    checklist = _text(CHECKLIST)
    required_proposal = (
        "One PR, one module",
        "module:integration",
        "not a 13th owner module",
        "D-03",
        "ACTIVE",
        "P0-only",
        "earlier of M4's return or **2026-12-31 23:59:59 SGT**",
        "no P1/P2",
        "does not cover M4's `analysis`/`ai`/`audit`",
        "D-03-EX",
        "does not change module owners of record",
        "proposals only",
        "No PR or issue is closed",
    )
    missing = [item for item in required_proposal if item not in proposal]
    assert not missing, missing
    assert "not a 13th owner module" in matrix
    assert "module:integration" in matrix
    assert "12 owner modules" in matrix
    assert "D-03" in checklist
    assert "P0-only" in checklist
    assert "does not cover M4's `analysis`/`ai`/`audit`" in checklist


def test_matrix_matches_main_modules_json() -> None:
    registry = json.loads(_text(ROOT / "modules.json"))
    modules = registry["modules"]
    module_ids = [module["id"] for module in modules]
    assert tuple(module_ids) == EXPECTED_MODULE_IDS
    assert len(module_ids) == 12
    owners = {module["id"]: module["owner"] for module in modules}
    assert owners == EXPECTED_OWNERS
    assert owners["fixture"] == "@leesirleesirlee-star"
    assert owners["analysis"] == "@hxw64"
    assert owners["repair"] == "@huajinyao"

    matrix_text = _text(MATRIX)
    assert "73 open PRs" in matrix_text
    assert "17/17 passed" in matrix_text and "8032289415" in matrix_text
    assert "#354 remains OPEN pending M1 acceptance" in matrix_text
    rows = _matrix_rows(matrix_text, module_ids)
    assert set(rows) == set(module_ids), set(module_ids) - set(rows)
    assert len(rows) == 12
    for module in EXPECTED_MODULE_IDS:
        cells = rows[module]
        assert owners[module] in cells[1], (module, cells[1])
        assert "M2" in cells[2] and "@huajinyao" in cells[2], (module, cells[2])
        assert "M1" in cells[3] and "@leesirleesirlee-star" in cells[3], (module, cells[3])
        assert all(seat in cells[4] for seat in ("M1", "M3", "M4", "M5")), (module, cells[4])
        assert "D-03" in cells[5] and "P0" in cells[5], (module, cells[5])
        assert "P1" in cells[5] and "P2" in cells[5], (module, cells[5])
        if module in M4_OWNED:
            assert "not covered" in cells[5].lower(), (module, cells[5])
        if module in M1_OWNED:
            assert "temporary" in cells[5].lower(), (module, cells[5])
        if module in M2_OWNED:
            assert "P0-only" in cells[5], (module, cells[5])


def test_formal_pool_and_module_integration_tag() -> None:
    registry = json.loads(_text(ROOT / "modules.json"))
    module_ids = [module["id"] for module in registry["modules"]]
    assert registry["integration_label"] == "module:integration"
    assert "integration" not in module_ids
    assert "approval pool" in registry["description"]
    assert "M2 is not a code owner" in registry["description"]
    for handle in APPROVAL_POOL:
        assert handle in registry["description"]

    codeowners = _text(ROOT / ".github" / "CODEOWNERS")
    wildcard = [
        line.split()
        for line in codeowners.splitlines()
        if line.startswith("*")
    ]
    assert wildcard, "CODEOWNERS wildcard missing"
    assert all(handle in wildcard[0] for handle in APPROVAL_POOL), wildcard[0]
    assert "@huajinyao" not in wildcard[0]

    matrix = _text(MATRIX)
    assert "M1/M3/M4/M5" in matrix
    assert "approval pool" in matrix.lower()
    assert "M2 is not a code owner" in matrix or "M2 is not a code owner/approval_owner" in matrix
    assert "module:integration" in matrix
    assert "not a 13th owner module" in matrix
    assert "M2 (@huajinyao)" in matrix and "M1 (@leesirleesirlee-star)" in matrix


def test_d03_p0_only_expiry_and_checklist_sections() -> None:
    checklist = _text(CHECKLIST)
    proposal = _text(PROPOSAL)
    for heading in (
        "## 1. D-03 source and current status",
        "## 2. D-03 PR list/status",
        "## 3. D-03-EX gaps",
        "## 4. Boundary check (P1/P2 or M4 modules)",
        "## 5. Expiry rules",
        "## 6. Successor items",
    ):
        assert heading in checklist, heading
    required = (
        "D-03-EX-02",
        "D-03-EX-03",
        "#419",
        "#423",
        "#460",
        "3e85fa1c",
        "#354 remains OPEN",
        "AUTH-04",
        "AUTH-04 SQLite authority rework",
        "CHANGES_REQUESTED",
        "REQUEST_CHANGES",
        "6492448066",
        "1106b39b",
        "ee74c2f6",
        "A414-01",
        "D-03-EX",
        "P0-only",
        "no P1/P2",
        "P1/P2 are not covered by D-03",
        "does not cover M4's `analysis`/`ai`/`audit`",
        "2026-12-31 23:59:59 SGT",
        "earlier of M4's return or",
        "#459",
        "NOT EFFECTIVE",
        "51582843848",
        "17/17 passed",
        "8032289415",
        "All nine current-head PRs have exact-head CI",
        "#354 remains OPEN pending M1 acceptance",
    )
    missing = [item for item in required if item not in checklist]
    assert not missing, missing
    assert "Eight of the nine" not in checklist
    assert "pending/update when known" not in checklist
    for token in ("P0-only", "earlier of M4's return", "2026-12-31 23:59:59 SGT"):
        assert token in proposal, token
    assert "no P1/P2" in proposal
    assert "does not cover M4's `analysis`/`ai`/`audit`" in proposal


def test_legacy_pr_disposition_is_proposal_only() -> None:
    text = _text(LEGACY)
    assert "read-only" in text
    assert "No PR or issue is closed" in text
    assert "No close is executed here" in text
    assert "No fake APPROVED/ACCEPTED/PASS/Release statement is made by this document." in text
    for item in LEGACY_ITEMS:
        assert f"| #{item} |" in text, item
    assert not re.search(
        r"(?i)\bclosed\s+#(?:416|420|395|396|373|405|348|411|459|438)\b", text
    )
    assert not re.search(
        r"(?i)#(?:416|420|395|396|373|405|348|411|459|438)\b[^.\n]{0,40}"
        r"\b(?:is|was|has been)\s+closed\b",
        text,
    )
    assert "G0 is **NOT EFFECTIVE**" in text
    assert "73 open PRs" in text
    assert "#460" in text and "3e85fa1c" in text and "#354" in text and "OPEN" in text
    assert "17/17 passed" in text and "8032289415" in text
    assert "OPEN pending M1 acceptance" in text
    assert "#414" in text and "1106b39b" in text and "6492448066" in text
    assert "51582843848" in text


def test_review_packet_current_heads_and_460_row() -> None:
    text = _text(REVIEW)
    assert BASE_MAIN in text
    assert "73 open PRs" in text
    assert "28 open non-PR Issues" in text
    assert "success does not replace M1 exact-head approval" in text
    assert "Current-head formal approvals in the nine rows: 0" in text
    assert "#460 is **NOT** one of the 9" in text
    assert "recorded on all nine current heads" in text
    assert "pending/update when known" not in text
    assert "pending / update when known" not in text
    assert "eight current heads" not in text
    rows: dict[int, str] = {}
    for line in text.splitlines():
        match = re.match(r"\| #(\d+) \|", line)
        if match:
            rows[int(match.group(1))] = line
    assert set(CURRENT_HEADS) <= set(rows)
    assert set(rows) == set(CURRENT_HEADS) | {460}
    for number, head in CURRENT_HEADS.items():
        row = rows[number]
        assert head in row, (number, head)
        assert "M1 exact-head APPROVED required" in row, number
    assert "AUTH-04 SQLite authority rework" in rows[414]
    assert "6492448066" in rows[414] and "CHANGES_REQUESTED" in rows[414]
    assert "REQUEST_CHANGES" in rows[414] and "ee74c2f6" in rows[414]
    assert "51582843848" in rows[414]
    assert "success" in rows[414].lower()
    assert "pending" not in rows[414].lower()
    assert "main `3e85fa1c`" in rows[414]
    assert "replacement head pending" not in rows[414]
    assert "DISMISSED" in rows[342]
    assert "3e85fa1c" in rows[460]
    assert "2792705f" in rows[460]
    assert "17/17 passed" in rows[460]
    assert "8032289415" in rows[460]
    assert "#354" in rows[460]
    assert "OPEN" in rows[460]
    assert "pending M1 acceptance" in rows[460]
    assert "#460 is **NOT** one of the 9" in text


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_governance_baseline_files_unchanged_vs_origin_main() -> None:
    for rel, expected in BASELINE_SHA256.items():
        path = ROOT / rel
        assert path.is_file(), rel
        actual = path.read_bytes()
        assert _sha256(actual) == expected, rel + " changed vs base main 3e85fa1c"

    workflows_dir = ROOT / ".github" / "workflows"
    assert sorted(p.name for p in workflows_dir.iterdir() if p.is_file()) == list(
        WORKFLOW_FILES
    )
    baseline_paths = sorted(BASELINE_SHA256)

    origin = _git(["rev-parse", "--verify", "--quiet", "origin/main"])
    if origin is None or origin.returncode != 0:
        # Shallow CI clones may not carry origin/main; the base-commit hashes
        # above still pin the unchanged baseline.
        return
    for rel in baseline_paths:
        shown = _git(["show", f"origin/main:{rel}"])
        assert shown is not None and shown.returncode == 0, rel
        assert shown.stdout == (ROOT / rel).read_bytes(), rel + " differs from origin/main"
    diff = _git(["diff", "--name-only", "origin/main...HEAD", "--", *baseline_paths])
    assert diff is not None and diff.returncode == 0, "git diff failed"
    assert diff.stdout.strip() == b"", diff.stdout.decode("utf-8", "replace")
    tree = _git(["ls-tree", "-r", "--name-only", "origin/main", "--", ".github/workflows"])
    if tree is not None and tree.returncode == 0:
        assert sorted(tree.stdout.decode("utf-8").split()) == [
            ".github/workflows/" + name for name in WORKFLOW_FILES
        ]


def test_g0_not_effective_and_no_fake_claims() -> None:
    for path in GOVERNANCE_DOCS:
        text = _text(path)
        assert "NOT EFFECTIVE" in text, path
        assert (
            "No fake APPROVED/ACCEPTED/PASS/Release statement is made by this document."
            in text
        ), path
    proposal = _text(PROPOSAL)
    assert "G0 is NOT EFFECTIVE" in proposal
    assert "This proposal does NOT create authorization" in proposal
    assert "No fake APPROVED/ACCEPTED/PASS/Release statement is made by this document." in proposal

    fake_claim_patterns = (
        r"(?i)\bG0\s+(?:is|has been|has become)\s+[*_]*\s*"
        r"(?:effective|approved|accepted|merged|authorized|released)\b",
        r"(?i)\b(?:this|the)\s+(?:G0\s+)?(?:proposal|delegation|review packet|PR)\s+"
        r"(?:is|has been)\s+[*_]*\s*"
        r"(?:approved|accepted|merged|effective|authorized|released)\b",
        r"(?i)\b(?:whole-project|two-person)\s+(?:delegation|execution)\s+"
        r"(?:is|has been)\s+[*_]*\s*(?:approved|effective|authorized|merged)\b",
    )
    for path in GOVERNANCE_DOCS:
        text = _text(path)
        for pattern in fake_claim_patterns:
            match = re.search(pattern, text)
            assert match is None, (path.name, match.group(0) if match else "")

    token = re.compile(r"\b(?:APPROVED|ACCEPTED|PASS|Release)\b")
    allowed_context = re.compile(
        r"(?i)(not|no |never|without|fake|pending|requires?|required|request(?:ed|s)?|"
        r"proposed|only|before|unless|must|cannot|can't|do not|does not|don't|doesn't|"
        r"subject to|changes_requested|dismissed|recorded|merged|m1 approved at|"
        r"exact-head approval|formal approval|approval pool|review row|non-claims|"
        r"contrary|instead of|rather than|separate)"
    )
    offenders: list[tuple[str, int, str]] = []
    for path in GOVERNANCE_DOCS:
        for lineno, line in enumerate(_text(path).splitlines(), 1):
            if token.search(line) and not allowed_context.search(line):
                offenders.append((path.name, lineno, line.strip()))
    assert not offenders, offenders


def test_governance_files_are_in_infra_scope() -> None:
    registry = json.loads(_text(ROOT / "modules.json"))
    infra = next(module for module in registry["modules"] if module["id"] == "infra")
    paths = infra["paths"]
    assert "docs/" in paths
    assert "tests/" in paths
    assert ".github/" in paths
    # The proposed governance docs live under docs/ and the test under tests/;
    # both map to module:infra by the longest-prefix rule.
    for path in (
        "docs/governance/whole-project-two-person-execution-delegation-proposal.md",
        "docs/acceptance/current-head-review-packet-2026-12-24.md",
        "tests/infra/test_wave_c1_governance_docs.py",
    ):
        assert any(path.startswith(prefix) for prefix in paths), path
