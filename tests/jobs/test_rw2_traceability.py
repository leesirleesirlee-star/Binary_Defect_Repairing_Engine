"""R-W2 Wave 2A traceability and static authority audit tests (non-production)."""

from __future__ import annotations

import ast
import inspect
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs/jobs"
MODEL = ROOT / "pipeline/jobs/rw2_claim_model.py"
NEW_DOCS = (
    "RW2_REQUIREMENTS_TRACEABILITY.md",
    "RW2_RACE_TIMELINE_MATRIX.md",
    "RW2_IMPLEMENTATION_TASK_BOOK.md",
    "RW2_AUTH04_ADVERSARIAL_AUDIT.md",
    "RW2_M1_REVIEW_PACK_2026-12-24.md",
)
EXISTING_RW2_DOCS = (
    "RW2_DECISION_STATUS_2026-12-24.md",
    "RW2_M1_D1_D7_DECISION_PACK.md",
    "RW2_DURABLE_CLAIM_APPLY_BOUNDARY.md",
    "RW2_EXECUTION_ENTRY_INVENTORY.md",
    "RW2_BYPASS_TEST_PLAN.md",
    "RW2_STATE_INVARIANTS.md",
    "README.md",
)
HEAD_414 = "3ff821bf947681d38a293ec75204ca68c63523ef"
BASE_MAIN = "3e85fa1cfa2fe66bc23f20d4cb55596f084f5bb7"


def _doc(name: str) -> str:
    return (DOCS / name).read_text(encoding="utf-8")


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    result: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            result.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            result.add(node.module)
            result.update(node.module + "." + alias.name for alias in node.names)
    return result


def _function_names(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _markdown_links(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    return [
        match.group(1).strip()
        for match in re.finditer(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)", text)
        if not match.group(1).strip().startswith(("http://", "https://", "mailto:", "#"))
    ]


def test_rw2_traceability_docs_cover_requirements_questions_and_gates() -> None:
    trace = _doc("RW2_REQUIREMENTS_TRACEABILITY.md")
    race = _doc("RW2_RACE_TIMELINE_MATRIX.md")
    book = _doc("RW2_IMPLEMENTATION_TASK_BOOK.md")
    audit = _doc("RW2_AUTH04_ADVERSARIAL_AUDIT.md")
    pack = _doc("RW2_M1_REVIEW_PACK_2026-12-24.md")

    for requirement in ("R-W2-01", "R-W2-02", "R-W2-03"):
        assert requirement in trace
        assert requirement in pack
    assert "R-W2-03" in audit and "candidate" in audit.lower()
    assert "R-W2-03" in book and "candidate" in book.lower()
    assert re.search(r"R-W2-03.{0,250}candidate", trace, re.S) or re.search(
        r"candidate.{0,250}R-W2-03", trace, re.S
    )
    assert "pending m1 naming" in trace.lower()

    for number in range(1, 11):
        assert f"Q{number}" in trace, f"missing Q{number}"
    assert "10 questions" in trace.lower() or "10 questions" in audit.lower()
    assert "durable claim" in trace.lower()
    assert "service bypass" in trace.lower()

    assert HEAD_414 in trace and BASE_MAIN in trace
    assert "3e85fa1c" in trace and "3ff821bf" in trace
    assert "does not contain #414" in trace.lower()
    assert "main" in trace.lower() and "#414" in trace
    assert "3e85fa1c" in audit and "3ff821bf" in audit
    guard_absent_now = not (ROOT / "pipeline/jobs/service_guard.py").exists()
    if guard_absent_now:
        assert "unguarded" in trace.lower()
        assert "open on main" in trace.lower()
        assert "unguarded" in audit.lower()
    else:
        assert "execute_guarded_s1_job" in trace
        assert "does not contain #414" not in trace

    for pair in (
        ("READY", "PREPARED"),
        ("OUTCOME_RECORDED", "COMMITTED"),
        ("OUTCOME_UNKNOWN", "OUTCOME_UNKNOWN"),
        ("QUARANTINED", "QUARANTINED"),
        ("TERMINAL", "TERMINAL"),
    ):
        assert pair[0] in trace and pair[1] in trace, pair
    assert "manual" in trace.lower() and "evidence_digest" in trace

    timeline_rows = re.findall(r"^\| T-\d+ \|", race, re.M)
    assert len(timeline_rows) >= 12, len(timeline_rows)
    assert "no exactly-once" in race.lower() or "not exactly-once" in race.lower()

    for task in ("T0", "T1", "T2", "T3", "T4", "T5"):
        assert re.search(r"^## " + task + r" ", book, re.M), task
    for word in ("Files/functions", "Tests", "Commit", "Acceptance", "Rollback", "Blocked by"):
        assert word.lower() in book.lower(), word
    assert "module:gui" in book and "module:repair" in book
    assert "not implemented now" in book.lower()
    assert "Option A" in book and "Option B" in book

    for name in NEW_DOCS:
        if name != "RW2_M1_REVIEW_PACK_2026-12-24.md":
            assert name in pack, name
    assert "D1–D7" in pack or "D1-D7" in pack
    assert "7999667354" in pack
    assert "pending" in pack.lower()
    assert "51591004747" in pack
    assert "does not contain #414" in pack.lower()
    assert "R-W2-03" in pack and "candidate" in pack.lower()


def test_rw2_docs_mark_no_unqualified_fixed_or_exactly_once_claims() -> None:
    for name in NEW_DOCS + EXISTING_RW2_DOCS:
        text = _doc(name)
        assert chr(0xA7) not in text, "unresolved placeholder in " + name
        low = text.lower()
        assert "exactly-once" in low or name in EXISTING_RW2_DOCS
        if name in NEW_DOCS:
            assert re.search(r"(no|not|without)[^\n]{0,120}exactly-once", low), name
        if name in NEW_DOCS:
            for bad in (
                r"R-W2-01\s+(is\s+)?(fixed|closed|accepted)",
                r"R-W2-02\s+(is\s+)?(fixed|closed|accepted)",
                r"R-W2-03\s+(is\s+)?(fixed|accepted|implemented)",
                r"provides\s+exactly-once",
                r"guarantees\s+exactly-once",
                r"P0-09\s+(is\s+)?(complete|closed|accepted)",
            ):
                assert not re.search(bad, text, re.I), (name, bad)
        if name in (
            "RW2_REQUIREMENTS_TRACEABILITY.md",
            "RW2_AUTH04_ADVERSARIAL_AUDIT.md",
            "RW2_M1_REVIEW_PACK_2026-12-24.md",
            "RW2_IMPLEMENTATION_TASK_BOOK.md",
        ):
            assert "pending m1" in low, name


def test_rw2_docs_links_point_to_existing_files() -> None:
    broken: list[tuple[str, str]] = []
    for name in NEW_DOCS + EXISTING_RW2_DOCS:
        path = DOCS / name
        for target in _markdown_links(path):
            resolved = (path.parent / target).resolve()
            if not resolved.exists():
                broken.append((name, target))
    assert broken == []


def test_rw2_reference_model_alignment_and_boundaries() -> None:
    source = MODEL.read_text(encoding="utf-8")
    assert "REFERENCE_MODEL_ONLY = True" in source
    assert "NON-PRODUCTION" in source
    assert "D1-D7 are DECIDED" in source or "D1–D7" in source
    assert "7999667354" in source
    assert "manual_reconcile(" in source
    assert "evidence_digest" in source
    assert "reconcile_evidence_required" in source
    assert "reconcile_evidence_invalid" in source

    model_imports = _imports(MODEL)
    allowed = {"__future__", "hashlib", "json", "dataclasses", "enum", "typing"}
    top_level = {item.split(".")[0] for item in model_imports}
    assert top_level <= allowed, top_level - allowed
    for forbidden in ("s1_engine", "pipeline.repair", "pipeline.verify", "pipeline.guest"):
        assert forbidden not in source

    offenders: list[str] = []
    for base in (ROOT / "pipeline", ROOT / "app", ROOT / "scripts"):
        if not base.exists():
            continue
        for path in base.rglob("*.py"):
            if path == MODEL:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            if "rw2_claim_model" in text or "ClaimCoordinator" in text:
                offenders.append(str(path.relative_to(ROOT)))
    assert offenders == []

    test_text = (ROOT / "tests/jobs/test_rw2_claim_model.py").read_text(encoding="utf-8")
    assert "test_d1_d7_conservative_defaults_pinned" in test_text
    assert "test_manual_reconcile_requires_valid_evidence_digest" in test_text
    assert "authorize_at_claim is True" in test_text
    assert "authorize_before_intent is True" in test_text
    assert 'intent_recovery == "quarantine"' in test_text


def test_static_authority_audit_apps_and_entry_points() -> None:
    app_files = {
        "app/tasks.py": {"approve", "_write", "begin_start"},
        "app/workspaces.py": {"_revoke_approval", "invalidate_for_integrity", "approve"},
        "app/api.py": {"approve_task", "start_task"},
    }
    for rel, required in app_files.items():
        path = ROOT / rel
        source = path.read_text(encoding="utf-8")
        assert required <= _function_names(path), (rel, required - _function_names(path))
        imports = _imports(path)
        assert not any(
            item.endswith("service_guard_store") or "register_approval" in item
            for item in imports
        ), (rel, imports)
        assert "service_guard_store" not in source
        assert "SQLiteClaimStore" not in source
        assert "register_approval" not in source
    assert 'task["approval"]' in (ROOT / "app/tasks.py").read_text(encoding="utf-8")
    ws_text = (ROOT / "app/workspaces.py").read_text(encoding="utf-8")
    assert 'fresh["approval"]' in ws_text
    assert "tasks.update" in ws_text
    api_text = (ROOT / "app/api.py").read_text(encoding="utf-8")
    assert "tasks.approve" in api_text and "tasks.begin_start" in api_text

    from pipeline.jobs import s1_service

    signature = inspect.signature(s1_service.execute_s1_job)
    forbidden_params = {
        "approval",
        "approved",
        "trust_context",
        "purpose",
        "revocation_epoch",
        "claim_id",
        "fencing_token",
        "var_root",
        "authorization",
        "owner_id",
    }
    assert not (set(signature.parameters) & forbidden_params)
    assert set(signature.parameters) <= {
        "job",
        "strategy_artifact",
        "root",
        "out_dir",
        "strategy_bytes",
    }

    cli_source = (ROOT / "pipeline/jobs/__main__.py").read_text(encoding="utf-8")
    cli_tree = ast.parse(cli_source)
    exec_fn = next(
        node
        for node in ast.walk(cli_tree)
        if isinstance(node, ast.FunctionDef) and node.name == "_execute_s1"
    )
    calls = [
        node.func.attr
        for node in ast.walk(exec_fn)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    ]
    assert "execute_s1_job" in calls, calls
    assert "execute_guarded_s1_job" not in calls
    exec_source = ast.get_source_segment(cli_source, exec_fn) or ""
    assert "service_guard" not in exec_source

    s1_source = (ROOT / "pipeline/jobs/s1_service.py").read_text(encoding="utf-8")
    guard_present = (ROOT / "pipeline/jobs/service_guard.py").exists()
    guarded_delegation = "execute_guarded_s1_job" in s1_source
    trace = _doc("RW2_REQUIREMENTS_TRACEABILITY.md")
    if "_execute_s1_core" in s1_source:
        assert "Test-only/private" in s1_source or "test-only" in s1_source.lower()
        for base in (ROOT / "pipeline", ROOT / "app", ROOT / "scripts"):
            if not base.exists():
                continue
            for path in base.rglob("*.py"):
                if path.name == "s1_service.py":
                    continue
                assert "_execute_s1_core" not in path.read_text(encoding="utf-8", errors="ignore")
    else:
        assert not guard_present and not guarded_delegation
        assert "_execute_s1_core" in trace
        assert "private/test-only" in trace.lower()

    assert guard_present and guarded_delegation, "current main should contain merged #414 guard"
    assert "execute_guarded_s1_job" in trace
    assert "1053" in trace and "1071" in trace and "1020" in trace and "172" in trace
    assert "1cc21396" in trace and "merged" in trace.lower()
    assert "R-W2-01/R-W2-02 are merged/implemented on main" in trace
    assert HEAD_414 in trace and BASE_MAIN in trace
    assert "pre-merge" in trace.lower()


def test_rw2_post_merge_m1_decision_facts() -> None:
    text = "\n".join(_doc(name) for name in NEW_DOCS + EXISTING_RW2_DOCS)
    low = text.lower()
    for token in (
        "6497344569",
        "D-03-EX-04",
        "#459",
        "1cc213962aca476d564005610f1220860f630579",
        "2026-12-24T14:17:47Z",
        "3ff821bf",
        "51601152266",
        "8035812683",
        "open issues 27",
    ):
        assert token in text, token
    for token in (
        "Option A strict",
        "temporary current non-production compatibility mode",
        "source=legacy_bootstrap",
        "explicit audited registration",
        "module:gui",
        "mandatory before P0-09 acceptance/closure",
        "M1-required residual",
        "audit-proposed candidate",
        "does not close P0-09",
        "#461 must rebase",
        "AUTH-04-B",
        "R-W2-01/R-W2-02 are merged/implemented on main",
    ):
        assert token.lower() in low, token
    trace = _doc("RW2_REQUIREMENTS_TRACEABILITY.md")
    assert "R-W2-03" in trace
    assert "audit-proposed candidate" in trace.lower()
    assert "M1-required residual" in trace
    book = _doc("RW2_IMPLEMENTATION_TASK_BOOK.md")
    assert "T1 is REQUIRED before P0-09 acceptance/production" in book
    assert "T2 is MANDATORY before P0-09 acceptance/closure" in book
    assert "T4 post-merge revalidation is executed" in book
    assert "T3/T5 remain conditional" in book
