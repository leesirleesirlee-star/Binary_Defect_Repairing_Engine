"""Shared helpers for the P0 B6/B7 four-surface audit (#355/#283).

The upload/contract/authoring builders mirror the fixtures in
tests/app/test_unified_workspaces.py so the consolidated audit can exercise the
same real GUI -> persisted -> CLI flow without weakening or re-running the
existing suite.  New helpers render the real workspaces.mjs module in Node and
call only the public Jobs / Strategy Authoring CLIs.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import json
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "schemas" / "examples"
SITE_VADDR = 0x401194
HARNESS = Path(__file__).with_name("workspaces_dom_harness.mjs")
UI_MODULE = ROOT / "app" / "static" / "ui" / "workspaces" / "workspaces.mjs"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)
    return module


ELF_BUILDER = load_module("p0_audit_elf_builder", ROOT / "tests" / "repair" / "elf_builder.py")
AUTHORING_FIXTURES = load_module(
    "p0_audit_authoring_fixtures",
    ROOT / "tests" / "ai" / "_strategy_authoring_fixtures.py",
)
RUN_TASK = load_module("p0_audit_run_task_readonly", ROOT / "scripts" / "run_task.py")


# ---------------------------------------------------------------------------
# Builders copied from tests/app/test_unified_workspaces.py
# ---------------------------------------------------------------------------


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def minimal_elf(*, etype: int = 2, machine: int = 62) -> bytes:
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    ehdr = struct.pack("<HHIQQQIHHHHHH", etype, machine, 1, 0x401000, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 120, 120, 0x1000)
    return ident + ehdr + phdr


def case(case_id: str, kind: str, argv: list[str]) -> dict:
    return {
        "case_id": case_id,
        "kind": kind,
        "input": {"argv": argv, "env": {}},
        "expectation": {"exit_code": 0},
    }


def normalized_cases(cases: list[dict]) -> list[dict]:
    return [
        {
            "case_id": item["case_id"],
            "kind": item["kind"],
            "input": {
                "argv": list(item["input"]["argv"]),
                "stdin_artifact_ref": None,
                "stdin_sha256": None,
                "env": dict(item["input"].get("env") or {}),
            },
            "expectation": {"exit_code": item["expectation"]["exit_code"]},
        }
        for item in cases
    ]


def case_files(cases: list[dict]) -> list[dict]:
    return [
        {"name": f"{item['case_id']}.json", "content_base64": b64(json.dumps(item).encode())}
        for item in cases
    ]


def synthetic_binary() -> bytes:
    image = bytearray(ELF_BUILDER.synthetic_elf_bytes())
    offset = 0x1000 + (SITE_VADDR - 0x401000)
    image[offset : offset + 5] = bytes.fromhex("488b009090")
    return bytes(image)


def repair_contract(binary: bytes, cases: list[dict]) -> dict:
    from pipeline.jobs import canonical

    return {
        "schema_version": "RepairContractV1",
        "contract_id": "rc_0123456789abcdef",
        "defect_class": "null-pointer-dereference",
        "binary_sha256": hashlib.sha256(binary).hexdigest(),
        "case_set_sha256": canonical.case_set_sha(normalized_cases(cases)),
        "allowed_edits": {
            "mode": "bounded_patch",
            "edit_names": ["patch_site", "stub_code"],
            "min_edits": 2,
            "max_edits": 2,
        },
        "repair_policy": {
            "stub": {"arch": "x86-64", "max_bytes": 128, "relocation": "rip_relative"},
            "injection": {"target": "existing_executable_segment_tail", "max_bytes": 256},
            "segment_permissions": {
                "forbid_wx": True,
                "forbid_new_segments": True,
                "forbid_new_imports": True,
                "forbid_text_relocation": True,
            },
        },
        "stated_criteria": {
            "valid_behavior": "valid path exits 0",
            "invalid_behavior": "invalid path exits 0 without crashing",
            "expected_valid_exit_code": 0,
            "expected_invalid_exit_code": 0,
            "expected_invalid_stderr": "NULL-CHECK: skipped\n",
        },
        "site_binding": {
            "address": hex(SITE_VADDR),
            "instruction_hex": "488b00",
            "target": "memory_load",
            "function": "main",
            "source": "analysis_fact",
            "evidence": ["synthetic test ELF site"],
            "operand_map": {"destination": "rax"},
        },
        "criteria_source": {
            "kind": "documented_process",
            "reference": "unified workspace test contract",
        },
    }


def general_payload(
    *,
    binary: bytes | None = None,
    contract_doc: dict | None = None,
    contract: dict | None = None,
    cases: list[dict] | None = None,
    name: str = "synthetic.elf",
) -> dict:
    binary = binary if binary is not None else synthetic_binary()
    cases = (
        cases
        if cases is not None
        else [
            case("case-valid", "valid_regression", ["guard", "safe"]),
            case("case-invalid", "invalid_poc", ["guard", "null"]),
        ]
    )
    contract_doc = contract_doc if contract_doc is not None else repair_contract(binary, cases)
    payload = {
        "binary_name": name,
        "binary_base64": b64(binary),
        "case_files": case_files(cases),
        "repair_backend": "s1",
        "execution_backend": "github-linux",
    }
    if contract is not False:
        document = contract if contract is not None else contract_doc
        payload["contract_name"] = "contract.json"
        payload["contract_base64"] = b64(json.dumps(document, indent=2).encode())
    return payload


def authoring_request(job: dict) -> dict:
    from pipeline.ai import analysis_facts_digest

    contract = json.loads((ROOT / job["contract"]["artifact_ref"]).read_text(encoding="utf-8"))
    facts = {
        "schema_version": "StrategyAuthoringAnalysisFactsV1",
        "job_id": job["job_id"],
        "job_request_fingerprint": job["provenance"]["request_fingerprint"],
        "binary_sha256": job["binary"]["sha256"],
        "contract_sha256": job["contract"]["sha256"],
        "case_set_sha256": job["cases"]["case_set_sha256"],
        "analyzer_version": job["provenance"]["analyzer_version"],
        "sufficient_evidence": True,
        "binary_facts": {
            "class": job["binary"]["elf"]["class"],
            "endianness": job["binary"]["elf"]["endianness"],
            "machine": job["binary"]["elf"]["machine"],
            "type": job["binary"]["elf"]["type"],
            "os_abi": job["binary"]["elf"]["os_abi"],
            "entry": "0x401000",
            "segments": [{"vaddr": "0x401000", "filesz": 4096, "memsz": 4096, "flags": "R-X"}],
        },
        "finding": {
            "defect_class": contract["defect_class"],
            "cwe": "CWE-476",
            "function": contract["site_binding"]["function"],
            "address": contract["site_binding"]["address"],
            "instruction": "mov rax, qword ptr [rbx]",
            "instruction_hex": contract["site_binding"]["instruction_hex"],
            "confidence": 0.9,
            "status": "confirmed_by_analysis",
            "evidence": ["synthetic site matches frozen contract"],
        },
        "site_window": [
            {
                "address": contract["site_binding"]["address"],
                "bytes": contract["site_binding"]["instruction_hex"],
                "mnemonic": "mov",
                "op_str": "rax, qword ptr [rbx]",
            },
            {"address": hex(SITE_VADDR + 3), "bytes": "90", "mnemonic": "nop", "op_str": ""},
        ],
        "operand_map": dict(contract["site_binding"]["operand_map"]),
    }
    return {
        "schema_version": "StrategyAuthoringRequestV1",
        "job": job,
        "analysis_facts": facts,
        "analysis_facts_sha256": analysis_facts_digest(facts),
        "capability": AUTHORING_FIXTURES.default_capability(),
        "budgets": AUTHORING_FIXTURES.default_budgets(),
        "provider": AUTHORING_FIXTURES.default_provider(),
    }


# ---------------------------------------------------------------------------
# Test doubles and API helpers copied from tests/app/test_unified_workspaces.py
# ---------------------------------------------------------------------------


def install_authoring_double(monkeypatch, *, mutate_result=None):
    from app import workspaces
    from pipeline.ai import strategy_authoring as sa

    def run_author(request_path: Path, result_path: Path):
        request = json.loads(Path(request_path).read_text(encoding="utf-8"))
        result = sa.author_strategy(
            request, root=ROOT, transport=AUTHORING_FIXTURES.make_transport()
        )
        if mutate_result is not None:
            result = mutate_result(result)
        result_path.write_text(json.dumps(result), encoding="utf-8")
        code = 0 if result.get("status") == "authored" else 3
        return subprocess.CompletedProcess(["author"], code, json.dumps(result), "")

    monkeypatch.setattr(workspaces, "_run_authoring_author", run_author)


def upload(client: TestClient, payload: dict) -> dict:
    response = client.post("/api/tasks/upload", json=payload)
    assert response.status_code == 201, response.text
    return response.json()


def prepare_e2e(client: TestClient, monkeypatch, *, approve: bool = False) -> dict:
    install_authoring_double(monkeypatch)
    body = upload(client, general_payload())
    job_id = body["job_id"]
    job = body["repair_job"]
    request = authoring_request(job)
    saved = client.put(f"/api/workspaces/jobs/{job_id}/authoring-request", json=request)
    assert saved.status_code == 200, saved.text
    authored = client.post(f"/api/workspaces/jobs/{job_id}/authoring", json={})
    assert authored.status_code == 200, authored.text
    data = authored.json()
    assert data["authored"] is True, data
    prepared = {
        "job_id": job_id,
        "job": job,
        "request": request,
        "descriptor": data["strategy_artifact"],
        "digest": data["review_binding_digest"],
        "authoring_result": data["authoring_result"],
    }
    if approve:
        approved = client.post(
            f"/api/workspaces/jobs/{job_id}/approve",
            json={
                "expected_review_binding_digest": prepared["digest"],
                "approver": "human:reviewer-1",
            },
        )
        assert approved.status_code == 200, approved.text
        prepared["approval"] = approved.json()["approval"]
    return prepared


def workspace(client: TestClient, job_id: str) -> dict:
    response = client.get(f"/api/workspaces/jobs/{job_id}")
    assert response.status_code == 200, response.text
    return response.json()


def wait_terminal(client: TestClient, job_id: str, timeout: float = 60.0) -> dict:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = workspace(client, job_id)
        if last["execution"].get("terminal"):
            return last
        time.sleep(0.2)
    raise AssertionError(f"job did not terminate: {last and last['execution']}")


def artifact_dir(job_id: str) -> Path:
    return ROOT / "var" / "artifacts" / job_id


def write_task_artifact(job_id: str, name: str, document: dict) -> Path:
    directory = artifact_dir(job_id)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return path


def sha256_path(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_matching_bundle(document: dict, bindings: dict, job_id: str) -> None:
    from schemas import outcome_semantics as osem

    claim = document.get("claim") if isinstance(document.get("claim"), dict) else {}
    scope = claim.get("verified_scope") if isinstance(claim.get("verified_scope"), dict) else {}
    bundle = json.loads(
        (EXAMPLES / "RepairVerificationEvidenceBundleV1-example.json").read_text(encoding="utf-8")
    )
    bundle["job_id"] = document["job"]["job_id"]
    bundle["intake_mode"] = document["job"]["intake_mode"]
    bundle["request_fingerprint"] = document["job"]["request_fingerprint"]
    bundle["artifact_kind"] = document.get("artifact_kind")
    bundle["verification_label"] = claim.get("verification_label")
    bundle["verified_scope"] = copy.deepcopy(claim.get("verified_scope"))
    for key, value in bindings.items():
        if key in bundle["bindings"]:
            bundle["bindings"][key] = value
    oracle = scope.get("oracle_profile") if isinstance(scope.get("oracle_profile"), dict) else {}
    bundle["bindings"]["oracle_profile_id"] = oracle.get(
        "profile_id", bundle["bindings"].get("oracle_profile_id")
    )
    bundle["bindings"]["oracle_profile_version"] = oracle.get(
        "profile_version", bundle["bindings"].get("oracle_profile_version")
    )
    bundle["bindings"]["verifier_verdict_sha256"] = claim.get("verdict_record_sha256")
    if document.get("artifact_kind") == "binary_repair" and not isinstance(
        bundle["bindings"].get("candidate_sha256"), str
    ):
        bundle["bindings"]["candidate_sha256"] = "0" * 64
    bindings["verification_evidence_bundle_sha256"] = osem.verification_evidence_bundle_sha256(
        bundle
    )
    directory = ROOT / "var" / "artifacts" / job_id
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "verification-evidence-bundle.json").write_text(
        json.dumps(bundle, indent=2) + "\n", encoding="utf-8"
    )


def _write_legacy_s1_source(document: dict, bindings: dict, job_id: str) -> None:
    from schemas import outcome_semantics as osem

    job = document["job"]
    source = {
        "schema_version": "S1ExecutionResultV1",
        "job_id": job["job_id"],
        "intake_mode": job["intake_mode"],
        "input_context_sha256": "1" * 64,
        "bindings": {
            "binary_sha256": bindings["binary_sha256"],
            "case_set_sha256": bindings["case_set_sha256"],
            "contract_sha256": bindings["contract_sha256"],
            "strategy_sha256": bindings["strategy_sha256"],
            "candidate_sha256": bindings["candidate_sha256"],
            "edit_manifest_sha256": bindings["edit_manifest_sha256"],
            "compliance_record_sha256": "2" * 64,
            "behaviour_proof_sha256": bindings["behaviour_proof_sha256"],
        },
        "execution": {
            "backend": "github-linux",
            "status": "completed",
            "started_at": "2026-12-18T00:00:00Z",
        },
        "proofs": {
            "behaviour": {"status": "passed"},
            "compliance": {"status": "passed", "checker": "test-checker"},
        },
        "claim_status": "verified",
        "verdict_reason_codes": ["both_proofs_passed"],
    }
    directory = ROOT / "var" / "artifacts" / job_id
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "s1-execution-result.json").write_text(
        json.dumps(source, sort_keys=True), encoding="utf-8"
    )
    document["mapped_from"] = {
        "source_schema": "S1ExecutionResultV1",
        "source_sha256": osem.domain_sha256_for("S1ExecutionResultV1", source),
        "source_status": "verified",
    }


def ensure_verified_outcome_cas(document: dict, *, current_capability: bool = False) -> dict:
    """Attach real candidate/manifest CAS objects to a verified example outcome.

    The archived schema example uses placeholder hashes (8888.../9999...). The
    GUI now requires Candidate CAS integrity before rendering a verified claim,
    so tests that write the verified example as a persisted task outcome must
    provide real CAS objects and bindings. Substantive claim/scope fields are
    left unchanged.
    """
    if (
        not isinstance(document, dict)
        or document.get("schema_version") != "RepairJobOutcomeV2"
        or document.get("artifact_kind") not in ("binary_repair", "runtime_mitigation")
    ):
        return document
    claim = document.get("claim") if isinstance(document.get("claim"), dict) else {}
    if claim.get("status") != "verified":
        return document
    bindings = document.get("bindings")
    if not isinstance(bindings, dict):
        return document
    job_id = str((document.get("job") or {}).get("job_id") or "fixture")
    cas_dir = ROOT / "var" / "artifacts" / "sha256"
    cas_dir.mkdir(parents=True, exist_ok=True)
    if document.get("artifact_kind") == "runtime_mitigation":
        mitigation = ("mitigation-fixture:" + job_id).encode()
        mitigation_sha = hashlib.sha256(mitigation).hexdigest()
        path = cas_dir / mitigation_sha
        if not path.is_file():
            path.write_bytes(mitigation)
        bindings["mitigation_artifact_sha256"] = mitigation_sha
        scope = claim.get("verified_scope") if isinstance(claim.get("verified_scope"), dict) else {}
        cap_sha = hashlib.sha256(("capability-fixture:" + job_id).encode()).hexdigest()
        scope["capability_profile"] = {
            "capability_id": "cap-test-legacy",
            "version": "1",
            "sha256": cap_sha,
        }
        bindings["capability_profile_sha256"] = cap_sha
        _write_matching_bundle(document, bindings, job_id)
        return document
    candidate = ("candidate-fixture:" + job_id).encode()
    candidate_sha = hashlib.sha256(candidate).hexdigest()
    manifest = json.loads(
        (
            ROOT
            / "benchmark/protocol/smoke/manifest/cases/heap-overflow-01"
            / "artifacts"
            / "edit-manifest.json"
        ).read_text(encoding="utf-8")
    )
    manifest["preview"]["candidate_sha256_if_applied"] = candidate_sha
    manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
    for digest, data in ((candidate_sha, candidate), (manifest_sha, manifest_bytes)):
        path = cas_dir / digest
        if not path.is_file():
            path.write_bytes(data)
    bindings["candidate_sha256"] = candidate_sha
    bindings["edit_manifest_sha256"] = manifest_sha
    if current_capability:
        scope = claim.get("verified_scope") if isinstance(claim.get("verified_scope"), dict) else {}
        cap_sha = hashlib.sha256(("capability-fixture:" + job_id).encode()).hexdigest()
        scope["capability_profile"] = {
            "capability_id": "cap-test",
            "version": "1",
            "sha256": cap_sha,
        }
        bindings["capability_profile_sha256"] = cap_sha
    if document.get("mapped_from") is not None:
        _write_legacy_s1_source(document, bindings, job_id)
    _write_matching_bundle(document, bindings, job_id)
    return document


def _persisted_job_binary_sha256(job_id: str) -> str | None:
    path = ROOT / "var" / "tasks" / (job_id + ".json")
    try:
        task = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    job = task.get("repair_job") if isinstance(task, dict) else None
    if not isinstance(job, dict):
        return None
    binary = job.get("binary") if isinstance(job.get("binary"), dict) else {}
    sha = binary.get("sha256")
    return sha if isinstance(sha, str) and len(sha) == 64 else None


def outcome(
    name: str, job_id: str, *, mutate=None, current_capability: bool = False
) -> dict:
    document = json.loads((EXAMPLES / name).read_text(encoding="utf-8"))
    document["job"]["job_id"] = job_id
    bindings = document.get("bindings") if isinstance(document.get("bindings"), dict) else {}
    binary_sha = _persisted_job_binary_sha256(job_id)
    if binary_sha is not None:
        bindings["binary_sha256"] = binary_sha
    if mutate is not None:
        mutate(document)
    return ensure_verified_outcome_cas(document, current_capability=current_capability)


# ---------------------------------------------------------------------------
# GUI DOM rendering (real workspaces.mjs in Node)
# ---------------------------------------------------------------------------


def render_gui(
    view: dict | None,
    *,
    tasks: list[dict] | None = None,
    task_id: str | None = None,
    error: str | None = None,
    tabs: list[str] | None = None,
) -> dict:
    node = shutil.which("node")
    if node is None:
        raise RuntimeError("node executable is required to render workspaces.mjs")
    payload = {
        "module_path": str(UI_MODULE),
        "view": view,
        "tasks": tasks or [],
        "task_id": task_id,
        "tabs": tabs or ["job", "binary", "patch", "evidence"],
    }
    if error is not None:
        payload["error"] = error
    proc = subprocess.run(
        [node, str(HARNESS)],
        cwd=ROOT,
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, f"DOM harness failed: {proc.stderr[-2000:]}"
    rendered = json.loads(proc.stdout)
    for tab in rendered["tabs"].values():
        assert tab["view_mutated"] is False, "GUI renderer mutated the API view"
    return rendered


def gui_for(
    client: TestClient,
    job_id: str,
    *,
    view: dict | None = None,
    tabs: list[str] | None = None,
    error: str | None = None,
) -> tuple[dict, list[dict], dict]:
    if view is None:
        view = workspace(client, job_id)
    listing = client.get("/api/workspaces/jobs")
    assert listing.status_code == 200, listing.text
    tasks = [row for row in listing.json()["jobs"] if row["job_id"] == job_id]
    dom = render_gui(view, tasks=tasks, task_id=job_id, tabs=tabs, error=error)
    return view, tasks, dom


def tab_text(dom: dict, tab: str) -> str:
    return dom["tabs"][tab]["text"]


def tab_html(dom: dict, tab: str) -> str:
    return dom["tabs"][tab]["html"]


def button(dom: dict, tab: str, starts_with: str) -> dict:
    for row in dom["tabs"][tab]["buttons"]:
        if row["text"].startswith(starts_with):
            return row
    raise AssertionError(f"button {starts_with!r} not found in {tab}")


def assert_no_verified_label(dom: dict, *, tabs: tuple[str, ...] = ("evidence",)) -> None:
    """Assert no verified label/scope is rendered as claim UI.

    Historical EvidenceBundle documents embedded in the evidence tab can
    legitimately contain verification_label/verified_scope JSON strings even
    when the displayed claim is downgraded.  Check rendered text nodes (and
    the claim verification_label cell) rather than raw preformatted JSON.
    """
    for tab in tabs:
        text = tab_text(dom, tab)
        html = tab_html(dom, tab)
        for leaked in (
            "BINARY_REPAIR_VERIFIED",
            "MITIGATION_VERIFIED",
            "VERIFIED within declared scope",
        ):
            assert ">" + leaked + "<" not in html, (tab, leaked, text[:500])
        assert "state: VERIFIED" not in text, (tab, text[:500])


# ---------------------------------------------------------------------------
# Public CLI helpers (pipeline.jobs / pipeline.ai.strategy_authoring)
# ---------------------------------------------------------------------------


def jobs_cli(command: str, payload: dict, *, timeout: int = 180) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "pipeline.jobs", command],
        cwd=ROOT,
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def jobs_verify(job: dict) -> list[str]:
    proc = jobs_cli("verify", {"root": str(ROOT), "job": job})
    assert proc.returncode == 0, proc.stdout + proc.stderr
    parsed = json.loads(proc.stdout)
    errors = parsed.get("errors")
    assert isinstance(errors, list), parsed
    return [str(item) for item in errors]


def build_general_payload(job: dict) -> dict:
    payload: dict[str, Any] = {
        "root": str(ROOT),
        "job_id": job["job_id"],
        "original_name": job["binary"]["original_name"],
        "binary_ref": job["binary"]["artifact_ref"],
        "binary_sha256": job["binary"]["sha256"],
        "case_files": [
            {
                "name": f"case-{index:03d}.json",
                "artifact_ref": record["raw_artifact"]["artifact_ref"],
            }
            for index, record in enumerate(job["cases"]["records"], start=1)
        ],
        "evidence_files": [
            {
                "evidence_id": item.get("evidence_id"),
                "kind": item.get("kind"),
                "artifact_ref": item.get("artifact_ref"),
            }
            for item in (job.get("evidence") or [])
            if isinstance(item, dict)
        ],
        "request": job.get("request") or {},
    }
    contract = job.get("contract")
    if isinstance(contract, dict) and contract.get("artifact_ref"):
        payload["contract_ref"] = contract["artifact_ref"]
    return payload


def jobs_build_general(job: dict) -> dict:
    proc = jobs_cli("build-general", build_general_payload(job))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return json.loads(proc.stdout)


def jobs_execute_s1(job: dict, descriptor: dict) -> tuple[subprocess.CompletedProcess, dict | None]:
    proc = jobs_cli(
        "execute-s1",
        {"root": str(ROOT), "job": job, "strategy_artifact": descriptor},
    )
    parsed = None
    if proc.returncode == 0:
        parsed = json.loads(proc.stdout)
    return proc, parsed


def authoring_validate_approval(
    *,
    job: dict,
    descriptor: dict,
    approval: dict,
    review_binding_digest: str | None = None,
    contract_doc: dict | None = None,
) -> tuple[subprocess.CompletedProcess, dict]:
    payload: dict[str, Any] = {
        "job_id": job["job_id"],
        "request_fingerprint": job["provenance"]["request_fingerprint"],
        "strategy_artifact": descriptor,
        "approval": approval,
    }
    if review_binding_digest is not None:
        payload["review_binding_digest"] = review_binding_digest
    if isinstance(contract_doc, dict):
        payload["contract"] = contract_doc
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pipeline.ai.strategy_authoring",
            "validate-approval",
            "--root",
            str(ROOT),
        ],
        cwd=ROOT,
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    return proc, json.loads(proc.stdout) if proc.stdout.strip() else {}
