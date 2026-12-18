#!/usr/bin/env python3
"""End-to-end autonomous repair demo: crash -> localised call site -> roles ->
model-authored guard -> candidate -> deterministic verdict.

The host never executes an ELF. It localises the defect call site from a
captured guest crash (guest/capture_crash.py), derives the role binding from the
call target (pipeline.analyze.roles), builds a FixPlanV3 either from a human
template or from a live model call, compiles the guard, and then (optionally)
asks the disposable Lima guest to run original + candidate before the
deterministic verifier writes the verdict.

Example:
    python scripts/run_auto.py --fixture fixtures/null-deref-01 \
        --crash-context docs/plan/evidence/auto-localise-2026-12-12/null-deref-01.json \
        --planner template --verify static
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.ai.provider import ProviderError, run_plan  # noqa: E402
from pipeline.analyze import build_disassembly_view  # noqa: E402
from pipeline.analyze.localise import LocaliseError, localise_crash  # noqa: E402
from pipeline.analyze.roles import RoleError, derive_roles  # noqa: E402
from pipeline.repair.apply_plan import ApplyPlanError, apply_guard_plan  # noqa: E402
from pipeline.verify.formal_guard import FormalError, prove_guard  # noqa: E402
from pipeline.verify.multiclass import verify_candidate  # noqa: E402

#: Human template guards per defect class (only used when the fixture has no
#: cases/template-guard.json). They are explicitly labelled templates, not AI.
TEMPLATE_GUARDS: dict[str, dict] = {
    "null-pointer-dereference": {
        "source": "test {destination}, {destination}\njnz .valid\njmp .reject",
        "roles_used": ["destination"],
    },
    "heap-buffer-overflow": {
        "source": (
            "xor eax, eax\n.scan:\n  cmp byte ptr [{source}+rax], 0\n"
            "  je .valid\n  inc eax\n  cmp eax, {capacity_bytes}\n  jb .scan\n"
            "jmp .reject"
        ),
        "roles_used": ["destination", "source"],
    },
    "stack-buffer-overflow": {
        "source": (
            "xor eax, eax\n.scan:\n  cmp byte ptr [{source}+rax], 0\n"
            "  je .valid\n  inc eax\n  cmp eax, {capacity_bytes}\n  jb .scan\n"
            "jmp .reject"
        ),
        "roles_used": ["destination", "source"],
    },
    "buffer-over-read": {
        "source": (
            "xor eax, eax\n.scan:\n  cmp byte ptr [{destination}+rax], 0\n"
            "  je .valid\n  inc eax\n  cmp eax, {capacity_bytes}\n  jb .scan\n"
            "jmp .reject"
        ),
        "roles_used": ["destination"],
    },
}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _load_key(args: argparse.Namespace) -> str:
    env_key = (os.environ.get("DEEPSEEK_API_KEY") or "").strip()
    if env_key:
        return env_key
    candidates = []
    if args.key_file:
        candidates.append(Path(args.key_file))
    candidates.append(ROOT / "var" / "assistant.key")
    candidates.append(Path("/Users/huageorge/Desktop/二进制2/var/assistant.key"))
    candidates.append(ROOT.parent / "二进制2" / "var" / "assistant.key")
    for path in candidates:
        if not path.is_file():
            continue
        raw = path.read_bytes()
        if raw.startswith(b"BRKEY0\n"):
            return base64.b64decode(raw[len(b"BRKEY0\n") :]).decode("utf-8").strip()
        return raw.decode("utf-8").strip()
    raise ProviderError("no DEEPSEEK_API_KEY / var/assistant.key for --planner live")


def _finding_v3(
    fixture_id: str,
    contract: dict,
    manifest: dict,
    view: dict,
    site: int,
    target_symbol: str,
    roles: dict[str, str],
) -> dict:
    view_sha = hashlib.sha256(json.dumps(view, sort_keys=True).encode("utf-8")).hexdigest()
    site_hex = f"0x{site:x}"
    function = manifest.get("function") or contract.get("target_function") or "handle"
    return {
        "schema_version": 3,
        "fixture_id": fixture_id,
        "defect_class": contract["defect_class"],
        "cwe": contract["cwe"],
        "function": function,
        "address": site_hex,
        "instruction": f"call {target_symbol}",
        "confidence": 0.95,
        "status": "confirmed_by_analysis",
        "evidence": [
            f"the guest crash backtrace contains the return address of the call at {site_hex}",
            f"the call target resolves to {target_symbol}",
            "the role binding is derived from the SysV AMD64 calling convention",
        ],
        "view_sha256": view_sha,
        "class_evidence": [
            {"label": "site", "value": site_hex},
            {"label": "call target", "value": target_symbol},
            {"label": "derived from", "value": "captured crash stack + disassembly"},
        ],
        "roles": roles,
        "notes": "Located from the captured crash and the disassembly, not from a frozen site.",
    }


def _template_guard(fixture_dir: Path, contract: dict) -> tuple[str, list[str]]:
    local = fixture_dir / "cases" / "template-guard.json"
    if local.is_file():
        data = json.loads(local.read_text(encoding="utf-8"))
        return data["guard_source"], list(data["roles_used"])
    entry = TEMPLATE_GUARDS.get(contract["defect_class"])
    if entry is None:
        raise ValueError(
            f"no template guard for class {contract['defect_class']!r}; "
            "use --planner live or a cases/template-guard.json"
        )
    return entry["source"], list(entry["roles_used"])


def _build_template_plan(
    fixture_id: str,
    contract: dict,
    contract_sha: str,
    finding: dict,
    guard_source: str,
    roles_used: list[str],
) -> dict:
    site_hex = finding["address"]
    template_sha = _sha256_bytes(b"run-auto-human-template-v1")
    return {
        "schema_version": 3,
        "plan_id": f"auto-template-{fixture_id}",
        "fixture_id": fixture_id,
        "defect_class": contract["defect_class"],
        "cwe": contract["cwe"],
        "contract_sha256": contract_sha,
        "model": {
            "provider": "human-authored-template",
            "name": "run-auto-template-v1",
            "prompt_sha256": template_sha,
        },
        "diagnosis": {
            "function": finding["function"],
            "address": site_hex,
            "instruction": finding["instruction"],
            "cwe": contract["cwe"],
            "confidence": 0.95,
            "evidence": [
                "the localiser mapped the guest crash to the call site (issue #100)",
                "the role binding came from the calling convention (issue #101)",
            ],
        },
        "root_cause": (
            "the argument/buffer reaches the call site without the frozen guard invariant"
        ),
        "action": "site_guard",
        "guard": {"language": "asm", "source": guard_source, "estimated_size_bytes": 64},
        "roles_used": roles_used,
        "accept": "tail_jump_site_target",
        "reject": {"message_criterion": "invalid_stderr", "exit_code": 1},
        "valid_path": "the guard accepts and tail-jumps to the original call target",
        "invalid_path": "the guard writes the contract message to fd 2 and exits 1",
        "stated_criteria_coverage": [
            {
                "criterion": "invalid_response",
                "how": "the compiled guard writes the frozen message and exits 1",
            },
            {
                "criterion": "valid_behavior",
                "how": "the valid path tail-jumps to the original callee",
            },
        ],
        "assumptions": ["the fixture contract/corpus is frozen and not edited by this demo"],
        "uncertainties": [
            "the guard is a human template in this mode; run --planner live "
            "for a model-authored guard"
        ],
        "verification_proposal": ["run original and candidate on the frozen corpus in the guest"],
    }


def _static_verdict(
    fixture_dir: Path,
    contract: dict,
    contract_sha: str,
    manifest: dict,
    out_artifacts: Path,
    reapply_bytes: bytes | None = None,
) -> dict:
    cases = json.loads((fixture_dir / "cases" / "cases.json").read_text(encoding="utf-8"))
    kwargs = {
        "contract": contract,
        "cases": cases,
        "manifest": json.loads((out_artifacts / "edit-manifest.json").read_text(encoding="utf-8")),
        "fixture_manifest": manifest,
        "original_bytes": (fixture_dir / "vuln.elf").read_bytes(),
        "candidate_bytes": (out_artifacts / "candidate.elf").read_bytes(),
        "contract_sha256": contract_sha,
        "cases_bytes": (fixture_dir / "cases" / "cases.json").read_bytes(),
        "observations": None,
        "reapply_bytes": reapply_bytes,
    }
    return verify_candidate(kwargs, now="2026-12-12T12:30:00Z")


def _lima_guest_verify(
    fixture_dir: Path,
    out_artifacts: Path,
    work: Path,
    vm: str,
    reapply_candidate: Path | None = None,
) -> dict:
    """Run original + candidate in the disposable Lima guest and verify."""
    if shutil.which("limactl") is None:
        raise RuntimeError("limactl not found; --verify guest needs the Lima VM")
    bundle = work / "guest-bundle.tgz"
    with tarfile.open(bundle, "w:gz") as tar:
        tar.add(fixture_dir, arcname="fixtures/" + fixture_dir.name)
        tar.add(out_artifacts / "candidate.elf", arcname="candidate.elf")
        tar.add(ROOT / "guest" / "run_cases.py", arcname="guest/run_cases.py")
    remote = "/tmp/run-auto"
    subprocess.run(["limactl", "copy", str(bundle), f"{vm}:{remote}.tgz"], check=True)
    command = (
        f"pkill -x qemu-x86_64 2>/dev/null || true; "
        f"rm -rf {remote} && mkdir -p {remote} && tar xzf {remote}.tgz -C {remote} && "
        f"cd {remote} && ulimit -c 0 && "
        f"python3 guest/run_cases.py --fixture fixtures/{fixture_dir.name} --timeout 10 "
        f"--out {remote}/original.json && "
        f"python3 guest/run_cases.py --fixture fixtures/{fixture_dir.name} "
        f"--elf candidate.elf --timeout 10 --out {remote}/candidate.json"
    )
    subprocess.run(["limactl", "shell", vm, "--", "bash", "-lc", command], check=True)
    for name in ("original.json", "candidate.json"):
        subprocess.run(["limactl", "copy", f"{vm}:{remote}/{name}", str(work / name)], check=True)
    verdict_path = work / "verdict.json"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pipeline.verify.verdict",
            "--fixture-dir",
            str(fixture_dir),
            "--contract",
            str(fixture_dir / "contract.json"),
            "--cases",
            str(fixture_dir / "cases" / "cases.json"),
            "--observations",
            str(work / "candidate.json"),
            "--manifest",
            str(out_artifacts / "edit-manifest.json"),
            "--original-elf",
            str(fixture_dir / "vuln.elf"),
            "--candidate-elf",
            str(out_artifacts / "candidate.elf"),
            "--now",
            "2026-12-12T12:30:00Z",
            "--out",
            str(verdict_path),
            *(
                ["--reapply-candidate", str(reapply_candidate)]
                if reapply_candidate is not None
                else []
            ),
        ],
        check=False,
        cwd=ROOT,
    )
    return json.loads(verdict_path.read_text(encoding="utf-8"))


def _provider_metadata_from_record(record: dict, *, model_requested: str) -> dict:
    """Build safe provider provenance from one record returned by run_plan."""
    metadata = (
        record.get("response_metadata")
        if isinstance(record.get("response_metadata"), dict)
        else None
    )
    request_id = (
        record.get("provider_request_id")
        if isinstance(record.get("provider_request_id"), str)
        else None
    )
    status = (
        record.get("request_id_status")
        if isinstance(record.get("request_id_status"), str)
        else None
    )
    if metadata is None:
        status = status or "not_returned"
    elif status is None:
        status = "available" if request_id else "not_provided_by_provider"
    return {
        "schema_version": 1,
        "entrypoint": "scripts/run_auto.py",
        "provider": "deepseek",
        "model_requested": model_requested,
        "model_returned": (metadata.get("model") if metadata is not None else record.get("model")),
        "prompt_sha256": record.get("prompt_sha256"),
        "response_sha256": (
            record.get("response_sha256")
            if isinstance(record.get("response_sha256"), str)
            else None
        ),
        "provider_request_id": request_id,
        "request_id_status": status,
        "response_metadata": metadata,
        "usage": metadata.get("usage") if metadata is not None else record.get("usage"),
        "error": None,
        "note": (
            "Safe provider provenance only; no headers or credentials are stored. "
            "request_id_status=not_provided_by_provider means a response was captured "
            "without a provider id; not_returned means no response metadata was captured."
        ),
    }


def _provider_error_metadata(model_requested: str, error: str) -> dict:
    return {
        "schema_version": 1,
        "entrypoint": "scripts/run_auto.py",
        "provider": "deepseek",
        "model_requested": model_requested,
        "model_returned": None,
        "prompt_sha256": None,
        "response_sha256": None,
        "provider_request_id": None,
        "request_id_status": "not_returned",
        "response_metadata": None,
        "usage": None,
        "error": error[:500],
        "note": (
            "Provider call did not yield a captured response; no request id, metadata or "
            "response hash is invented. request_id_status=not_returned."
        ),
    }


def _persist_provider_metadata(out_root: Path, document: dict) -> None:
    (out_root / "provider-metadata.json").write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def run(args: argparse.Namespace) -> dict:
    fixture_dir = Path(args.fixture).resolve()
    fixture_id = fixture_dir.name
    contract_bytes = (fixture_dir / "contract.json").read_bytes()
    contract = json.loads(contract_bytes)
    contract_sha = _sha256_bytes(contract_bytes)
    manifest = json.loads((fixture_dir / "fixture-manifest.json").read_text(encoding="utf-8"))
    original_bytes = (fixture_dir / "vuln.elf").read_bytes()
    crash = json.loads(Path(args.crash_context).read_text(encoding="utf-8"))
    view = build_disassembly_view(fixture_dir / "vuln.elf")

    out_root = Path(args.out).resolve() if args.out else ROOT / "var" / "run-auto" / fixture_id
    if out_root.exists():
        shutil.rmtree(out_root)
    out_root.mkdir(parents=True, exist_ok=True)
    artifacts = out_root / "artifacts"

    summary: dict = {"fixture_id": fixture_id, "planner": args.planner, "verify": args.verify}
    localised = localise_crash(original_bytes, crash)
    summary["crash"] = {
        "signal": localised["signal"],
        "crash_pc": localised["crash_pc"],
        "stack_base": localised["stack_base"],
    }
    summary["localisation"] = {
        "primary_call_site": localised["primary_call_site"],
        "primary_target_symbol": localised["primary_target_symbol"],
        "localized": localised["localized"],
        "reason": localised["reason"],
    }
    if not localised["localized"]:
        summary["status"] = "unsupported"
        summary["unsupported_reason"] = localised["reason"]
        return summary
    try:
        site = int(localised["primary_call_site"], 16)
        target = localised["primary_target_symbol"]
    except (TypeError, ValueError) as exc:
        raise SystemExit(f"localiser returned no usable address: {exc}") from None
    frozen_site = int(manifest["defect_site"]["address"], 16)
    if site != frozen_site:
        summary["status"] = "unsupported"
        summary["unsupported_reason"] = (
            f"localised call site 0x{site:x} is the crash use site, not the frozen repair site "
            f"0x{frozen_site:x}; class-specific use->repair mapping is not implemented in this demo"
        )
        return summary
    if not target:
        summary["status"] = "unsupported"
        summary["unsupported_reason"] = "call target symbol could not be resolved"
        return summary
    try:
        roles = derive_roles(target)
    except RoleError as exc:
        summary["status"] = "unsupported"
        summary["unsupported_reason"] = f"role derivation failed: {exc}"
        return summary
    summary["roles"] = roles
    finding = _finding_v3(fixture_id, contract, manifest, view, site, target, roles)
    finding_path = out_root / "finding-v3.json"
    finding_path.write_text(json.dumps(finding, indent=2) + "\n")

    try:
        if args.planner == "live":
            poc_rel = manifest["poc"]["path"]
            poc = {
                "input": (fixture_dir / poc_rel).read_text(encoding="utf-8"),
                "observed_output": {"status": "not_run"},
            }
            record = run_plan(
                contract,
                view,
                poc,
                api_key=_load_key(args),
                model=args.model,
                contract_sha256=contract_sha,
                fixture_id=fixture_id,
                finding=finding,
                plan_schema_version=3,
            )
            provider_metadata = _provider_metadata_from_record(record, model_requested=args.model)
            summary["provider_metadata"] = provider_metadata
            _persist_provider_metadata(out_root, provider_metadata)
            if not record["schema_valid"] or not isinstance(record.get("plan"), dict):
                summary["status"] = "error"
                summary["reason"] = "the live model did not return a schema-valid FixPlanV3"
                return summary
            plan = record["plan"]
            summary["model"] = {
                "provider": "live",
                "name": record.get("model"),
                "prompt_sha256": record.get("prompt_sha256"),
                "response_sha256": provider_metadata["response_sha256"],
                "provider_request_id": provider_metadata["provider_request_id"],
                "request_id_status": provider_metadata["request_id_status"],
            }
        else:
            guard_source, roles_used = _template_guard(fixture_dir, contract)
            plan = _build_template_plan(
                fixture_id, contract, contract_sha, finding, guard_source, roles_used
            )
            summary["model"] = {
                "provider": "human-authored-template",
                "name": "run-auto-template-v1",
            }
    except (ProviderError, ValueError) as exc:
        summary["status"] = "error"
        summary["reason"] = str(exc)
        provider_metadata = _provider_error_metadata(args.model, str(exc))
        summary["provider_metadata"] = provider_metadata
        _persist_provider_metadata(out_root, provider_metadata)
        return summary

    plan_path = out_root / "plan.json"
    plan_path.write_text(json.dumps(plan, indent=2) + "\n")
    summary["plan_sha256"] = _sha256_file(plan_path)
    # Formal sidecar: prove the recognised guard's safety implication. This is
    # not part of the V0-V5 verdict and never turns an unverified run into one.
    try:
        formal = prove_guard(plan=plan, contract=contract, fixture_id=fixture_id, manifest=manifest)
    except FormalError as exc:
        formal = {
            "schema_version": 1,
            "kind": "formal_guard_safety",
            "fixture_id": fixture_id,
            "status": "unsupported",
            "reason": str(exc),
        }
    formal_path = out_root / "formal-certificate.json"
    formal_path.write_text(json.dumps(formal, indent=2, sort_keys=True) + "\n")
    summary["formal_status"] = formal.get("status")
    summary["formal_certificate_sha256"] = formal.get("certificate_sha256")
    try:
        result = apply_guard_plan(fixture_dir, plan_path, finding_path, artifacts)
    except ApplyPlanError as exc:
        summary["status"] = "error"
        summary["reason"] = f"guard compile/apply failed: {exc}"
        return summary
    summary["candidate_sha256"] = result.get("candidate_sha256")
    summary["fixture_unchanged"] = result.get("fixture_unchanged")
    # V5: re-applying the same plan must reproduce the candidate byte-for-byte.
    reapply_artifacts = out_root / "artifacts-reapply"
    if reapply_artifacts.exists():
        shutil.rmtree(reapply_artifacts)
    apply_guard_plan(fixture_dir, plan_path, finding_path, reapply_artifacts)
    reapply_bytes = (reapply_artifacts / "candidate.elf").read_bytes()
    summary["reapply_sha256"] = result.get("candidate_sha256") and _sha256_bytes(reapply_bytes)
    summary["reapply_matches_candidate"] = summary["reapply_sha256"] == summary["candidate_sha256"]
    static = _static_verdict(
        fixture_dir, contract, contract_sha, manifest, artifacts, reapply_bytes
    )
    summary["static_criteria"] = {row["id"]: row["status"] for row in static["criteria"]}
    summary["static_verdict"] = static["verdict"]
    if args.verify == "guest":
        guest = _lima_guest_verify(
            fixture_dir,
            artifacts,
            out_root,
            args.lima_vm,
            reapply_artifacts / "candidate.elf",
        )
        summary["guest_criteria"] = {row["id"]: row["status"] for row in guest["criteria"]}
        summary["guest_verdict"] = guest["verdict"]
        summary["guest_verdict_sha256"] = _sha256_bytes(
            json.dumps(guest, indent=2, sort_keys=True).encode("utf-8")
        )
    summary["status"] = "ok"
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", required=True, help="fixture directory")
    parser.add_argument("--crash-context", required=True, help="CrashContextV1 JSON")
    parser.add_argument("--planner", choices=("template", "live"), default="template")
    parser.add_argument("--verify", choices=("static", "guest"), default="static")
    parser.add_argument("--out", default=None)
    parser.add_argument("--model", default=os.environ.get("DEEPSEEK_MODEL") or "deepseek-chat")
    parser.add_argument("--key-file", default=None)
    parser.add_argument("--lima-vm", default=os.environ.get("AUTO_LIMA_VM", "binaryrepair"))
    args = parser.parse_args(argv)
    try:
        summary = run(args)
    except LocaliseError as exc:
        print(json.dumps({"status": "error", "reason": f"localisation failed: {exc}"}))
        return 2
    print(json.dumps(summary, indent=2))
    out_root = (
        Path(args.out).resolve()
        if args.out
        else ROOT / "var" / "run-auto" / Path(args.fixture).name
    )
    (out_root / "auto-report.json").write_text(json.dumps(summary, indent=2) + "\n")
    return 0 if summary.get("status") == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
