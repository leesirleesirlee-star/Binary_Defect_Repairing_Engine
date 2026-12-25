#!/usr/bin/env python3
"""SE-05C: opt-in gated evolve integration in the normal auto-repair prompt CLI.

Stacked on PR #491 (feat/infra-evolve-repair-bridge @ a9f5bc28230fb86e4ac526d6dcbfc9a424a7d611),
which is stacked on PR #490 (feat/evolve-se05-injection @ 5c06ba2f6a7b7679e4b032d358a4a8461df91e39).
Merge order: #490 -> #491 -> this PR.

This module reuses the normal auto-repair prompt path from scripts/auto_repair.py
(report classification -> patch-site/roles/localisation -> disassembly view ->
public pipeline.ai.prompt.build_prompt_from_sanitizer) and routes prompt assembly
through the #491 SE-05B bridge (which consumes #490 pipeline.evolve.gated_repair).
It is prompt-assembly/triage only: it never patches a binary, executes a
candidate/ELF, runs a provider/verifier/guest/repair engine, or calls a network
or subprocess.

Operator-provided gated artifacts only (no discovery, no auto-enable):

- Default invocation (or --evolve-arm baseline): baseline prompt from the normal
  prompt builder, byte-identical to scripts.auto_repair's triage prompt; no
  provenance is added. The baseline A/B arm is always available, even when
  snapshot/experimental arguments are supplied.
- --evolve-experimental + exactly one of --snapshot PATH or --ledger PATH +
  --repair-job-id + --contract-sha256: explicit snapshot injection through the
  #491 bridge. Validates snapshot SHA/expected SHA, ledger/gate revision and
  staleness, expiry, revocation, defect/contract/binary fingerprint and
  gate-approved active skills (fail closed); attaches evolve_injection_provenance
  with gate revision, snapshot SHA, skill IDs, prompt hash, participation and
  repair job ID. --evolve-arm auto only injects with explicit
  --evolve-experimental; --evolve-arm evolve requires it.
- --snapshot PATH is an operator-provided gate-approved snapshot produced by
  #490 gated_repair.build_gate_snapshot.
- --ledger PATH is an operator-provided raw gate-approved ledger; the operator
  must also provide --snapshot-expires-at and --contract-sha256 (and optionally
  --snapshot-created-at/--snapshot-defect-class/--snapshot-id). The snapshot
  binary fingerprint is the actual SHA-256 of the --binary input (optionally
  asserted with --binary-sha256); no snapshot is auto-discovered.
- F3 strict target scope: every active skill in the snapshot/ledger must carry
  canonical 64-hex contract_sha256 and binary_sha256 scope fields equal to the
  target (the finding defect class + operator --contract-sha256 + actual
  --binary SHA-256). Unscoped, ambiguous, mixed-target or cross-contract/
  cross-binary skills fail closed; #496 validates the target against the
  snapshot before the #491 bridge and raw-ledger snapshot mint also enforces it.
  There is no wildcard/match-any fallback, and no arbitrary target is accepted.
- No production RepairJobV1/Runner wiring is done here. Remaining normal
  Runner/RepairJobV1 wiring must consume this bridge/CLI through an approved
  Jobs/infra interface only after the #490 import-boundary governance decision
  and the Jobs interface are approved; no production wiring, experiment, live
  model/provider/verifier run, SE acceptance, merge/approval claim is made.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pipeline.ai.prompt import build_prompt_from_sanitizer
from pipeline.analyze.view import build_disassembly_view
from pipeline.evolve.gate import EvolveError
from pipeline.evolve.gated_repair import (
    AB_BASELINE_ARM,
    AB_EVOLVE_ARM,
    build_gate_snapshot,
    validate_gate_snapshot,
)
from scripts import auto_repair
from scripts.evolve_repair_bridge import assemble_bridge_ab_prompt

SCHEMA_VERSION = 1
EVOLVE_ARMS = ("auto", AB_BASELINE_ARM, AB_EVOLVE_ARM)


class AutoRepairEvolveError(ValueError):
    """Raised when evolve CLI configuration or operator artifacts are invalid."""


def normal_prompt_builder(
    finding: dict,
    view: dict,
    cases: list,
    localisation: dict,
    *,
    attention_points: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Normal repair prompt builder: public M4 builder, auto_repair output shape.

    Mirrors scripts.auto_repair.build_prompt: it calls the public
    build_prompt_from_sanitizer with the disassembly view and returns
    prompt_sha256/system/user. attention_points is forwarded only when injected
    by the #491 bridge; baseline output is byte-identical to current main.
    """
    if attention_points:
        prompt = build_prompt_from_sanitizer(
            finding,
            view,
            cases,
            localisation,
            attention_points=attention_points,
        )
    else:
        prompt = build_prompt_from_sanitizer(
            finding, view, cases, localisation
        )
    return {
        "prompt_sha256": prompt["prompt_sha256"],
        "system": prompt["system"],
        "user": prompt["user"],
    }


def prepare_triage(
    *,
    binary: Path,
    report_text: str,
    cases: Path,
    capacity: int | None = None,
    site: str | None = None,
    target: str | None = None,
) -> dict[str, Any]:
    """Run the normal auto-repair report/site/role/localisation path (no patch).

    Returns either {"status": "unsupported", ...} or a prepared triage dict with
    finding, cases, view, localisation, target/roles/primitive/guard_source and
    the actual binary SHA-256. It never writes a candidate and never executes
    any binary/provider/verifier/guest/repair engine.
    """
    data = binary.read_bytes()
    finding = auto_repair.classify_report(report_text)
    if finding.get("status") != "routed":
        return {
            "status": "unsupported",
            "finding": finding,
            "reason": finding.get("reason")
            or "report did not route to a supported class",
        }
    cases_doc = json.loads(cases.read_text(encoding="utf-8"))
    if not isinstance(cases_doc, dict):
        raise AutoRepairEvolveError("cases file must contain a JSON object")
    caves, calls = auto_repair._cave_and_calls(data)
    patch = auto_repair._choose_patch_site(finding, report_text, calls, site)
    target_vaddr = int(patch["target"], 16)
    target_symbol = target or patch.get("target_symbol")
    roles: dict[str, Any] = {}
    if finding.get("error_kind") not in ("double-free", "heap-use-after-free"):
        if not target_symbol:
            raise auto_repair.AutoRepairError(
                "callee symbol is required for role derivation"
            )
        try:
            roles = auto_repair.derive_roles(target_symbol)
        except auto_repair.RoleError as exc:
            raise auto_repair.AutoRepairError(
                f"cannot derive roles for {target_symbol}: {exc}"
            ) from exc
    capacity_value = auto_repair._capacity_from_cases(cases_doc, capacity)
    guard_source, _parameters, primitive = auto_repair._guard_source(
        finding, capacity_value
    )
    localisation = {
        "primary_call_site": patch["site"],
        "primary_target_symbol": target_symbol,
        "call_site": patch["site"],
        "instruction": "call " + (target_symbol or hex(target_vaddr)),
        "function": "handle",
    }
    cases_list = cases_doc.get("cases", [])
    try:
        view = build_disassembly_view(binary)
    except Exception as exc:  # parser failure -> fail closed as config/input error
        raise AutoRepairEvolveError(f"cannot build disassembly view: {exc}") from exc
    return {
        "status": "prepared",
        "data": data,
        "binary_sha256": hashlib.sha256(data).hexdigest(),
        "finding": finding,
        "cases_doc": cases_doc,
        "cases": cases_list,
        "view": view,
        "localisation": localisation,
        "caves": caves,
        "patch": patch,
        "target_vaddr": target_vaddr,
        "target_symbol": target_symbol,
        "roles": roles,
        "primitive": primitive,
        "guard_source": guard_source,
    }


def _load_json_object(path: Path, label: str) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise AutoRepairEvolveError(f"cannot read {label} {path}: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AutoRepairEvolveError(f"{label} {path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise AutoRepairEvolveError(f"{label} {path} must contain a JSON object")
    return data


def _now_utc_text(now: datetime | str | None) -> str:
    """Return an explicit UTC timestamp <= now for raw-ledger created_at."""
    if now is None:
        moment = datetime.now(UTC)
    elif isinstance(now, datetime):
        if now.tzinfo is None:
            raise AutoRepairEvolveError("now must be timezone-aware")
        moment = now.astimezone(UTC)
    else:
        text = str(now).strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            moment = datetime.fromisoformat(text)
        except ValueError as exc:
            raise AutoRepairEvolveError(
                "now is not a valid ISO-8601 timestamp"
            ) from exc
        if moment.tzinfo is None:
            raise AutoRepairEvolveError("now must include a timezone")
        moment = moment.astimezone(UTC)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def load_operator_snapshot(
    *,
    snapshot_path: Path | None,
    ledger_path: Path | None,
    finding: dict,
    binary_sha256: str,
    contract_sha256: str | None,
    snapshot_defect_class: str | None = None,
    snapshot_expires_at: str | None = None,
    snapshot_created_at: str | None = None,
    snapshot_id: str | None = None,
    now: datetime | str | None = None,
) -> dict[str, Any]:
    """Load exactly one operator-provided snapshot or raw gate ledger.

    No path is discovered automatically. --snapshot reads a gate-approved
    snapshot object; --ledger reads a raw gate-approved ledger and builds a
    snapshot only from operator-provided metadata (expires_at, contract hash,
    actual binary SHA-256, finding defect class unless explicitly overridden).
    Full validation (SHA/ledger revision/expiry/revocation/fingerprint/gate
    approval) is then performed by the #491 bridge / #490 helper.
    """
    if (snapshot_path is None) == (ledger_path is None):
        raise AutoRepairEvolveError(
            "exactly one of --snapshot or --ledger is required for evolve injection"
        )
    if snapshot_path is not None:
        if any(
            value is not None
            for value in (
                snapshot_defect_class,
                snapshot_expires_at,
                snapshot_created_at,
                snapshot_id,
            )
        ):
            raise AutoRepairEvolveError(
                "--snapshot-* metadata flags apply only with --ledger"
            )
        snapshot = _load_json_object(snapshot_path, "snapshot")
        if "snapshot_sha256" not in snapshot or "ledger" not in snapshot:
            raise AutoRepairEvolveError(
                "--snapshot file must be a gate-approved snapshot object; "
                "use --ledger for a raw gate ledger"
            )
        return snapshot
    assert ledger_path is not None
    ledger = _load_json_object(ledger_path, "ledger")
    if "snapshot_sha256" in ledger and "ledger" in ledger:
        raise AutoRepairEvolveError(
            "--ledger file looks like a snapshot; use --snapshot instead"
        )
    if not isinstance(contract_sha256, str) or not contract_sha256.strip():
        raise AutoRepairEvolveError(
            "--contract-sha256 is required with --ledger (operator fingerprint)"
        )
    if not isinstance(snapshot_expires_at, str) or not snapshot_expires_at.strip():
        raise AutoRepairEvolveError(
            "--snapshot-expires-at is required with --ledger (operator snapshot TTL)"
        )
    defect = snapshot_defect_class
    if defect is None:
        finding_defect = finding.get("defect_class")
        if not isinstance(finding_defect, str) or not finding_defect.strip():
            raise AutoRepairEvolveError(
                "--snapshot-defect-class is required (finding has no defect_class)"
            )
        defect = finding_defect
    created_at = (
        snapshot_created_at
        if snapshot_created_at is not None
        else _now_utc_text(now)
    )
    return build_gate_snapshot(
        ledger,
        defect_class=defect,
        contract_sha256=contract_sha256,
        binary_sha256=binary_sha256,
        expires_at=snapshot_expires_at,
        created_at=created_at,
        snapshot_id=snapshot_id,
        now=now,
    )


def _has_evolve_artifacts(
    *,
    snapshot_path: Path | None,
    ledger_path: Path | None,
    repair_job_id: str | None,
    contract_sha256: str | None,
    binary_sha256: str | None,
    snapshot_defect_class: str | None,
    snapshot_expires_at: str | None,
    snapshot_created_at: str | None,
    snapshot_id: str | None,
    expected_snapshot_sha256: str | None,
    expected_ledger_revision: int | None,
    expected_gate_revision: int | None,
    max_attention_points: int | None,
    max_injection_tokens: int | None,
) -> bool:
    return any(
        value is not None
        for value in (
            snapshot_path,
            ledger_path,
            repair_job_id,
            contract_sha256,
            binary_sha256,
            snapshot_defect_class,
            snapshot_expires_at,
            snapshot_created_at,
            snapshot_id,
            expected_snapshot_sha256,
            expected_ledger_revision,
            expected_gate_revision,
            max_attention_points,
            max_injection_tokens,
        )
    )


def _resolve_evolve_mode(
    *,
    evolve_arm: str,
    evolve_experimental: bool,
    snapshot_path: Path | None,
    ledger_path: Path | None,
    repair_job_id: str | None,
    contract_sha256: str | None,
    binary_sha256: str | None,
    snapshot_defect_class: str | None,
    snapshot_expires_at: str | None,
    snapshot_created_at: str | None,
    snapshot_id: str | None,
    expected_snapshot_sha256: str | None,
    expected_ledger_revision: int | None,
    expected_gate_revision: int | None,
    max_attention_points: int | None,
    max_injection_tokens: int | None,
) -> str:
    if not isinstance(evolve_experimental, bool):
        raise AutoRepairEvolveError("evolve_experimental must be a bool")
    if not isinstance(evolve_arm, str) or evolve_arm not in EVOLVE_ARMS:
        raise AutoRepairEvolveError(f"invalid evolve arm: {evolve_arm!r}")
    if evolve_arm == AB_BASELINE_ARM:
        return AB_BASELINE_ARM
    if snapshot_path is not None and ledger_path is not None:
        raise AutoRepairEvolveError(
            "--snapshot and --ledger are mutually exclusive"
        )
    evolve_wanted = (
        evolve_arm == AB_EVOLVE_ARM
        or evolve_experimental is True
        or _has_evolve_artifacts(
            snapshot_path=snapshot_path,
            ledger_path=ledger_path,
            repair_job_id=repair_job_id,
            contract_sha256=contract_sha256,
            binary_sha256=binary_sha256,
            snapshot_defect_class=snapshot_defect_class,
            snapshot_expires_at=snapshot_expires_at,
            snapshot_created_at=snapshot_created_at,
            snapshot_id=snapshot_id,
            expected_snapshot_sha256=expected_snapshot_sha256,
            expected_ledger_revision=expected_ledger_revision,
            expected_gate_revision=expected_gate_revision,
            max_attention_points=max_attention_points,
            max_injection_tokens=max_injection_tokens,
        )
    )
    if not evolve_wanted:
        return AB_BASELINE_ARM
    if evolve_experimental is not True:
        raise AutoRepairEvolveError(
            "explicit --evolve-experimental is required for evolve injection "
            "(or use --evolve-arm baseline for the baseline arm)"
        )
    if snapshot_path is None and ledger_path is None:
        raise AutoRepairEvolveError(
            "--evolve-experimental requires exactly one of --snapshot or --ledger"
        )
    if not isinstance(repair_job_id, str) or not repair_job_id.strip():
        raise AutoRepairEvolveError("--repair-job-id is required for evolve injection")
    if not isinstance(contract_sha256, str) or not contract_sha256.strip():
        raise AutoRepairEvolveError(
            "--contract-sha256 is required for evolve injection fingerprint"
        )
    return AB_EVOLVE_ARM


def run_auto_repair_evolve(
    *,
    binary: Path,
    report_text: str,
    cases: Path,
    capacity: int | None = None,
    site: str | None = None,
    target: str | None = None,
    evolve_experimental: bool = False,
    snapshot_path: Path | None = None,
    ledger_path: Path | None = None,
    repair_job_id: str | None = None,
    evolve_arm: str = "auto",
    contract_sha256: str | None = None,
    binary_sha256: str | None = None,
    snapshot_defect_class: str | None = None,
    snapshot_expires_at: str | None = None,
    snapshot_created_at: str | None = None,
    snapshot_id: str | None = None,
    now: datetime | str | None = None,
    expected_snapshot_sha256: str | None = None,
    expected_ledger_revision: int | None = None,
    expected_gate_revision: int | None = None,
    max_attention_points: int | None = None,
    max_injection_tokens: int | None = None,
) -> dict[str, Any]:
    """Assemble the normal auto-repair prompt with optional gated evolve skills.

    Default/baseline arm returns a triage result whose prompt is byte-identical
    to scripts.auto_repair's normal prompt. Explicit evolve opt-in reads one
    operator-provided snapshot/ledger and routes prompt assembly through the
    #491 bridge; provenance is attached to the prompt and returned at top level.
    The target (finding defect + operator contract + actual binary SHA-256) is
    validated against the snapshot's active skill scopes before the bridge and
    the validated snapshot is passed on; unscoped/cross-target skills fail
    closed. No binary patch, candidate write, provider/verifier/guest/repair
    execution or network/subprocess is performed.
    """
    mode = _resolve_evolve_mode(
        evolve_arm=evolve_arm,
        evolve_experimental=evolve_experimental,
        snapshot_path=snapshot_path,
        ledger_path=ledger_path,
        repair_job_id=repair_job_id,
        contract_sha256=contract_sha256,
        binary_sha256=binary_sha256,
        snapshot_defect_class=snapshot_defect_class,
        snapshot_expires_at=snapshot_expires_at,
        snapshot_created_at=snapshot_created_at,
        snapshot_id=snapshot_id,
        expected_snapshot_sha256=expected_snapshot_sha256,
        expected_ledger_revision=expected_ledger_revision,
        expected_gate_revision=expected_gate_revision,
        max_attention_points=max_attention_points,
        max_injection_tokens=max_injection_tokens,
    )
    prepared = prepare_triage(
        binary=binary,
        report_text=report_text,
        cases=cases,
        capacity=capacity,
        site=site,
        target=target,
    )
    if prepared["status"] == "unsupported":
        return {
            "schema_version": SCHEMA_VERSION,
            "status": "unsupported",
            "finding": prepared["finding"],
            "reason": prepared["reason"],
        }
    finding = prepared["finding"]
    view = prepared["view"]
    cases_list = prepared["cases"]
    localisation = prepared["localisation"]
    actual_binary_sha = prepared["binary_sha256"]
    if mode == AB_BASELINE_ARM:
        prompt = assemble_bridge_ab_prompt(
            finding,
            view,
            cases_list,
            localisation,
            prompt_builder=normal_prompt_builder,
            arm=AB_BASELINE_ARM,
        )
    else:
        if binary_sha256 is not None and binary_sha256 != actual_binary_sha:
            raise AutoRepairEvolveError(
                "--binary-sha256 does not match the --binary input SHA-256"
            )
        snapshot = load_operator_snapshot(
            snapshot_path=snapshot_path,
            ledger_path=ledger_path,
            finding=finding,
            binary_sha256=actual_binary_sha,
            contract_sha256=contract_sha256,
            snapshot_defect_class=snapshot_defect_class,
            snapshot_expires_at=snapshot_expires_at,
            snapshot_created_at=snapshot_created_at,
            snapshot_id=snapshot_id,
            now=now,
        )
        # F3 explicit target validation before bridge prompt assembly: target
        # defect/contract/actual-binary must match snapshot/ledger skill scope
        # (unscoped/ambiguous/cross-target fails closed; no match-any).
        validated_snapshot = validate_gate_snapshot(
            snapshot,
            expected_snapshot_sha256=expected_snapshot_sha256,
            expected_ledger_revision=expected_ledger_revision,
            expected_gate_revision=expected_gate_revision,
            now=now,
            defect_class=finding.get("defect_class"),
            contract_sha256=contract_sha256,
            binary_sha256=actual_binary_sha,
        )
        prompt = assemble_bridge_ab_prompt(
            finding,
            view,
            cases_list,
            localisation,
            prompt_builder=normal_prompt_builder,
            arm=AB_EVOLVE_ARM,
            experimental=True,
            snapshot=validated_snapshot,
            repair_job_id=repair_job_id,
            now=now,
            expected_snapshot_sha256=expected_snapshot_sha256,
            expected_ledger_revision=expected_ledger_revision,
            expected_gate_revision=expected_gate_revision,
            contract_sha256=contract_sha256,
            binary_sha256=actual_binary_sha,
            max_attention_points=max_attention_points,
            max_injection_tokens=max_injection_tokens,
        )
    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "status": "triaged",
        "finding": finding,
        "site": prepared["patch"]["site"],
        "target": hex(prepared["target_vaddr"]),
        "target_symbol": prepared["target_symbol"],
        "roles": prepared["roles"],
        "primitive": prepared["primitive"],
        "guard_source": prepared["guard_source"],
        "cave_candidates": prepared["caves"][:4],
        "evolve_arm": mode,
        "evolve_experimental": evolve_experimental,
        "prompt": prompt,
        "prompt_sha256": prompt["prompt_sha256"],
        "evolve_injection_provenance": prompt.get(
            "evolve_injection_provenance"
        ),
    }
    return result


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Auto-repair normal prompt path with optional operator-provided "
            "SE-05 gated evolve skills (prompt/triage only; no execution)."
        )
    )
    parser.add_argument("--binary", required=True)
    parser.add_argument("--report", required=True, help="sanitizer report text file")
    parser.add_argument("--cases", required=True, help="CaseSetV1 JSON")
    parser.add_argument("--capacity", type=int, default=None)
    parser.add_argument("--site", default=None, help="explicit call-site vaddr")
    parser.add_argument("--target", default=None, help="explicit callee symbol")
    parser.add_argument(
        "--evolve-arm",
        choices=EVOLVE_ARMS,
        default="auto",
        help="auto/baseline/evolve; baseline is always available",
    )
    parser.add_argument(
        "--evolve-experimental",
        action="store_true",
        help="explicit experimental opt-in required for snapshot/ledger injection",
    )
    parser.add_argument("--snapshot", default=None, help="operator snapshot JSON path")
    parser.add_argument("--ledger", default=None, help="operator raw gate ledger JSON path")
    parser.add_argument("--repair-job-id", default=None)
    parser.add_argument("--contract-sha256", default=None)
    parser.add_argument("--binary-sha256", default=None)
    parser.add_argument("--snapshot-defect-class", default=None)
    parser.add_argument("--snapshot-expires-at", default=None)
    parser.add_argument("--snapshot-created-at", default=None)
    parser.add_argument("--snapshot-id", default=None)
    parser.add_argument("--now", default=None, help="ISO-8601 validation instant")
    parser.add_argument("--expected-snapshot-sha256", default=None)
    parser.add_argument("--expected-ledger-revision", type=int, default=None)
    parser.add_argument("--expected-gate-revision", type=int, default=None)
    parser.add_argument("--max-attention-points", type=int, default=None)
    parser.add_argument("--max-injection-tokens", type=int, default=None)
    parser.add_argument(
        "--out",
        default=None,
        help="optional path to write the triage result JSON (never a candidate)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI: normal auto-repair triage/prompt with optional gated evolve skills."""
    args = _build_parser().parse_args(argv)
    try:
        report_text = Path(args.report).read_text(encoding="utf-8", errors="replace")
        result = run_auto_repair_evolve(
            binary=Path(args.binary),
            report_text=report_text,
            cases=Path(args.cases),
            capacity=args.capacity,
            site=args.site,
            target=args.target,
            evolve_experimental=args.evolve_experimental,
            snapshot_path=Path(args.snapshot) if args.snapshot else None,
            ledger_path=Path(args.ledger) if args.ledger else None,
            repair_job_id=args.repair_job_id,
            evolve_arm=args.evolve_arm,
            contract_sha256=args.contract_sha256,
            binary_sha256=args.binary_sha256,
            snapshot_defect_class=args.snapshot_defect_class,
            snapshot_expires_at=args.snapshot_expires_at,
            snapshot_created_at=args.snapshot_created_at,
            snapshot_id=args.snapshot_id,
            now=args.now,
            expected_snapshot_sha256=args.expected_snapshot_sha256,
            expected_ledger_revision=args.expected_ledger_revision,
            expected_gate_revision=args.expected_gate_revision,
            max_attention_points=args.max_attention_points,
            max_injection_tokens=args.max_injection_tokens,
        )
        if args.out:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True)
                + chr(10),
                encoding="utf-8",
            )
    except (
        OSError,
        json.JSONDecodeError,
        auto_repair.AutoRepairError,
        AutoRepairEvolveError,
        EvolveError,
    ) as exc:
        print(json.dumps({"status": "error", "reason": str(exc)}, sort_keys=True))
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    if result.get("status") == "unsupported":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
