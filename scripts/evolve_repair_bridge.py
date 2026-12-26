#!/usr/bin/env python3
"""SE-05B repair bridge: assemble SE-05 gated prompts with the public builder.

Stacked on PR #490 (base branch feat/evolve-se05-injection). This module:infra
bridge consumes pipeline.evolve.gated_repair from that base and injects the
public pipeline.ai.prompt.build_prompt_from_sanitizer as the prompt builder
accepted by the SE-05 helper.

Contract:

- **Default off is baseline byte-identical.** With no enabled/experimental
  opt-in the bridge calls the injected builder without attention points and
  returns the exact baseline prompt (no provenance key added).
- **Explicit experimental opt-in only.** Snapshot injection requires both
  enabled=True and experimental=True (or the explicit A/B arm="evolve" with
  experimental=True), a valid gate-approved snapshot, matching
  defect/contract/binary fingerprint and a repair_job_id. The bridge itself
  never auto-enables injection.
- **Validation/provenance delegated to SE-05.** Snapshot SHA/ledger revision/
  expiry/revocation/fingerprint validation, hard count/token budgets, unapproved
  skill rejection and provenance (gate revision, snapshot SHA, skill IDs,
  prompt hash, participation, repair job ID) are enforced by
  pipeline.evolve.gated_repair. Injection attaches
  prompt["evolve_injection_provenance"]; baseline output has no extra keys.
- **A/B baseline preserved.** assemble_bridge_ab_prompt defaults to
  arm="baseline" and always returns the baseline prompt; the evolve arm
  requires explicit experimental=True + valid snapshot + job id.
- **No execution.** This bridge only assembles prompts and records provenance.
  It does not call providers, verifiers, repair engines, guests, subprocesses
  or network; it executes no ELF and makes no experiment/acceptance claim.

Scope and non-claims:

- No modifications to pipeline/evolve/repair_path.py, pipeline/jobs,
  pipeline/repair, app, modules.json, scripts other than this new file,
  verifier, or M4/M1 paths. Only module:infra files (this script +
  tests/infra/test_evolve_repair_bridge.py).
- **Not production RepairJobV1 wiring.** RepairJobV1 integration must consume
  this bridge through an allowed infra/jobs interface only after #490 is
  merged/approved; no production wiring, live model run, SE-05/SE-06
  acceptance, or OS-level A/B experiment is claimed here.
- Merge order for the stack: **#490 first, then this bridge PR**.

CLI usage:
    python scripts/evolve_repair_bridge.py --request request.json
    python scripts/evolve_repair_bridge.py --request - --output out.json
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from pipeline.ai.prompt import build_prompt_from_sanitizer
from pipeline.evolve.gate import EvolveError
from pipeline.evolve.gated_repair import (
    AB_ARMS,
    AB_BASELINE_ARM,
    assemble_ab_gated_expert_prompt,
    assemble_gated_expert_prompt,
)

BRIDGE_SCHEMA_VERSION = 1
AB_BASELINE = AB_BASELINE_ARM
_OPTIONAL_RUN_KEYS = (
    "snapshot",
    "repair_job_id",
    "now",
    "expected_snapshot_sha256",
    "expected_ledger_revision",
    "expected_gate_revision",
    "contract_sha256",
    "binary_sha256",
    "contract_fingerprint",
    "binary_fingerprint",
    "fingerprint",
    "max_attention_points",
    "max_injection_tokens",
)
_BRIDGE_REQUEST_KEYS = frozenset(
    {
        "finding",
        "view",
        "cases",
        "localisation",
        "enabled",
        "experimental",
        "arm",
        *_OPTIONAL_RUN_KEYS,
    }
)


def assemble_bridge_prompt(
    finding: dict,
    view: dict,
    cases: list,
    localisation: dict,
    *,
    snapshot: dict[str, Any] | None = None,
    enabled: bool = False,
    experimental: bool = False,
    repair_job_id: str | None = None,
    prompt_builder: Any = build_prompt_from_sanitizer,
    now: datetime | str | None = None,
    expected_snapshot_sha256: str | None = None,
    expected_ledger_revision: int | None = None,
    expected_gate_revision: int | None = None,
    contract_sha256: str | None = None,
    binary_sha256: str | None = None,
    contract_fingerprint: str | None = None,
    binary_fingerprint: str | None = None,
    fingerprint: dict[str, Any] | None = None,
    max_attention_points: int | None = None,
    max_injection_tokens: int | None = None,
) -> dict[str, Any]:
    """Assemble one prompt through the SE-05 gated helper.

    The default prompt_builder is the public pipeline.ai.prompt builder;
    callers/tests may inject a fake builder. Default enabled=False returns the
    baseline prompt byte-identically (no provenance). Snapshot injection is
    delegated to gated_repair and requires explicit enabled=True +
    experimental=True (plus all snapshot validation and repair_job_id).
    """
    return assemble_gated_expert_prompt(
        finding,
        view,
        cases,
        localisation,
        prompt_builder=prompt_builder,
        enabled=enabled,
        experimental=experimental,
        snapshot=snapshot,
        repair_job_id=repair_job_id,
        now=now,
        expected_snapshot_sha256=expected_snapshot_sha256,
        expected_ledger_revision=expected_ledger_revision,
        expected_gate_revision=expected_gate_revision,
        contract_sha256=contract_sha256,
        binary_sha256=binary_sha256,
        contract_fingerprint=contract_fingerprint,
        binary_fingerprint=binary_fingerprint,
        fingerprint=fingerprint,
        max_attention_points=max_attention_points,
        max_injection_tokens=max_injection_tokens,
    )


def assemble_bridge_ab_prompt(
    finding: dict,
    view: dict,
    cases: list,
    localisation: dict,
    *,
    arm: str = AB_BASELINE,
    experimental: bool = False,
    enabled: bool | None = None,
    snapshot: dict[str, Any] | None = None,
    repair_job_id: str | None = None,
    prompt_builder: Any = build_prompt_from_sanitizer,
    now: datetime | str | None = None,
    expected_snapshot_sha256: str | None = None,
    expected_ledger_revision: int | None = None,
    expected_gate_revision: int | None = None,
    contract_sha256: str | None = None,
    binary_sha256: str | None = None,
    contract_fingerprint: str | None = None,
    binary_fingerprint: str | None = None,
    fingerprint: dict[str, Any] | None = None,
    max_attention_points: int | None = None,
    max_injection_tokens: int | None = None,
) -> dict[str, Any]:
    """A/B bridge assembly: baseline arm always available, evolve opt-in only.

    arm defaults to "baseline" and returns the baseline prompt byte-identically
    even when snapshot/experimental arguments are supplied. arm="evolve"
    requires explicit experimental=True, a valid snapshot and a repair_job_id;
    it is never auto-enabled. The caller/controller must run the baseline arm.
    """
    return assemble_ab_gated_expert_prompt(
        finding,
        view,
        cases,
        localisation,
        prompt_builder=prompt_builder,
        arm=arm,
        experimental=experimental,
        enabled=enabled,
        snapshot=snapshot,
        repair_job_id=repair_job_id,
        now=now,
        expected_snapshot_sha256=expected_snapshot_sha256,
        expected_ledger_revision=expected_ledger_revision,
        expected_gate_revision=expected_gate_revision,
        contract_sha256=contract_sha256,
        binary_sha256=binary_sha256,
        contract_fingerprint=contract_fingerprint,
        binary_fingerprint=binary_fingerprint,
        fingerprint=fingerprint,
        max_attention_points=max_attention_points,
        max_injection_tokens=max_injection_tokens,
    )


def run_repair_bridge(
    request: dict[str, Any],
    *,
    prompt_builder: Any = build_prompt_from_sanitizer,
) -> dict[str, Any]:
    """Validate a plain-JSON bridge request and assemble one prompt.

    Accepted fields: finding, view, cases, localisation (required); snapshot,
    enabled, experimental, arm, repair_job_id, expected_snapshot_sha256,
    expected_ledger_revision, expected_gate_revision, contract_sha256,
    binary_sha256, contract_fingerprint, binary_fingerprint, fingerprint, now,
    max_attention_points, max_injection_tokens. Unknown fields fail closed.
    enabled/experimental must be real JSON booleans when present.

    No provider, verifier, repair, guest, subprocess or network is invoked.
    Default request (no enabled/experimental/snapshot) returns the baseline
    prompt byte-identically; arm="baseline" always returns baseline; only an
    explicit enabled=True + experimental=True (+ valid snapshot/job id) injects
    and attaches evolve_injection_provenance.
    """
    if not isinstance(request, dict):
        raise EvolveError("bridge request must be an object")
    unknown = sorted(set(request) - _BRIDGE_REQUEST_KEYS)
    if unknown:
        raise EvolveError(
            "unknown bridge request field(s): " + ", ".join(str(k) for k in unknown)
        )
    for required in ("finding", "view", "cases", "localisation"):
        if required not in request:
            raise EvolveError(f"bridge request is missing {required}")
    for boolean_field in ("enabled", "experimental"):
        if boolean_field in request and not isinstance(request[boolean_field], bool):
            raise EvolveError(f"bridge request {boolean_field} must be a bool")
    arm = request.get("arm")
    if arm is not None and (not isinstance(arm, str) or arm not in AB_ARMS):
        raise EvolveError(f"invalid A/B arm: {arm!r}")
    keyword_options = {
        key: request.get(key) for key in _OPTIONAL_RUN_KEYS
    }
    common = {
        "prompt_builder": prompt_builder,
        **keyword_options,
    }
    if arm is not None:
        return assemble_bridge_ab_prompt(
            request["finding"],
            request["view"],
            request["cases"],
            request["localisation"],
            arm=arm,
            experimental=request.get("experimental", False),
            enabled=request.get("enabled"),
            **common,
        )
    return assemble_bridge_prompt(
        request["finding"],
        request["view"],
        request["cases"],
        request["localisation"],
        enabled=request.get("enabled", False),
        experimental=request.get("experimental", False),
        **common,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Assemble an SE-05 gated repair prompt using gated_repair + the "
            "public prompt builder; default is byte-identical baseline, no execution."
        )
    )
    parser.add_argument(
        "--request",
        default="-",
        help="path to the JSON bridge request, or '-' for stdin (default)",
    )
    parser.add_argument(
        "--output",
        default="-",
        help="path to write the assembled prompt JSON, or '-' for stdout (default)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry: read JSON request -> write assembled prompt JSON (no execution)."""
    args = _build_parser().parse_args(argv)
    try:
        if args.request == "-":
            raw = sys.stdin.read()
        else:
            raw = Path(args.request).read_text(encoding="utf-8")
        request = json.loads(raw)
        prompt = run_repair_bridge(request)
    except (OSError, json.JSONDecodeError, EvolveError) as exc:
        print(
            json.dumps(
                {"error": "invalid_request", "detail": str(exc)}, sort_keys=True
            ),
            file=sys.stderr,
        )
        return 2
    payload = json.dumps(prompt, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    try:
        if args.output == "-":
            sys.stdout.write(payload)
        else:
            Path(args.output).write_text(payload, encoding="utf-8")
    except OSError as exc:
        print(
            json.dumps(
                {"error": "output_failed", "detail": str(exc)}, sort_keys=True
            ),
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
