"""Generic Strategy Artifact prompt builder (issue #278, module: ai).

Builds the model-visible prompt for one frozen Strategy Authoring request from
an explicit allow-list of contract, analysis, capability and binding fields.
Binary-derived strings and tool output are untrusted data: every free-form
string is projected boundedly, and the assembled prompt is rejected if it
carries source, oracle, expected-output, verifier, secret or build-path
material. The builder never reads the binary, fixtures, evidence artifacts,
verifier code or environment secrets beyond a caller-supplied leak check.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[2]
SYSTEM_PROMPT_PATH = _ROOT / "prompts" / "strategy-authoring.v1.md"
STRATEGY_SCHEMA_PATH = _ROOT / "schemas" / "StrategyArtifactV1.schema.json"
PROMPT_VERSION = "strategy-authoring.v1"

MAX_FINDING_EVIDENCE_ITEMS = 16
MAX_EVIDENCE_TEXT_CHARS = 512
MAX_ERRORS_IN_RETRY = 8
MAX_RETRY_ERROR_CHARS = 300

#: Markers that must never appear in the assembled prompt. This is a
#: defence-in-depth check on top of the explicit field allow-list below.
DISALLOWED_MARKERS = (
    "vuln.c",
    "#include",
    "__attribute__",
    "static void",
    "char buf[",
    "char buf [",
    "fixtures/",
    "fixtures\\",
    "build/",
    "pipeline/verify",
    "pipeline/repair",
    "pipeline/analyze",
    "benchmark/",
    "contract_compliance",
    "case_oracle",
    "var/assistant.key",
    "DEEPSEEK_API_KEY",
    "begin private key",
    "expected_candidate",
    "expected_output_override",
    "test_override",
    "skip_verification",
    "oracle",
    "verdict",
    "verifier",
)

_SECRET_PATTERNS = (
    re.compile(r"sk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._-]{8,}"),
)

_INSTRUCTION = (
    "Return exactly one JSON object (no markdown fences, no prose) that satisfies "
    "output_schema and the grammar in the system instructions. Author a declarative "
    "strategy only. The host binds provenance identity and hashes after your answer; "
    "you may put your model identifier in provenance.model. Reference predicate "
    "operands only by capability.operand_names; never write a register name. Use "
    "only reject atoms in capability.available_reject_atoms and end your reject_plan "
    "with a terminal atom. Cite the contract site address exactly; do not invent "
    "addresses, bytes, paths, limits or expected strings. If the facts do not "
    'permit a valid strategy, return {"unable_to_author": true, "reason": '
    '"<short reason>"} instead of guessing.'
)


class PromptPolicyError(ValueError):
    """The assembled prompt would carry disallowed source/secret/oracle material."""


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def estimate_tokens(text: str) -> int:
    """Conservative deterministic token estimate (at least 1, ~3 UTF-8 bytes/token)."""
    return max(1, (len(text.encode("utf-8")) + 2) // 3)


def load_strategy_system_prompt() -> str:
    """Return the versioned generic Strategy Authoring system prompt."""
    return SYSTEM_PROMPT_PATH.read_text(encoding="utf-8").strip()


def load_strategy_schema() -> dict[str, Any]:
    """Return the frozen StrategyArtifactV1 JSON Schema (contract-owned)."""
    return json.loads(STRATEGY_SCHEMA_PATH.read_text(encoding="utf-8"))


def _assert_prompt_safe(prompt_material: str, *, secrets: list[str] | None = None) -> None:
    lowered = prompt_material.lower()
    for marker in DISALLOWED_MARKERS:
        if marker.lower() in lowered:
            raise PromptPolicyError(f"prompt content policy rejected: disallowed marker {marker!r}")
    for pattern in _SECRET_PATTERNS:
        if pattern.search(prompt_material):
            raise PromptPolicyError(
                "prompt content policy rejected: credential-like material detected"
            )
    for secret in secrets or []:
        if isinstance(secret, str) and len(secret) >= 8 and secret in prompt_material:
            raise PromptPolicyError("prompt content policy rejected: credential value detected")


def _bounded_evidence(items: Any) -> list[str]:
    if not isinstance(items, list):
        return []
    return [str(item)[:MAX_EVIDENCE_TEXT_CHARS] for item in items[:MAX_FINDING_EVIDENCE_ITEMS]]


def _project_contract(contract: dict[str, Any]) -> dict[str, Any]:
    site = contract["site_binding"]
    criteria = contract["stated_criteria"]
    return {
        "contract_id": contract["contract_id"],
        "defect_class": contract["defect_class"],
        "allowed_edits": {
            "mode": contract["allowed_edits"]["mode"],
            "edit_names": list(contract["allowed_edits"]["edit_names"]),
            "min_edits": contract["allowed_edits"]["min_edits"],
            "max_edits": contract["allowed_edits"]["max_edits"],
        },
        "repair_policy": {
            "stub": {
                "arch": contract["repair_policy"]["stub"]["arch"],
                "max_bytes": contract["repair_policy"]["stub"]["max_bytes"],
                "relocation": contract["repair_policy"]["stub"]["relocation"],
            }
        },
        "site_binding": {
            "address": site["address"],
            "instruction_hex": site["instruction_hex"],
            "target": site["target"],
            "function": site["function"],
            "source": site["source"],
            "operand_map": dict(site["operand_map"]),
        },
        # Only the human criteria narrative is projected. Expected exit codes
        # and the reject-message literal stay out of the model payload.
        "stated_criteria": {
            "valid_behavior": criteria["valid_behavior"],
            "invalid_behavior": criteria["invalid_behavior"],
        },
    }


def _project_analysis(analysis_facts: dict[str, Any]) -> dict[str, Any]:
    binary = analysis_facts["binary_facts"]
    finding = analysis_facts["finding"]
    projected_finding: dict[str, Any] = {
        "defect_class": finding["defect_class"],
        "function": finding["function"],
        "address": finding["address"],
        "instruction": finding["instruction"],
        "instruction_hex": finding["instruction_hex"],
        "status": finding["status"],
        "evidence": _bounded_evidence(finding.get("evidence")),
    }
    if "cwe" in finding:
        projected_finding["cwe"] = finding["cwe"]
    if "confidence" in finding:
        projected_finding["confidence"] = finding["confidence"]
    return {
        "binary_facts": {
            "class": binary["class"],
            "endianness": binary["endianness"],
            "machine": binary["machine"],
            "type": binary["type"],
            "os_abi": binary["os_abi"],
            "entry": binary.get("entry"),
            "segments": [
                {
                    "vaddr": segment["vaddr"],
                    "filesz": segment["filesz"],
                    "memsz": segment["memsz"],
                    "flags": segment["flags"],
                }
                for segment in binary["segments"]
            ],
        },
        "finding": projected_finding,
        "site_window": [
            {
                "address": item["address"],
                "bytes": item["bytes"],
                "mnemonic": item["mnemonic"],
                "op_str": item["op_str"],
            }
            for item in analysis_facts["site_window"]
        ],
        "operand_map": dict(analysis_facts["operand_map"]),
        "analyzer_version": analysis_facts["analyzer_version"],
    }


def _project_capability(
    capability: dict[str, Any],
    *,
    contract: dict[str, Any],
    available_reject_atoms: list[str],
) -> dict[str, Any]:
    return {
        "architecture": capability["architecture"],
        "format": capability["format"],
        "repair_backend": capability["repair_backend"],
        "edit_mode": capability["edit_mode"],
        "zero_cave_available": capability["zero_cave_available"],
        "error_block_recoverable": capability["error_block_recoverable"],
        "support_matrix_version": capability["support_matrix_version"],
        "allowed_edit_names": list(contract["allowed_edits"]["edit_names"]),
        "max_stub_bytes": contract["repair_policy"]["stub"]["max_bytes"],
        "stub_arch": contract["repair_policy"]["stub"]["arch"],
        "stub_relocation": contract["repair_policy"]["stub"]["relocation"],
        "allowed_reject_atoms": list(capability["allowed_reject_atoms"]),
        "available_reject_atoms": list(available_reject_atoms),
        "allowed_predicate_ops": list(capability["allowed_predicate_ops"]),
        "allowed_operand_kinds": list(capability["allowed_operand_kinds"]),
        "operand_names": sorted(contract["site_binding"]["operand_map"]),
    }


def build_authoring_prompt(
    *,
    interface_version: str,
    request_schema_version: str,
    bindings: dict[str, Any],
    contract: dict[str, Any],
    analysis_facts: dict[str, Any],
    capability: dict[str, Any],
    available_reject_atoms: list[str],
    previous_errors: list[str] | None = None,
) -> dict[str, Any]:
    """Return {"system","user",hashes,"estimated_prompt_tokens"} for one attempt."""
    system = load_strategy_system_prompt()
    schema = load_strategy_schema()
    payload: dict[str, Any] = {
        "interface_version": interface_version,
        "request_schema_version": request_schema_version,
        "request_bindings": dict(bindings),
        "contract": _project_contract(contract),
        "analysis": _project_analysis(analysis_facts),
        "capability": _project_capability(
            capability,
            contract=contract,
            available_reject_atoms=available_reject_atoms,
        ),
        "output_schema": schema,
        "instruction": _INSTRUCTION,
    }
    if previous_errors:
        payload["previous_attempt_errors"] = [
            str(item)[:MAX_RETRY_ERROR_CHARS] for item in previous_errors[:MAX_ERRORS_IN_RETRY]
        ]
    user = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False)
    prompt_material = system + "\n\n" + user
    secret = os.environ.get("DEEPSEEK_API_KEY")
    secrets = [secret] if isinstance(secret, str) and secret else []
    _assert_prompt_safe(prompt_material, secrets=secrets)
    return {
        "system": system,
        "user": user,
        "system_prompt_sha256": sha256_text(system),
        "user_prompt_sha256": sha256_text(user),
        "prompt_sha256": sha256_text(prompt_material),
        "estimated_prompt_tokens": estimate_tokens(prompt_material),
    }
