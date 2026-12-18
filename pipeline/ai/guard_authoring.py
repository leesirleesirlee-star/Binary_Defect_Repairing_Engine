"""Guard-class authoring helpers for scan guards (#356).

The derived FixPlanV3 prompt asks the model for predicate-IR intent, which
cannot express a bounded scan over capacity_bytes. For length/capacity guard
classes (heap/stack overflow) and buffer-over-read, this module builds a
guard-class prompt that requests an asm guard with a bounded scan loop in the
audited dsl-v1 dialect, calls the real provider, validates the returned
FixPlanV3 and binds its identity. It never applies a patch, never writes a
verdict and never imports repair/verify internals.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import jsonschema

from pipeline.ai import prompt as prompt_mod
from pipeline.ai.provider import (
    ProviderError,
    call_chat,
    extract_response_metadata,
    load_fixplan_schema,
)
from pipeline.analyze import build_disassembly_view

SCAN_GUARD_CLASSES = frozenset(
    {"heap-buffer-overflow", "stack-buffer-overflow", "buffer-over-read"}
)

_SCAN_INSTRUCTION = (
    "Author exactly one repair with action=site_guard. Use guard.language=asm "
    "and write a bounded x86-64 guard program in guard.source. For this guard "
    "class, include a loop that scans at most {capacity_parameter} bytes of the "
    "source operand and accepts only when a NUL byte is found within the bound; "
    "use a scratch register and local labels such as .scan. The engine owns the "
    "reserved accept/reject labels: do NOT define .valid or .reject labels in "
    "guard.source; fall through or jmp .reject on rejection. Never reference raw "
    "argument register names; use role placeholders such as {source}, "
    "{destination}. Fill in guard, roles_used, accept and reject; cite "
    "finding.address. Do not claim the binary was executed, tested or fixed."
)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def build_scan_guard_prompt(
    finding: dict[str, Any],
    view: dict[str, Any],
    cases: list[dict[str, Any]],
    localisation: dict[str, Any],
    *,
    capacity_parameter: str = "capacity_bytes",
) -> dict[str, str]:
    """Build a guard-class prompt for a bounded scan guard (asm dialect)."""
    if finding.get("defect_class") not in SCAN_GUARD_CLASSES:
        raise ValueError(
            "scan guard prompt is only for scan guard classes: "
            + ", ".join(sorted(SCAN_GUARD_CLASSES))
        )
    base = prompt_mod.build_prompt_v3_derived(finding, view, cases, localisation)
    payload = json.loads(base["user"])
    payload["instruction"] = _SCAN_INSTRUCTION.replace("{capacity_parameter}", capacity_parameter)
    payload["guard_class"] = finding.get("defect_class")
    user = json.dumps(payload, indent=2, sort_keys=True)
    return {
        "system": base["system"],
        "user": user,
        "prompt_sha256": _sha256_text(base["system"] + "\n\n" + user),
    }


def _load_key(key_file: str | Path | None = None) -> str:
    env_key = (os.environ.get("DEEPSEEK_API_KEY") or "").strip()
    if env_key:
        return env_key
    if key_file is None:
        raise ProviderError("no DEEPSEEK_API_KEY or explicit key file")
    path = Path(key_file)
    raw = path.read_bytes()
    if raw.startswith(b"BRKEY0\n"):
        return base64.b64decode(raw[len(b"BRKEY0\n") :]).decode("utf-8").strip()
    return raw.decode("utf-8").strip()


def _bind_plan(
    plan: dict[str, Any],
    *,
    contract: dict[str, Any],
    contract_sha256: str,
    fixture_id: str,
    model: str | None,
    prompt_sha256: str,
    response_sha256: str,
    defect_class: str | None,
    cwe: str | None,
) -> dict[str, Any]:
    bound = dict(plan)
    bound["contract_sha256"] = contract_sha256
    bound["fixture_id"] = fixture_id
    bound["defect_class"] = contract.get("defect_class") or defect_class
    bound["cwe"] = contract.get("cwe") or cwe
    bound["model"] = {
        "provider": "deepseek",
        "name": model or "unknown",
        "prompt_sha256": prompt_sha256,
    }
    bound.setdefault("plan_id", "plan-" + response_sha256[:12])
    return bound


def author_scan_guard(
    *,
    fixture_dir: str | Path,
    finding: dict[str, Any],
    site: str | None = None,
    target_symbol: str | None = None,
    function: str | None = None,
    model: str = "deepseek-chat",
    api_key: str | None = None,
    key_file: str | Path | None = None,
    chat_fn: Callable[..., dict[str, Any]] = call_chat,
) -> dict[str, Any]:
    """Author a scan guard with a real provider call (no apply, no verdict)."""
    fixture = Path(fixture_dir)
    contract_bytes = (fixture / "contract.json").read_bytes()
    contract = json.loads(contract_bytes)
    manifest = json.loads((fixture / "fixture-manifest.json").read_text(encoding="utf-8"))
    cases_doc = json.loads((fixture / "cases" / "cases.json").read_text(encoding="utf-8"))
    cases = list(cases_doc.get("cases") or [])
    view = build_disassembly_view(fixture / "vuln.elf")
    defect_class = contract.get("defect_class") or finding.get("defect_class")
    cwe = contract.get("cwe") or finding.get("cwe")
    site_doc = manifest.get("defect_site") if isinstance(manifest.get("defect_site"), dict) else {}
    site = site or (str(site_doc.get("address")) if site_doc.get("address") else None)
    target_symbol = target_symbol or (site_doc.get("target") if site_doc.get("target") else None)
    if not site or not target_symbol:
        raise ValueError("site and target_symbol are required (manifest or explicit args)")
    localisation = {
        "primary_call_site": site,
        "primary_target_symbol": target_symbol,
        "call_site": site,
        "instruction": "call " + target_symbol,
        "function": function or finding.get("function") or "handle",
    }
    prompt = build_scan_guard_prompt(finding, view, cases, localisation)
    key = api_key or _load_key(key_file)
    response = chat_fn(prompt["system"], prompt["user"], key, model)
    metadata = extract_response_metadata(response)
    provider_fields: dict[str, Any] = {
        "provider_request_id": metadata["provider_request_id"],
        "request_id_status": metadata["request_id_status"],
        "response_metadata": metadata,
    }
    content = None
    try:
        content = response["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        content = None
    if not isinstance(content, str):
        return {
            "schema_valid": False,
            "plan": None,
            "error": "malformed provider response",
            "prompt_sha256": prompt["prompt_sha256"],
            "response_sha256": None,
            "model": metadata["model"],
            "usage": metadata["usage"],
            "raw": None,
            **provider_fields,
        }
    response_sha = _sha256_text(content)
    record: dict[str, Any] = {
        "schema_valid": False,
        "plan": None,
        "error": None,
        "prompt_sha256": prompt["prompt_sha256"],
        "response_sha256": response_sha,
        "model": metadata["model"],
        "usage": metadata["usage"],
        "raw": content,
        **provider_fields,
    }
    try:
        plan = json.loads(content)
        if not isinstance(plan, dict):
            raise ValueError("provider response is not a JSON object")
        plan = _bind_plan(
            plan,
            contract=contract,
            contract_sha256=hashlib.sha256(contract_bytes).hexdigest(),
            fixture_id=fixture.name,
            model=record["model"],
            prompt_sha256=prompt["prompt_sha256"],
            response_sha256=response_sha,
            defect_class=defect_class if isinstance(defect_class, str) else None,
            cwe=cwe if isinstance(cwe, str) else None,
        )
        jsonschema.validate(plan, load_fixplan_schema(3))
        if plan.get("action") != "site_guard":
            raise ValueError("plan action is not site_guard")
        guard = plan.get("guard")
        if not isinstance(guard, dict) or guard.get("language") != "asm":
            raise ValueError("scan guard plan must use guard.language=asm")
        record["schema_valid"] = True
        record["plan"] = plan
    except (json.JSONDecodeError, jsonschema.ValidationError, ValueError) as exc:
        record["error"] = str(exc)[:500]
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture-dir", required=True, type=Path)
    parser.add_argument("--finding", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--site")
    parser.add_argument("--target-symbol")
    parser.add_argument("--function")
    parser.add_argument("--model", default="deepseek-chat")
    parser.add_argument("--key-file", type=Path, default=None)
    args = parser.parse_args(argv)
    finding = json.loads(args.finding.read_text(encoding="utf-8"))
    try:
        record = author_scan_guard(
            fixture_dir=args.fixture_dir,
            finding=finding,
            site=args.site,
            target_symbol=args.target_symbol,
            function=args.function,
            model=args.model,
            key_file=args.key_file,
        )
    except (ProviderError, ValueError, OSError) as exc:
        print(json.dumps({"schema_valid": False, "error": str(exc)[:500]}))
        return 2
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "provider-record.json").write_text(
        json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    if record.get("plan") is not None:
        (args.out / "fix-plan.json").write_text(
            json.dumps(record["plan"], indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    summary = {k: v for k, v in record.items() if k not in ("plan", "raw")}
    summary["plan_written"] = record.get("plan") is not None
    print(json.dumps(summary, sort_keys=True))
    return 0 if record.get("schema_valid") and record.get("plan") is not None else 3


if __name__ == "__main__":
    raise SystemExit(main())
