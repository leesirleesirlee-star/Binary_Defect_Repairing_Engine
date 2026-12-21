#!/usr/bin/env python3
"""Production entry for one red-team round (#120).

Loads the frozen inputs (contract, guard source, cases, recorded original
and candidate observations), runs one round through
pipeline.verify.redteam.run_redteam_round with a ProviderProbeWriter whose
chat callback comes from the environment (REDTEAM_CHAT_COMMAND; the
provider, model and key live in that command's own environment), and
writes the hash-bound round record next to the candidate as
redteam-record.json - alongside the verdict the caller derives from the
same verifier run.

This script never writes the ELF and never executes it: it only reads the
recorded observation files and writes one JSON record. Target execution
stays with the existing guest paths; the verdict stays with
case_oracle.verify_cases_only.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from pipeline.verify.redteam import (
    DEFAULT_MAX_PROBES_PER_ROUND,
    ChatCallback,
    ProviderProbeWriter,
    RedteamError,
    run_redteam_round,
)

RECORD_FILENAME = "redteam-record.json"


def chat_from_env() -> ChatCallback:
    """Build the chat callback from REDTEAM_CHAT_COMMAND.

    The command is the caller's provider wrapper (provider/model/key live
    in its own environment); it receives the prompt JSON on stdin and must
    print the response JSON on stdout. This script never sees credentials
    and never executes a repair target.
    """
    command = os.environ.get("REDTEAM_CHAT_COMMAND", "")
    if not command:
        raise RedteamError(
            "REDTEAM_CHAT_COMMAND is not set: export a command that reads the"
            " prompt JSON on stdin and prints the response JSON on stdout"
        )

    def chat(prompt: str) -> str:
        completed = subprocess.run(
            command,
            input=prompt,
            capture_output=True,
            text=True,
            shell=True,
            check=False,
        )
        if completed.returncode != 0:
            detail = (completed.stderr or "").strip()[:200]
            raise RedteamError(
                f"chat command exited {completed.returncode}: {detail}"
            )
        return completed.stdout

    return chat


def _load_json(path: str) -> dict[str, Any]:
    try:
        with Path(path).open(encoding="utf-8") as handle:
            loaded = json.load(handle)
    except json.JSONDecodeError as exc:
        raise RedteamError(f"{path} is not valid JSON") from exc
    if not isinstance(loaded, dict):
        raise RedteamError(f"{path} is not a JSON object")
    return loaded


def run_round(
    *,
    fixture: str,
    contract_path: str,
    guard_source_path: str,
    cases_path: str,
    original_observations_path: str,
    candidate_observations_path: str,
    out_dir: str | None = None,
    round_no: int = 1,
    max_probes: int = DEFAULT_MAX_PROBES_PER_ROUND,
    generated_on: str | None = None,
    chat: ChatCallback | None = None,
) -> dict[str, Any]:
    """Load the frozen inputs, run one red-team round and write the record.

    The round record is written as ``redteam-record.json`` next to the
    candidate (the directory of the candidate observations file, or
    ``out_dir`` when given). Returns
    {record, probe_cases, record_path, verifier_result}.
    """
    if chat is None:
        chat = chat_from_env()
    contract = _load_json(contract_path)
    guard_source = Path(guard_source_path).read_text(encoding="utf-8")
    cases_doc = _load_json(cases_path)
    original = _load_json(original_observations_path)
    candidate = _load_json(candidate_observations_path)
    result = run_redteam_round(
        contract=contract,
        guard_source=guard_source,
        cases_doc=cases_doc,
        original_observations=original,
        candidate_observations=candidate,
        writer=ProviderProbeWriter(chat),
        fixture_id=fixture,
        round_no=round_no,
        max_probes=max_probes,
        generated_on=generated_on,
    )
    out = (
        Path(out_dir)
        if out_dir
        else Path(candidate_observations_path).resolve().parent
    )
    record_path = out / RECORD_FILENAME
    record_path.write_text(
        json.dumps(result["record"], indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return {
        "record": result["record"],
        "probe_cases": result["probe_cases"],
        "record_path": str(record_path),
        "verifier_result": result["verifier_result"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", required=True, help="fixture id (record label)")
    parser.add_argument("--contract", required=True, help="ContractV2 JSON path")
    parser.add_argument("--guard-source", required=True, help="guard source text path")
    parser.add_argument("--cases", required=True, help="CaseSetV1 JSON path")
    parser.add_argument("--original-observations", required=True)
    parser.add_argument("--candidate-observations", required=True)
    parser.add_argument(
        "--out", default="", help="record directory (default: candidate dir)"
    )
    parser.add_argument("--round", type=int, default=1)
    parser.add_argument(
        "--max-probes", type=int, default=DEFAULT_MAX_PROBES_PER_ROUND
    )
    parser.add_argument("--generated-on", default="")
    args = parser.parse_args(argv)
    try:
        result = run_round(
            fixture=args.fixture,
            contract_path=args.contract,
            guard_source_path=args.guard_source,
            cases_path=args.cases,
            original_observations_path=args.original_observations,
            candidate_observations_path=args.candidate_observations,
            out_dir=args.out or None,
            round_no=args.round,
            max_probes=args.max_probes,
            generated_on=args.generated_on or None,
        )
    except (OSError, RedteamError) as exc:
        print(json.dumps({"status": "error", "reason": str(exc)}), file=sys.stderr)
        return 2
    print(
        json.dumps(
            {
                "status": "ok",
                "record_path": result["record_path"],
                "verdict": result["verifier_result"].get("verdict"),
                "probe_count": len(result["probe_cases"]),
                "record_sha256": result["record"]["record_sha256"],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
