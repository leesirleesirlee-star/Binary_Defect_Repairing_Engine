"""Export the evolution dataset for future offline SFT/DPO (data only; no weights).

Collects every model-authored plan this repository recorded (prompt + response +
plan + outcome) into JSONL pairs plus a data card. The export is read-only: it
never trains, never calls a provider and never declares a training result.
Weight updates remain a separate, explicitly offline step.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_json(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def collect(roots: list[Path]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for root in roots:
        if not root.is_dir():
            continue
        for case_dir in sorted(root.rglob("authoring")):
            prompt = load_json(case_dir / "prompt.json")
            plan = load_json(case_dir / "fix-plan.json")
            authoring = load_json(case_dir / "authoring.json")
            response = case_dir / "response.txt"
            if prompt is None and plan is None:
                continue
            case_root = case_dir.parent
            outcome = "unknown"
            verdict_sha = None
            verdict = load_json(case_root / "guest" / "verdict.json") or {}
            outcome = str(verdict.get("verdict") or "unknown")
            verdict_file = case_root / "guest" / "verdict.json"
            if verdict_file.is_file():
                verdict_sha = sha256_file(verdict_file)
            case_result = load_json(case_root / "case-result.json") or {}
            if outcome == "unknown":
                outcome = str(case_result.get("outcome") or "unknown")
            rows.append(
                {
                    "case": case_root.name,
                    "case_dir": str(case_root.relative_to(ROOT)),
                    "prompt_sha256": sha256_text(json.dumps(prompt, sort_keys=True))
                    if prompt
                    else None,
                    "response_sha256": sha256_file(response) if response.is_file() else None,
                    "plan": plan,
                    "model": (authoring or {}).get("model") or (authoring or {}).get("live_model"),
                    "tokens": (authoring or {}).get("tokens"),
                    "outcome": outcome,
                    "verdict_sha256": verdict_sha,
                }
            )
    return rows


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=ROOT / "docs/training/dataset")
    parser.add_argument("--roots", nargs="*", default=None)
    args = parser.parse_args()
    roots = (
        [Path(r) for r in args.roots]
        if args.roots
        else [ROOT / "benchmark/b-line/summary", ROOT / "var/gui-live"]
    )
    rows = collect(roots)
    positive = [r for r in rows if r["outcome"] == "verified"]
    negative = [r for r in rows if r["outcome"] in {"rejected", "error", "unsupported"}]
    args.out.mkdir(parents=True, exist_ok=True)
    for name, subset in (
        ("sft-positive.jsonl", positive),
        ("dpo-negative.jsonl", negative),
        ("all.jsonl", rows),
    ):
        path = args.out / name
        with path.open("w", encoding="utf-8") as handle:
            for row in subset:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    card = [
        "# Evolution dataset card (offline training input only)",
        "",
        "This directory is produced by scripts/export_evolve_dataset.py. It contains",
        "the model-authored plans recorded by this repository together with their",
        "gate outcomes. No weights were trained here; the export exists so a future",
        "offline SFT/DPO run can be evaluated reproducibly and honestly.",
        "",
        "| file | rows | meaning |",
        "|---|---|---|",
        "| sft-positive.jsonl | "
        + str(len(positive))
        + " | plans whose guest verdict was verified |",
        "| dpo-negative.jsonl | "
        + str(len(negative))
        + " | plans rejected/errors with their outcome |",
        "| all.jsonl | " + str(len(rows)) + " | complete record |",
        "",
        "## Integrity",
        "",
        "| file | sha256 |",
        "|---|---|",
    ]
    for name in ("sft-positive.jsonl", "dpo-negative.jsonl", "all.jsonl"):
        path = args.out / name
        card.append("| " + name + " | " + sha256_file(path) + " |")
    card += [
        "",
        "## Provenance",
        "",
        "- Prompts/plans: benchmark/b-line/summary/**/authoring/ and"
        " var/gui-live/**/work/authoring/;",
        "- Outcomes: deterministic case-oracle verdicts (guest/verdict.json);",
        "- Source corpora: generated Juliet cases plus the frozen B-line corpus;",
        "- Model: DeepSeek (recorded per row as model/tokens).",
        "",
        "## Boundary",
        "",
        "No training was performed. These rows are candidates for a future offline",
        "SFT/DPO run with a held-out family split. Do not describe this export as a",
        "trained model or as evidence of weight-level self-training.",
        "",
    ]
    (args.out / "DATA-CARD.md").write_text("\n".join(card), encoding="utf-8")
    print(
        json.dumps(
            {
                "rows": len(rows),
                "positive": len(positive),
                "negative": len(negative),
                "out": str(args.out),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
