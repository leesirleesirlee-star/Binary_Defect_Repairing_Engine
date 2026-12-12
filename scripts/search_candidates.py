#!/usr/bin/env python3
"""Deterministic candidate search/ranking prototype.

Given one fixture contract/manifest, enumerate a small audited candidate set
(the class primitive, a scan variant, a bypass variant and an unsafe/unrecognised
control), prove each with the formal guard module and rank by:

  proved (3) + class/primitive match (2) + solver method (1) + specificity (1)

This is a bounded candidate-selection prototype, not an exhaustive repair search;
it makes the "combinatorial search" step concrete and testable, and the verifier
still decides any actual repair.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.verify.formal_guard import prove_pseudo_plan  # noqa: E402


def _capacity(contract: dict) -> int | None:
    criteria = contract.get("stated_criteria", {})
    parameters = criteria.get("parameters", criteria) if isinstance(criteria, dict) else {}
    value = parameters.get("capacity_bytes") if isinstance(parameters, dict) else None
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _scan_source(capacity: int, base: str = "destination") -> str:
    return chr(10).join(
        [
            "xor eax, eax",
            ".scan:",
            "cmp byte ptr [{" + base + "}+rax], 0",
            "je .valid",
            "inc eax",
            "cmp eax, " + str(capacity),
            "jb .scan",
            "jmp .reject",
        ]
    )


def _variants(contract: dict, manifest: dict) -> list[dict]:
    repair = manifest.get("repair") if isinstance(manifest, dict) else None
    primitive = (repair or {}).get("default_primitive") or "dsl_site_guard"
    capacity = _capacity(contract)
    variants: list[dict] = []
    if primitive == "null_guard":
        variants.append(
            {
                "name": "null_guard",
                "source": chr(10).join(
                    ["test {destination}, {destination}", "jnz .valid", "jmp .reject"]
                ),
                "primitive": "null_guard",
            }
        )
        if capacity:
            variants.append(
                {
                    "name": "scan_guard",
                    "source": _scan_source(capacity),
                    "primitive": "dsl_site_guard",
                }
            )
    elif primitive in ("length_guard", "dsl_site_guard") and capacity:
        variants.append(
            {
                "name": "scan_guard",
                "source": _scan_source(capacity),
                "primitive": primitive,
            }
        )
    elif primitive == "bypass_call":
        variants.append({"name": "bypass_call", "source": "", "primitive": "bypass_call"})
    elif primitive == "format_literalize":
        variants.append(
            {"name": "format_literalize", "source": "", "primitive": "format_literalize"}
        )
    variants.append(
        {
            "name": "unsafe_accept",
            "source": "jmp .valid",
            "primitive": "dsl_site_guard",
        }
    )
    return variants


def _score(certificate: dict, expected_primitive: str, variant: dict) -> int:
    score = 0
    if certificate.get("status") == "proved":
        score += 3
    if certificate.get("method") == "z3-smt":
        score += 1
    primitive = variant.get("primitive")
    if primitive == expected_primitive:
        score += 2
    if certificate.get("capacity_bytes") is not None:
        score += 1
    return score


def search_candidates(fixture_dir: str | Path) -> dict:
    fixture = Path(fixture_dir).resolve()
    contract = json.loads((fixture / "contract.json").read_text(encoding="utf-8"))
    manifest = json.loads((fixture / "fixture-manifest.json").read_text(encoding="utf-8"))
    repair = manifest.get("repair") or {}
    expected_primitive = repair.get("default_primitive") or "dsl_site_guard"
    ranked = []
    for variant in _variants(contract, manifest):
        certificate = prove_pseudo_plan(
            fixture_id=fixture.name,
            contract=contract,
            manifest=manifest,
            guard_source=variant["source"] or None,
            roles_used=["destination"],
        )
        ranked.append(
            {
                "name": variant["name"],
                "primitive": variant["primitive"],
                "score": _score(certificate, expected_primitive, variant),
                "formal_status": certificate.get("status"),
                "formal_method": certificate.get("method"),
                "certificate_sha256": certificate.get("certificate_sha256"),
                "reason": certificate.get("reason"),
            }
        )
    ranked.sort(key=lambda row: (-row["score"], row["name"]))
    return {
        "schema_version": 1,
        "fixture_id": fixture.name,
        "expected_primitive": expected_primitive,
        "candidates": ranked,
        "selected": ranked[0]["name"] if ranked else None,
        "selected_certificate_sha256": ranked[0]["certificate_sha256"] if ranked else None,
        "method": "bounded audited candidate enumeration + formal ranking",
        "limitations": [
            "Not an exhaustive combinatorial search; the candidate library is curated.",
            "Ranking is deterministic but does not execute candidates; V0-V5 decides.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", required=True)
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)
    report = search_candidates(args.fixture)
    if args.out:
        Path(args.out).write_text(
            json.dumps(report, indent=2, sort_keys=True) + chr(10), encoding="utf-8"
        )
    print(json.dumps(report, indent=2, sort_keys=True)[:4000])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
