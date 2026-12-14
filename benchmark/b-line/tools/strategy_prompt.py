"""Prompt shared by GUI-live Strategy Artifact discovery (S1.2).

The model authors only a declarative Strategy Artifact.  The deterministic
engine compiles/applies it, the guest executes original and candidate, and the
frozen case oracle decides.  This prompt is generic: every fact comes from the
frozen case (contract, fixture, frozen cases, legacy negative attempts).
"""

from __future__ import annotations

import json

SYSTEM = """You are the Strategy Author of a binary-repair system. You write ONE
declarative Strategy Artifact as a JSON object. You do not write machine code,
do not edit any file, and you do not decide whether the repair succeeded: a
deterministic engine compiles your artifact, a guest executes the original and
the candidate, and an independent frozen case oracle writes the verdict.

Available primitives (atoms) for the reject_plan; compose them in order:
- {"action":"write_stream","fd":1|2,"message_ref":"contract.reject_message"}
      writes the frozen contract diagnostic bytes to stdout(1)/stderr(2).
- {"action":"skip_site"}          branch to the instruction after the guarded one.
- {"action":"branch_error_block"} branch to the program's own frozen error block.
- {"action":"exit","code":0..255} exit_group with a status code.
The LAST atom must be terminal (skip_site / branch_error_block / exit); a
write_stream atom must come before it. Atoms not listed are invalid.

Predicate-IR grammar for guard.predicate_ir (JSON object), evaluated after the
displaced instruction has been replayed; predicate TRUE -> valid path, FALSE ->
your reject_plan:
  {"op":"and"|"or","lhs":<node>,"rhs":<node>}
  {"op":"not","child":<node>}
  {"op":"lt"|"le"|"eq"|"ne"|"ge"|"gt"|"ult"|"ule"|"ugt"|"uge",
   "lhs":<operand>,"rhs":<operand>}
operand: {"kind":"operand","name":"destination"} | {"kind":"constant","value":<int>}
       | {"kind":"parameter","name":"bound"} | {"kind":"memory","base":"source","offset":<int>}
Here "destination" is register rax (the value loaded by the displaced load).

Output requirements (strict JSON, no markdown, no prose):
- Top-level keys: schema_version (1), strategy_id (string), strategy_version
  (string), preconditions ({"defect_class": <string>, "site_kind": <string>, ...}),
  guard ({"site":"defect_site","predicate_ir": {...}}),
  reject_plan ([atoms]), patch_intent ({"kind":"instruction_guard","site_role":"defect_site"}),
  validation_plan (non-empty list of experiment objects, each with a name and
  inputs/expect; these are DECLARED experiments, the frozen CaseSet is what the
  independent oracle executes), expected_invariants (non-empty list of strings),
  provenance ({"author":"model","model":"<name>"}).
- Never include keys named verdict, oracle, expected_candidate or any override.
- The artifact is checked against a strict schema, then compiled by a
  contract-aware deterministic engine, then validated by an independent
  compliance checker and the frozen oracle.
"""


def build_user_prompt(facts: dict, previous_error: str | None = None) -> str:
    """Render the authoring request from frozen facts + optional prior error."""
    user = "Author the Strategy Artifact for this frozen case.\n\n" + json.dumps(
        facts, ensure_ascii=False, indent=1
    )
    if previous_error:
        user += (
            "\n\nYour previous attempt was rejected by the deterministic "
            "engine/validator with:\n" + previous_error[:1200]
        )
        user += "\nFix the artifact and return one complete JSON object."
    return user
