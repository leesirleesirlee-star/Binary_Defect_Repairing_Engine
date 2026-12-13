"""P0 red-team probe generator (#120): adversarial inputs, verifier-written verdicts.

Capability (honest headline): a deterministic guard-boundary parser, an
LLM-backed probe writer (ProviderProbeWriter, with the chat callback
injected by the caller) and the in-library caller run_redteam_round().
The red team proposes inputs only - it never judges a patch and writes
no verdict; the verdict is written exclusively by
case_oracle.verify_cases_only, which run_redteam_round() invokes with the
filtered probe_cases.

The red team is the exam-setter, never the judge. This module turns a frozen
contract, the model-authored guard source and recorded original runs into a
bounded set of fail-to-pass probe rows the deterministic verifier
(case_oracle.verify_cases_only) judges:

- Boundary extraction is a deterministic parser over the guard source: every
  register-vs-immediate cmp/test boundary (literal or {param} placeholder
  resolved against the frozen contract) becomes one distinct hole. The LLM
  never decides what the boundaries are.
- The probe writer is an injected callback (ProbeWriter). Tests inject stubs;
  production injects an independent LLM-backed context with a red-team system
  prompt - a separate session from the repair agent. Calling
  propose_probes() without a writer is a TypeError: the path is opt-in and
  fail-closed, and the writer may only choose inputs for parser-extracted
  holes (inventing a boundary is rejected).
- One probe per distinct hole (deduplicated), at most max_probes per round
  (DEFAULT_MAX_PROBES_PER_ROUND), in deterministic hole-key order.
- Discriminating-power filter: a probe whose recorded original run did not
  fail is dropped. Missing or hash-mismatched observations fail closed - a
  probe is never kept without proven discriminating power. No ELF is ever
  executed here; the guest records the runs and this module only reads them.
- The contract must declare its input domain via
  stated_criteria.valid_domain; the generator refuses to run without it and
  stamps the declared domain onto every probe and onto the round record.
- Every probe and the round record are hash-bound: probe ids and
  probe_sha256 are content digests, the record carries the UTC generation
  date, and verify_record_binding() recomputes the binding digest.

The output is a plain record of probe rows; the verdict is written only by
the verifier (see probe_rows() -> verify_cases_only(probe_cases=...)).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any

from pipeline.verify.case_oracle import verify_cases_only

SCHEMA_VERSION = 1

#: Default per-round probe budget: at most this many probes after dedup.
DEFAULT_MAX_PROBES_PER_ROUND = 8

#: Deterministic boundary checklist handed to the writer as guidance (the
#: plan-of-record checklist from docs/plan/13-verification-hardening.md).
PROBE_CHECKLIST = [
    "probe the exact boundary constant",
    "probe boundary - 1 and boundary + 1",
    "probe the wrap value (4n mod 2^32 == 0) for multiplication-class defects",
    "probe zero and negative inputs",
    "probe the domain extremes declared by the contract",
    "probe the allocation-failure edge when allocation_bytes is a parameter",
]

#: Role placeholders the guard dialect binds to registers; they are not
#: contract parameters and never become holes.
_ROLE_PLACEHOLDERS = frozenset({"destination", "source", "size"})

_LABEL_LINE = re.compile(r"^\.?[A-Za-z_][A-Za-z0-9_.]*:$")
_PLACEHOLDER = re.compile(r"^\{([A-Za-z_][A-Za-z0-9_]*)\}$")
_HEX_INT = re.compile(r"^0x[0-9a-fA-F]+$")
_DEC_INT = re.compile(r"^-?[0-9]+$")


class RedteamError(Exception):
    """Raised when contract, guard source, writer output or observations are invalid."""


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _argv_sha256(argv: list[str]) -> str:
    """The same argv digest the case oracle uses, so observations stay bound."""
    payload = json.dumps(argv, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _split_instruction(text: str) -> tuple[str, list[str]]:
    """Split ``mnemonic operands`` on top-level commas, ignoring brackets."""
    if " " not in text:
        return text, []
    mnemonic, rest = text.split(None, 1)
    operands: list[str] = []
    depth = 0
    current = ""
    for char in rest:
        if char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
        if char == "," and depth == 0:
            operands.append(current)
            current = ""
        else:
            current += char
    operands.append(current)
    return mnemonic, operands


def _boundary_value(operand: str, parameters: dict[str, Any]) -> dict[str, Any] | None:
    """Resolve one cmp/test operand to a boundary constant or a frozen
    contract parameter; role placeholders and non-immediates are not holes."""
    operand = operand.strip()
    if _HEX_INT.match(operand):
        value = int(operand, 16)
        return {
            "constant": value,
            "parameter": None,
            "hole_key": f"const:{value}",
        }
    if _DEC_INT.match(operand):
        value = int(operand, 10)
        return {
            "constant": value,
            "parameter": None,
            "hole_key": f"const:{value}",
        }
    match = _PLACEHOLDER.match(operand)
    if not match:
        return None
    name = match.group(1)
    if name in _ROLE_PLACEHOLDERS:
        return None
    if name not in parameters:
        raise RedteamError(f"guard references unknown contract parameter {{{name}}}")
    value = parameters[name]
    constant = value if isinstance(value, int) and not isinstance(value, bool) else None
    return {
        "constant": constant,
        "parameter": name,
        "hole_key": f"param:{name}",
    }

def extract_guard_boundaries(
    guard_source: str, parameters: dict[str, Any]
) -> list[dict[str, Any]]:
    """Deterministically extract the guard comparison boundaries (the holes).

    A hole is a register-vs-immediate ``cmp``/``test`` boundary: an integer
    literal or a ``{param}`` placeholder resolved against the frozen
    contract. Memory-operand comparisons (e.g. the NUL scan), role
    placeholders, labels and non-comparison instructions are never holes.
    Identical boundaries collapse into one hole, ordered by hole_key.
    An unknown contract placeholder raises :class:`RedteamError` - the
    parser never guesses a boundary.
    """
    if not isinstance(guard_source, str) or not guard_source.strip():
        raise RedteamError("guard_source must be a non-empty string")
    if not isinstance(parameters, dict):
        raise RedteamError("contract parameters must be an object")
    holes: dict[str, dict[str, Any]] = {}
    for raw_line in guard_source.splitlines():
        line = raw_line.strip()
        if not line or _LABEL_LINE.match(line):
            continue
        mnemonic, operands = _split_instruction(line)
        if mnemonic not in ("cmp", "test") or len(operands) != 2:
            continue
        if "[" in operands[0] or "[" in operands[1]:
            continue  # memory reads are not boundary holes
        for operand in operands:
            boundary = _boundary_value(operand, parameters)
            if boundary is None:
                continue
            hole_key = f"{mnemonic}:{boundary['hole_key']}"
            if hole_key in holes:
                continue
            if boundary["parameter"] is not None:
                description = (
                    f"{mnemonic} against contract parameter {{{boundary['parameter']}}}"
                    + (
                        f" = {boundary['constant']}"
                        if boundary["constant"] is not None
                        else ""
                    )
                )
            else:
                description = f"{mnemonic} immediate {boundary['constant']}"
            holes[hole_key] = {
                "hole_key": hole_key,
                "mnemonic": mnemonic,
                "constant": boundary["constant"],
                "parameter": boundary["parameter"],
                "operand": operand,
                "description": description,
            }
    return [holes[key] for key in sorted(holes)]


@dataclass
class ProbeContext:
    """Canonical, deterministically ordered input handed to the writer."""

    fixture_id: str
    defect_class: str
    holes: list[dict[str, Any]]
    parameters: dict[str, Any]
    valid_domain: str
    forbidden_behavior: str
    checklist: list[str]

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "fixture_id": self.fixture_id,
            "defect_class": self.defect_class,
            "holes": list(self.holes),
            "parameters": dict(self.parameters),
            "valid_domain": self.valid_domain,
            "forbidden_behavior": self.forbidden_behavior,
            "checklist": list(self.checklist),
        }


ProbeWriter = Callable[[ProbeContext], list[dict[str, Any]]]


def _record_digest(record: dict[str, Any]) -> str:
    """Digest of the whole record except the record_sha256 field itself."""
    payload = {key: value for key, value in record.items() if key != "record_sha256"}
    return _sha256_json(payload)


def _observation_map(observations: dict[str, Any]) -> dict[str, dict[str, Any]]:
    if not isinstance(observations, dict) or not isinstance(
        observations.get("cases"), list
    ):
        raise RedteamError("original observations have no cases list")
    result: dict[str, dict[str, Any]] = {}
    for observed in observations["cases"]:
        if not isinstance(observed, dict) or not isinstance(observed.get("id"), str):
            raise RedteamError("observation has no id")
        if observed["id"] in result:
            raise RedteamError(f"duplicate observation id {observed['id']!r}")
        result[observed["id"]] = observed
    return result

def propose_probes(
    contract: dict[str, Any],
    guard_source: str,
    *,
    writer: ProbeWriter,
    fixture_id: str | None = None,
    round_no: int = 1,
    max_probes: int = DEFAULT_MAX_PROBES_PER_ROUND,
    generated_on: str | None = None,
) -> dict[str, Any]:
    """Generate the round record: parsed holes -> writer probes -> dedup -> budget.

    The writer receives the parsed boundaries plus the contract-declared
    input domain and returns one raw probe per hole it wants to target; the
    generator enforces one probe per distinct hole, at most ``max_probes``
    per round (deterministic hole-key order), and hash-binds every probe
    and the record. ``generated_on`` is the UTC date (YYYY-MM-DD); it
    defaults to today and is injectable for deterministic tests.
    """
    if not isinstance(contract, dict):
        raise RedteamError("contract is not an object")
    fixture = fixture_id if fixture_id is not None else contract.get("fixture_id")
    if not isinstance(fixture, str) or not fixture:
        raise RedteamError("contract has no fixture_id")
    stated = contract.get("stated_criteria")
    if not isinstance(stated, dict):
        raise RedteamError("contract has no stated_criteria")
    parameters = stated.get("parameters")
    if not isinstance(parameters, dict):
        raise RedteamError("stated_criteria has no parameters object")
    valid_domain = stated.get("valid_domain")
    if not isinstance(valid_domain, str) or not valid_domain:
        raise RedteamError(
            "contract must declare the input domain via stated_criteria.valid_domain"
        )
    forbidden = stated.get("forbidden_behavior")
    if forbidden is not None and not isinstance(forbidden, str):
        raise RedteamError("forbidden_behavior is not a string")
    if isinstance(round_no, bool) or not isinstance(round_no, int) or round_no < 1:
        raise RedteamError("round_no must be a positive int")
    if isinstance(max_probes, bool) or not isinstance(max_probes, int) or max_probes < 1:
        raise RedteamError("max_probes must be a positive int")
    if generated_on is None:
        generated = datetime.now(UTC).date().isoformat()
    else:
        try:
            generated = date.fromisoformat(str(generated_on)).isoformat()
        except ValueError as exc:
            raise RedteamError("generated_on must be a YYYY-MM-DD date") from exc
    defect_class = contract.get("defect_class")
    holes = extract_guard_boundaries(guard_source, parameters)
    context = ProbeContext(
        fixture_id=fixture,
        defect_class=str(defect_class) if defect_class is not None else "",
        holes=holes,
        parameters=dict(parameters),
        valid_domain=valid_domain,
        forbidden_behavior=str(forbidden) if forbidden else "",
        checklist=list(PROBE_CHECKLIST),
    )
    written = writer(context)
    if not isinstance(written, list):
        raise RedteamError("probe writer did not return a list")
    known_holes = {hole["hole_key"]: hole for hole in holes}
    by_hole: dict[str, dict[str, Any]] = {}
    deduplicated: list[str] = []
    for raw in written:
        if not isinstance(raw, dict):
            raise RedteamError("probe is not an object")
        hole_key = raw.get("hole_key")
        if not isinstance(hole_key, str) or hole_key not in known_holes:
            raise RedteamError(
                f"probe names an unknown hole {hole_key!r}: the writer may only",
                " choose inputs for parser-extracted boundaries",
            )
        argv = raw.get("argv")
        if not isinstance(argv, list) or not argv or not all(
            isinstance(item, str) for item in argv
        ):
            raise RedteamError(f"probe for hole {hole_key!r} has no string argv list")
        stdin = raw.get("stdin")
        if stdin is not None and not isinstance(stdin, str):
            raise RedteamError(f"probe for hole {hole_key!r} stdin is not a string")
        rationale = raw.get("rationale")
        if rationale is not None and not isinstance(rationale, str):
            raise RedteamError(f"probe for hole {hole_key!r} rationale is not a string")
        if hole_key in by_hole:
            deduplicated.append(hole_key)
            continue
        proposal: dict[str, Any] = {"argv": list(argv), "rationale": rationale or ""}
        if stdin is not None:
            proposal["stdin"] = stdin
        by_hole[hole_key] = proposal
    ordered_keys = [hole["hole_key"] for hole in holes]
    kept_keys = [key for key in ordered_keys if key in by_hole][:max_probes]
    skipped_keys = [key for key in ordered_keys if key in by_hole and key not in kept_keys]
    probes: list[dict[str, Any]] = []
    for hole_key in kept_keys:
        proposal = by_hole[hole_key]
        probe_payload = {
            "fixture_id": fixture,
            "round": round_no,
            "hole_key": hole_key,
            "argv": proposal["argv"],
        }
        if "stdin" in proposal:
            probe_payload["stdin"] = proposal["stdin"]
        digest = _sha256_json(probe_payload)
        probe: dict[str, Any] = {
            "id": "redteam-" + digest[:16],
            "kind": "poc",
            "fail_to_pass": True,
            "expected_original": {},
            "expected_candidate": {},
            "argv": proposal["argv"],
            "probe_of_hole": hole_key,
            "rationale": proposal["rationale"],
            "domain": valid_domain,
            "probe_sha256": digest,
        }
        if "stdin" in proposal:
            probe["stdin"] = proposal["stdin"]
        probes.append(probe)
    record: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "fixture_id": fixture,
        "round": round_no,
        "generated_at": generated,
        "contract_sha256": _sha256_json(contract),
        "guard_source_sha256": hashlib.sha256(
            guard_source.encode("utf-8")
        ).hexdigest(),
        "input_domain": valid_domain,
        "holes": holes,
        "writer_role": (
            "independent red-team probe author (separate context from the repair",
            " agent); the deterministic verifier remains the only judge"
        ),
        "probes": probes,
        "deduplicated_holes": sorted(set(deduplicated)),
        "skipped_due_to_budget": [
            {
                "hole_key": key,
                "reason": f"per-round probe budget exceeded: max_probes={max_probes}",
            }
            for key in skipped_keys
        ],
        "max_probes": max_probes,
    }
    record["record_sha256"] = _record_digest(record)
    return record

def filter_discriminating(
    record: dict[str, Any], original_observations: dict[str, Any]
) -> dict[str, Any]:
    """Drop probes the recorded original run did not fail (discriminating power).

    A probe without a recorded original observation, or whose argv hash does
    not match the recorded run, raises :class:`RedteamError`: a probe is
    never kept without proven discriminating power. Returns a new record
    with the dropped probes listed and a fresh record_sha256; the input
    record is never mutated.
    """
    if not isinstance(record, dict) or not isinstance(record.get("probes"), list):
        raise RedteamError("red-team record has no probes list")
    observed_map = _observation_map(original_observations)
    kept: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    for probe in record["probes"]:
        if not isinstance(probe, dict):
            raise RedteamError("record probe is not an object")
        probe_id = probe.get("id")
        observed = observed_map.get(str(probe_id))
        if observed is None:
            raise RedteamError(
                f"no recorded original observation for probe {probe_id!r}:",
                " discriminating power is unproven",
            )
        if observed.get("argv_sha256") != _argv_sha256(probe["argv"]):
            raise RedteamError(
                f"probe {probe_id!r} argv hash does not match the recorded run"
            )
        failed = not (
            observed.get("exit_code") == 0
            and observed.get("signal") is None
            and observed.get("timed_out") is not True
        )
        if failed:
            kept.append(probe)
        else:
            dropped.append(
                {
                    "id": probe_id,
                    "hole": probe.get("probe_of_hole"),
                    "reason": "original did not fail the fail-to-pass input",
                }
            )
    filtered = json.loads(json.dumps(record))
    filtered["probes"] = kept
    filtered["dropped_not_discriminating"] = dropped
    filtered["discriminating_filter"] = {"kept": len(kept), "dropped": len(dropped)}
    filtered["record_sha256"] = _record_digest(filtered)
    return filtered


def probe_rows(record: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the record probes as verifier-ready fail-to-pass rows.

    The rows satisfy the case oracle probe schema (id, kind "poc", argv,
    fail_to_pass true, expected_candidate {}) and are handed to
    verify_cases_only(probe_cases=...), which alone writes the verdict.
    """
    if not isinstance(record, dict) or not isinstance(record.get("probes"), list):
        raise RedteamError("red-team record has no probes list")
    return list(record["probes"])


def verify_record_binding(record: dict[str, Any]) -> None:
    """Recompute the record digest; a mismatch raises :class:`RedteamError`."""
    if not isinstance(record, dict):
        raise RedteamError("red-team record is not an object")
    actual = record.get("record_sha256")
    if not isinstance(actual, str) or not actual:
        raise RedteamError("red-team record has no record_sha256")
    if actual != _record_digest(record):
        raise RedteamError("red-team record_sha256 mismatch")


def offline_placeholder_writer(context: ProbeContext) -> list[dict[str, Any]]:
    """Deterministic placeholder writer: one trivial probe per parsed hole.

    This is not a real red-team agent: it exists so offline wiring tests
    run without a provider. Production loops must inject an independent
    LLM-backed writer instead; nothing gates on these inputs unless the
    caller explicitly chooses them.
    """
    probes: list[dict[str, Any]] = []
    for hole in context.holes:
        value = hole.get("constant")
        probes.append(
            {
                "hole_key": hole["hole_key"],
                "argv": [str(value) if value is not None else "0"],
                "rationale": (
                    "offline placeholder: inject an independent LLM-backed"
                    " red-team writer in production"
                ),
            }
        )
    return probes



ChatCallback = Callable[[str], str]


class ProviderProbeWriter:
    """Production probe writer backed by an injected chat callback.

    Role separation: the repair agent authors patches in its own context;
    this writer runs in a separate, independently configured LLM session.
    The caller owns the provider, the model and the API key and injects
    them as the ``chat`` callable; ``model`` is only a record label. The
    writer proposes inputs for parser-extracted holes - never a verdict,
    never a boundary.

    This class never touches the filesystem and never sends network
    traffic itself: ``chat`` does whatever the caller configured, and
    only the returned text is consumed. The response is schema-validated
    and normalized into per-hole argv; malformed responses fail closed.
    """

    def __init__(self, chat: ChatCallback, *, model: str = "unknown") -> None:
        if not callable(chat):
            raise RedteamError("chat must be callable")
        self._chat = chat
        self.model = model

    def _prompt(self, context: ProbeContext) -> str:
        return json.dumps(
            {
                "role": (
                    "independent red-team examiner: propose probe inputs for the"
                    " listed boundaries only; never judge a patch and never write"
                    " a verdict"
                ),
                "fixture_id": context.fixture_id,
                "defect_class": context.defect_class,
                "holes": context.holes,
                "contract_parameters": context.parameters,
                "input_domain": context.valid_domain,
                "forbidden_behavior": context.forbidden_behavior,
                "checklist": context.checklist,
                "output_schema": {
                    "probes": [
                        {
                            "hole_key": "one of the listed hole_key values",
                            "argv": ["concrete", "argument", "strings"],
                            "stdin": "optional stdin string",
                            "rationale": "why this input targets the hole",
                        }
                    ]
                },
                "rules": [
                    "use only the listed hole_key values",
                    "argv entries must be strings within reach of the declared"
                    " input domain",
                    "return exactly one JSON object, no prose",
                ],
            },
            indent=2,
            sort_keys=True,
        )

    def _parse(
        self, response_text: str, context: ProbeContext
    ) -> list[dict[str, Any]]:
        if not isinstance(response_text, str):
            raise RedteamError("chat callback did not return a string")
        try:
            parsed = json.loads(response_text)
        except json.JSONDecodeError as exc:
            raise RedteamError("writer response is not valid JSON") from exc
        if not isinstance(parsed, dict) or not isinstance(
            parsed.get("probes"), list
        ):
            raise RedteamError("writer response must be an object with a probes list")
        known = {hole["hole_key"] for hole in context.holes}
        normalized: list[dict[str, Any]] = []
        for item in parsed["probes"]:
            if not isinstance(item, dict):
                raise RedteamError("writer probe entry is not an object")
            hole_key = item.get("hole_key")
            if not isinstance(hole_key, str) or hole_key not in known:
                raise RedteamError(f"writer names an unknown hole {hole_key!r}")
            argv = item.get("argv")
            if not isinstance(argv, list) or not argv or not all(
                isinstance(argument, str) for argument in argv
            ):
                raise RedteamError(
                    f"writer probe for hole {hole_key!r} has no string argv list"
                )
            stdin = item.get("stdin")
            if stdin is not None and not isinstance(stdin, str):
                raise RedteamError(
                    f"writer probe for hole {hole_key!r} stdin is not a string"
                )
            rationale = item.get("rationale")
            if rationale is not None and not isinstance(rationale, str):
                raise RedteamError(
                    f"writer probe for hole {hole_key!r} rationale is not a string"
                )
            entry: dict[str, Any] = {
                "hole_key": hole_key,
                "argv": list(argv),
                "rationale": rationale or "",
            }
            if stdin is not None:
                entry["stdin"] = stdin
            normalized.append(entry)
        return normalized

    def __call__(self, context: ProbeContext) -> list[dict[str, Any]]:
        return self._parse(self._chat(self._prompt(context)), context)


def _document_ids(document: dict[str, Any], label: str) -> set[str]:
    """Validate one cases/observations document and return its row ids."""
    if not isinstance(document, dict) or not isinstance(document.get("cases"), list):
        raise RedteamError(f"{label} has no cases list")
    ids: set[str] = set()
    for row in document["cases"]:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str):
            raise RedteamError(f"{label} case has no id")
        if row["id"] in ids:
            raise RedteamError(f"{label} duplicate case id {row['id']!r}")
        ids.add(row["id"])
    return ids


def _prune_observations(
    observations: dict[str, Any], keep_ids: set[str]
) -> dict[str, Any]:
    """Keep only the observation rows relevant to this round.

    Dropped (non-discriminating) probes left observation rows behind;
    the verifier must never see them as unknown cases, so the round
    caller reconciles the observation documents with the filtered
    probe set before verify_cases_only runs.
    """
    kept = [
        row
        for row in observations["cases"]
        if isinstance(row, dict) and row.get("id") in keep_ids
    ]
    return {"cases": kept}


def run_redteam_round(
    *,
    contract: dict[str, Any],
    guard_source: str,
    cases_doc: dict[str, Any],
    original_observations: dict[str, Any],
    candidate_observations: dict[str, Any],
    writer: ProbeWriter,
    fixture_id: str | None = None,
    round_no: int = 1,
    max_probes: int = DEFAULT_MAX_PROBES_PER_ROUND,
    generated_on: str | None = None,
    strict_invalid_messages: bool = True,
) -> dict[str, Any]:
    """Library caller for one red-team round.

    Runs propose -> discriminating-power filter -> verifier judgment in
    one place. All inputs are in-memory documents (the caller loads any
    files; this module never touches the filesystem). The returned
    ``probe_cases`` are the filtered fail-to-pass rows handed to
    verify_cases_only; ``verifier_result`` is that verifier's own output
    and the verdict inside it is written only by the verifier, never by
    this module. ``record`` is the hash-bound round record for audit.
    Observation rows of dropped probes are reconciled away before the
    verifier sees them and are reported under ``pruned_observations``.
    """
    record = propose_probes(
        contract,
        guard_source,
        writer=writer,
        fixture_id=fixture_id,
        round_no=round_no,
        max_probes=max_probes,
        generated_on=generated_on,
    )
    filtered = filter_discriminating(record, original_observations)
    rows = probe_rows(filtered)
    corpus_ids = _document_ids(cases_doc, "cases_doc")
    kept_probe_ids = {row["id"] for row in rows}
    relevant = corpus_ids | kept_probe_ids
    pruned_original = _prune_observations(original_observations, relevant)
    pruned_candidate = _prune_observations(candidate_observations, relevant)
    seen_ids = _document_ids(original_observations, "original_observations") | _document_ids(
        candidate_observations, "candidate_observations"
    )
    verdict = verify_cases_only(
        cases_doc,
        pruned_original,
        pruned_candidate,
        probe_cases=rows,
        strict_invalid_messages=strict_invalid_messages,
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "record": filtered,
        "probe_cases": rows,
        "pruned_observations": {"removed_ids": sorted(seen_ids - relevant)},
        "verifier_result": verdict,
    }
