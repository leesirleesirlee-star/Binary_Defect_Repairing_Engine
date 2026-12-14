"""V0-V5 verification for multi-class candidates (frozen interface v2).

This module implements section 5 of ``docs/interfaces/multiclass-v2.md`` for
``ContractV2`` fixtures.  It reads the frozen contract, the frozen case list, the
optional guest observations, the ``EditManifestV2``, the fixture manifest v2 and
the original/candidate ELF bytes.  It never executes an ELF and never imports
``pipeline.repair``, ``pipeline.analyze`` or ``pipeline.ai``: the candidate is
certified from its bytes and the frozen documents only.

Criteria (the six verdict words still come from ``pipeline.verify.canonical``):

* V0 identity - frozen hashes, document binding, header identity and changed-byte
  coverage;
* V1 structure - ELF shape, unchanged segments/imports, edit replay and reserved
  range bounds;
* V2 valid behaviour - every ``valid`` case matches ``expected_candidate``;
* V3 invalid response - every ``invalid``/``poc`` case matches
  ``expected_candidate``;
* V4 static certificate - the per-primitive capstone certificate from section 5;
* V5 reapply - optional comparison against a supplied reapply artifact.

Rules that are enforced here rather than documented only:

* a criterion is ``pass`` only when its evidence was computed; missing evidence
  (no observations, unreadable stub, unrecognised layout) is ``not_run``;
* a static certificate that contradicts the frozen primitive is ``fail``, an
  unrecognisable layout is ``not_run``, never ``pass``;
* success requires every required row to pass *and* real dynamic observations to
  pass; the verifier refuses to label a candidate ``verified_against_stated_
  criteria`` without them.
"""

from __future__ import annotations

import json
import struct
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP
from jsonschema import Draft202012Validator

from pipeline.verify.canonical import (
    FAIL,
    NOT_RUN,
    PASS,
    VERDICT_VOCABULARY,
    VERIFIED,
    aggregate,
    argv_sha256,
    decode_b64,
    digest,
    evidence_row,
    hex_bytes,
    hex_int,
    sha256_hex,
    utc_now,
)
from pipeline.verify.checks import (
    UnsupportedInput,
    VerifierError,
    compute_coverage,
    validate_document,
)
from pipeline.verify.elf64 import ELF64, EM_X86_64, ET_DYN, ET_EXEC, ELFError
from pipeline.verify.injection import InjectionError, validate_injection

PRODUCED_BY = "pipeline.verify.multiclass"

#: Ordered criterion catalogue.  V5 is optional and can never turn a non-pass
#: into a pass.  V4 is the per-primitive static certificate, not the legacy
#: length-boundary check.
CRITERIA: tuple[tuple[str, bool], ...] = (
    ("V0-identity", True),
    ("V1-structure", True),
    ("V2-valid-behaviour", True),
    ("V3-invalid-response", True),
    ("V4-static-certificate", True),
    ("V5-reapply", False),
)

#: Primitives frozen by the multi-class interface (section 1 and ADR 0005),
#: extended by the #116 non-call instruction guard (ADR 0007 vocabulary).
KNOWN_PRIMITIVES = frozenset(
    {
        "length_guard",
        "null_guard",
        "bypass_call",
        "format_literalize",
        "dsl_site_guard",
        "dsl_instruction_guard",
    }
)
#: Model-authored guards certified generically (dsl-v1), not per-primitive.
DSL_PRIMITIVES = frozenset({"dsl_site_guard"})
#: Primitives whose site must be a 5-byte E8 redirect into the reserved range.
REDIRECT_PRIMITIVES = frozenset({"length_guard", "null_guard", "format_literalize"})
#: #116: non-call instruction guard. The site is an instruction, not a call, and
#: the repair-side certificate travels inside the edit manifest.
INSTRUCTION_GUARD_PRIMITIVES = frozenset({"dsl_instruction_guard"})
INSTRUCTION_GUARD_MANIFEST_KIND = "dsl-instruction-guard-manifest"
INSTRUCTION_GUARD_CERTIFICATE_KIND = "dsl-instruction-guard"

#: #116 P1: the full save/restore trampoline frame is a frozen byte shape.
#: The verifier re-measures these bytes from the candidate, never trusts the
#: repair-side certificate's claims.
TRAMPOLINE_PROLOGUE = bytes.fromhex(
    "9c4157415641554154415341524151415057565553525150"
)
TRAMPOLINE_EPILOGUE = bytes.fromhex(
    "58595a5b5d5e5f41584159415a415b415c415d415e415f9d"
)
TRAMPOLINE_CERTIFICATE_CHECKS = (
    "trampoline_prologue_saves_context",
    "reject_path_restores_context",
)

NOP_SITE = b"\x90" * 5
MAX_CODE_BYTES = 256
MAX_DATA_BYTES = 64

SCOPE_LIMITATION = (
    "verified_against_stated_criteria is scoped to the frozen ContractV2 and "
    "CaseSetV1 of the fixture named in the verdict; it is not a proof of "
    "whole-program correctness or security."
)
OPTIONAL_LIMITATION = (
    "V5 re-apply reproducibility is optional and is reported next to the required "
    "V0-V4 checks; it is not part of the success rule."
)
STATIC_LIMITATION = (
    "V4 is a per-primitive static certificate decoded from the declared stub bytes "
    "with capstone; a required stub fact the certificate cannot evidence is fail, "
    "never a pass and never an honest not_run, and a static pass is not a dynamic "
    "repair proof."
)

_VERDICT_SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "VerdictV1.schema.json"
_DISASSEMBLER: Cs | None = None


@dataclass(frozen=True)
class MulticlassInputs:
    """All verifier inputs for one multi-class candidate, bound by content hash."""

    contract: dict[str, Any]
    cases: dict[str, Any]
    manifest: dict[str, Any]
    fixture_manifest: dict[str, Any]
    original_bytes: bytes
    candidate_bytes: bytes
    contract_sha256: str | None = None
    observations: dict[str, Any] | None = None
    reapply_bytes: bytes | None = None
    #: Raw bytes of cases/cases.json; V0 binds the corpus to the fixture
    #: manifest's recorded cases sha256 (#108).  verified_against_stated_criteria
    #: requires this binding, so None yields an unverified verdict.
    cases_bytes: bytes | None = None


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------
def verify_candidate(
    inputs: MulticlassInputs | dict[str, Any] | None = None,
    *,
    now: str | None = None,
    **fields: Any,
) -> dict[str, Any]:
    """Verify one candidate and return a schema-valid ``VerdictV1`` object.

    ``inputs`` may be a :class:`MulticlassInputs`, a mapping of the same fields,
    or omitted, in which case the fields are passed as keyword arguments.
    ``now`` pins ``produced_at`` for reproducible verdict hashes.  An
    out-of-scope input yields an ``unsupported`` envelope; an internal failure
    yields an ``error`` envelope, so a malformed document never crashes the
    verifier or leaks a success label.
    """
    resolved = _resolve_inputs(inputs, fields)
    original_sha = sha256_hex(resolved.original_bytes)
    candidate_sha = sha256_hex(resolved.candidate_bytes)
    contract_sha = resolved.contract_sha256 or digest(resolved.contract)
    try:
        verdict = _run_checks(resolved, contract_sha, now=now)
    except UnsupportedInput as exc:
        verdict = _not_computed(
            resolved,
            original_sha,
            candidate_sha,
            contract_sha,
            "unsupported",
            str(exc),
            now=now,
        )
    except Exception as exc:  # noqa: BLE001 - the envelope must never leak a crash
        verdict = _not_computed(
            resolved,
            original_sha,
            candidate_sha,
            contract_sha,
            "error",
            f"{type(exc).__name__}: {exc}",
            now=now,
        )
    validate_verdict(verdict)
    return verdict


def _resolve_inputs(
    inputs: MulticlassInputs | dict[str, Any] | None, fields: dict[str, Any]
) -> MulticlassInputs:
    """Normalise the accepted input shapes into one dataclass."""
    if inputs is not None:
        if fields:
            raise TypeError("pass either one MulticlassInputs/mapping or keyword fields, not both")
        if isinstance(inputs, MulticlassInputs):
            return inputs
        if isinstance(inputs, dict):
            return _inputs_from_fields(inputs)
        raise TypeError("verify_candidate input must be a MulticlassInputs or a mapping")
    return _inputs_from_fields(fields)


_REQUIRED_FIELDS = (
    "contract",
    "cases",
    "manifest",
    "fixture_manifest",
    "original_bytes",
    "candidate_bytes",
)
_OPTIONAL_FIELDS = (
    "contract_sha256",
    "observations",
    "reapply_bytes",
    "cases_bytes",
)


def _inputs_from_fields(fields: dict[str, Any]) -> MulticlassInputs:
    """Build and type-check :class:`MulticlassInputs` from a field mapping."""
    unknown = sorted(set(fields) - set(_REQUIRED_FIELDS) - set(_OPTIONAL_FIELDS))
    if unknown:
        raise TypeError("unknown verifier input field(s): " + ", ".join(unknown))
    missing = [name for name in _REQUIRED_FIELDS if name not in fields]
    if missing:
        raise TypeError("missing verifier input field(s): " + ", ".join(missing))
    for name in ("contract", "cases", "manifest", "fixture_manifest"):
        if not isinstance(fields[name], dict):
            raise TypeError(f"{name} must be a mapping")
    for name in ("original_bytes", "candidate_bytes"):
        if not isinstance(fields[name], (bytes, bytearray)):
            raise TypeError(f"{name} must be bytes")
    observations = fields.get("observations")
    if observations is not None and not isinstance(observations, dict):
        raise TypeError("observations must be a mapping or None")
    contract_sha256 = fields.get("contract_sha256")
    if contract_sha256 is not None and not isinstance(contract_sha256, str):
        raise TypeError("contract_sha256 must be a hex string or None")
    reapply_bytes = fields.get("reapply_bytes")
    if reapply_bytes is not None and not isinstance(reapply_bytes, (bytes, bytearray)):
        raise TypeError("reapply_bytes must be bytes or None")
    cases_bytes = fields.get("cases_bytes")
    if cases_bytes is not None and not isinstance(cases_bytes, (bytes, bytearray)):
        raise TypeError("cases_bytes must be bytes or None")
    return MulticlassInputs(
        contract=fields["contract"],
        cases=fields["cases"],
        manifest=fields["manifest"],
        fixture_manifest=fields["fixture_manifest"],
        original_bytes=bytes(fields["original_bytes"]),
        candidate_bytes=bytes(fields["candidate_bytes"]),
        contract_sha256=contract_sha256,
        observations=observations,
        reapply_bytes=None if reapply_bytes is None else bytes(reapply_bytes),
        cases_bytes=None if cases_bytes is None else bytes(cases_bytes),
    )


def _offset_to_vaddr(elf: ELF64, offset: int, size: int) -> int:
    """Map one file offset back to the linked vaddr of a PT_LOAD mapping."""
    for segment in elf.load_segments():
        start = segment.p_offset
        end = segment.p_offset + segment.p_filesz
        if start <= offset and offset + size <= end:
            return segment.p_vaddr + (offset - start)
    raise ValueError(f"file offset 0x{offset:x}+{size} is not inside a PT_LOAD")


def _instruction_guard_inputs(
    inputs: MulticlassInputs,
    original: ELF64,
    candidate: ELF64 | None,
    contract_sha: str,
) -> MulticlassInputs:
    """Derive the call-site-shaped layout view for a #116 instruction guard.

    The repair-side manifest describes a non-call site: the site redirect is an
    E9 jump, the cave holds the replayed instruction + guard, and the certificate
    lives in the manifest. The verifier re-measures every derived field from the
    ELF bytes and the edits; nothing here is trusted as a verdict. V4 matches the
    repair-side certificate against these re-measured facts.
    """
    manifest = inputs.manifest
    fixture = inputs.fixture_manifest
    injection = manifest.get("injection")
    if injection is not None:
        injected_vaddr = int(injection["injected"]["p_vaddr"], 16)
        injected_end = injected_vaddr + int(injection["injected"]["p_memsz"])
        reserved_end = f"0x{injected_end:x}"
        injected_offset = int(injection["injected"]["p_offset"], 16)
    else:
        reserved_end = fixture["reserved_range"]["end"]
        injected_vaddr = None
        injected_offset = None
    cave_vaddr = hex_int(manifest["cave_vaddr"], "cave_vaddr")
    edits: list[dict[str, Any]] = []
    patch_edit: dict[str, Any] | None = None
    stub_edit: dict[str, Any] | None = None
    for edit in manifest["edits"]:
        offset = edit["offset"]
        size = edit["length"]
        if (
            injected_vaddr is not None
            and injected_offset is not None
            and edit["name"] == "stub_code"
        ):
            vaddr = injected_vaddr + (offset - injected_offset)
        else:
            vaddr = _offset_to_vaddr(original, offset, size)
        mapped = {
            "name": edit["name"],
            "purpose": edit["purpose"],
            "file_offset": f"0x{offset:x}",
            "size": size,
            "vaddr": f"0x{vaddr:x}",
            "original_bytes": edit["preimage"],
            "patch_bytes": edit["postimage"],
        }
        edits.append(mapped)
        if edit["name"] == "patch_site":
            patch_edit = mapped
        elif edit["name"] == "stub_code":
            stub_edit = mapped
    if patch_edit is None or stub_edit is None:
        raise ValueError("instruction guard manifest is missing the patch_site/stub_code edits")
    stub_offset = hex_int(stub_edit["file_offset"], "stub_code.file_offset")
    stub_size = stub_edit["size"]
    blob = inputs.candidate_bytes[stub_offset : stub_offset + stub_size]
    message = manifest["guard"]["message"].encode("utf-8")
    # #223/#223b: a continue reject stores no message bytes; a continue_stdout
    # reject writes the contract message to stdout and keeps the message tail.
    # The frozen terminate shape keeps its message tail unchanged as well.
    reject_mode = _manifest_reject_mode(manifest)
    if reject_mode in ("continue", "error_branch"):
        data_size = 0
        code_size = stub_size
    else:
        data_size = len(message)
        if data_size >= stub_size:
            raise ValueError("instruction guard cave is too small for its guard message")
        code_size = stub_size - data_size
    data_vaddr = f"0x{cave_vaddr + code_size:x}"
    view: dict[str, Any] = {
        "schema_version": 2,
        "kind": INSTRUCTION_GUARD_MANIFEST_KIND,
        "primitive": manifest["primitive"],
        "certificate": manifest["certificate"],
        "site_kind": manifest.get("site_kind"),
        "instruction_form": manifest.get("instruction_form"),
        "instruction_hex": manifest.get("instruction_hex"),
        "site_vaddr": manifest["site_vaddr"],
        "cave_vaddr": manifest["cave_vaddr"],
        "guard": manifest["guard"],
        "injection": injection,
        "original": {
            "sha256": manifest["original_sha256"],
            "size": fixture["binary"]["size"],
            "entry": f"0x{original.e_entry:x}",
        },
        "preview": {"candidate_sha256_if_applied": manifest["candidate_sha256"]},
        "edits": edits,
        "patch_site": {
            "vaddr": manifest["site_vaddr"],
            "file_offset": patch_edit["file_offset"],
            "size": 5,
            "original_bytes": patch_edit["original_bytes"],
            "patch_bytes": patch_edit["patch_bytes"],
            "purpose": patch_edit["purpose"],
        },
        "cave": {
            "vaddr": manifest["cave_vaddr"],
            "file_offset": stub_edit["file_offset"],
            "total_size": stub_size,
            "code_size": code_size,
            "data_size": data_size,
            "data_vaddr": data_vaddr,
            "reserved_end": reserved_end,
        },
        "stub": {
            "entry_vaddr": manifest["cave_vaddr"],
            "blob": blob.hex(),
            "blob_sha256": sha256_hex(blob),
            "code_size": code_size,
            "data_size": data_size,
            "data_vaddr": data_vaddr,
            "labels": {},
        },
    }
    return replace(inputs, manifest=view)


def _run_checks(
    inputs: MulticlassInputs, contract_sha: str, *, now: str | None = None
) -> dict[str, Any]:
    """Run V0-V5 and build the schema-shaped verdict; never label success alone."""
    _validate_inputs(inputs)
    original = _parse_original(inputs.original_bytes)
    candidate, candidate_error = _parse_candidate(inputs.candidate_bytes)
    if _is_instruction_guard_manifest(inputs.manifest):
        # #116: the instruction guard is re-expressed as the call-site layout the
        # shared V0/V1 checks understand; V4 dispatches on the primitive.
        inputs = _instruction_guard_inputs(inputs, original, candidate, contract_sha)
    observed, duplicate_ids, observations_present = _observed_case_map(inputs.observations)

    rows: list[dict[str, Any]] = []
    notes: list[str] = []

    row, identity_notes, bound = _check_identity(
        inputs,
        original,
        candidate,
        observed,
        duplicate_ids,
        observations_present,
        contract_sha,
    )
    rows.append(row)
    notes.extend(identity_notes)

    row, structure_notes = _check_structure(inputs, original, candidate, candidate_error)
    rows.append(row)
    notes.extend(structure_notes)

    row, valid_notes = _check_valid(inputs, observed, observations_present)
    rows.append(row)
    notes.extend(valid_notes)

    row, invalid_notes = _check_invalid(inputs, observed, observations_present)
    rows.append(row)
    notes.extend(invalid_notes)

    row, certificate_notes = _check_static_certificate(inputs, original, candidate)
    rows.append(row)
    notes.extend(certificate_notes)

    candidate_sha = sha256_hex(inputs.candidate_bytes)
    row, reapply_notes = _check_reapply(inputs, candidate_sha)
    rows.append(row)
    notes.extend(reapply_notes)

    verdict = _decide(rows, bound=bound)
    if verdict == VERIFIED and not _dynamic_pass(rows, observations_present):
        raise VerifierError(
            "refusing verified_against_stated_criteria without passing dynamic observations"
        )
    return {
        "schema_version": 1,
        "verdict": verdict,
        "original_sha256": sha256_hex(inputs.original_bytes),
        "candidate_sha256": candidate_sha,
        "contract_sha256": contract_sha,
        "cases_sha256": (None if inputs.cases_bytes is None else sha256_hex(inputs.cases_bytes)),
        "fixture_revision": inputs.fixture_manifest.get("revision"),
        "criteria": rows,
        "coverage": compute_coverage(inputs.cases, observed, rows),
        "limitations": _limitations(rows, notes),
        "produced_at": now or utc_now(),
        "produced_by": PRODUCED_BY,
    }


def _dynamic_pass(rows: list[dict[str, Any]], observations_present: bool) -> bool:
    """Return true only when real observations passed V2 and V3."""
    statuses = {row["id"]: row["status"] for row in rows}
    return (
        observations_present
        and statuses.get("V2-valid-behaviour") == PASS
        and statuses.get("V3-invalid-response") == PASS
    )


def _limitations(rows: list[dict[str, Any]], notes: list[str]) -> list[str]:
    """Assemble the deterministic limitations list in a fixed order."""
    limitations = [SCOPE_LIMITATION, OPTIONAL_LIMITATION, STATIC_LIMITATION]
    limitations.extend(notes)
    optional_failed = [row["id"] for row in rows if not row["required"] and row["status"] == FAIL]
    if optional_failed:
        limitations.append("optional check(s) failed: " + ", ".join(optional_failed))
    return limitations


def _decide(rows: list[dict[str, Any]], *, bound: bool) -> str:
    """Return the verdict label from required-check statuses and hash binding."""
    required = [row for row in rows if row["required"]]
    if any(row["status"] == FAIL for row in required):
        return "rejected"
    if any(row["status"] != PASS for row in required):
        return "unverified"
    if not bound:
        return "unverified"
    return VERIFIED


def _not_computed(
    inputs: MulticlassInputs,
    original_sha: str,
    candidate_sha: str,
    contract_sha: str | None,
    outcome: str,
    reason: str,
    *,
    now: str | None = None,
) -> dict[str, Any]:
    """Build an unsupported/error envelope with every criterion explicitly not_run."""
    rows = [evidence_row(criterion_id, required, NOT_RUN) for criterion_id, required in CRITERIA]
    return {
        "schema_version": 1,
        "verdict": outcome,
        "original_sha256": original_sha,
        "candidate_sha256": candidate_sha,
        "contract_sha256": contract_sha,
        "cases_sha256": (None if inputs.cases_bytes is None else sha256_hex(inputs.cases_bytes)),
        "fixture_revision": (
            inputs.fixture_manifest.get("revision")
            if isinstance(inputs.fixture_manifest, dict)
            else None
        ),
        "criteria": rows,
        "coverage": {
            "cases_total": _case_count(inputs.cases),
            "cases_run": 0,
            "unmeasured": [criterion_id for criterion_id, _ in CRITERIA],
        },
        "limitations": [SCOPE_LIMITATION, f"{outcome}: {reason}"],
        "produced_at": now or utc_now(),
        "produced_by": PRODUCED_BY,
    }


def _case_count(cases: Any) -> int:
    """Return the corpus case count when the document is usable, else 0."""
    if not isinstance(cases, dict):
        return 0
    items = cases.get("cases")
    return len(items) if isinstance(items, list) else 0


def _assert_verdict_valid(verdict: dict[str, Any]) -> None:
    """Enforce the success rule and the frozen VerdictV1 schema; raises if invalid."""
    if verdict.get("verdict") not in VERDICT_VOCABULARY:
        raise VerifierError(f"verdict {verdict.get('verdict')!r} is outside the vocabulary")
    rows = verdict.get("criteria", [])
    for row in rows:
        if row.get("status") in (PASS, FAIL) and row.get("evidence_sha256") is None:
            raise VerifierError(f"{row.get('id')} is {row.get('status')} without an evidence hash")
        if row.get("status") == NOT_RUN and row.get("evidence_sha256") is not None:
            raise VerifierError(f"{row.get('id')} is not_run with an evidence hash")
    if verdict.get("verdict") == VERIFIED:
        required = [row for row in rows if row.get("required")]
        if not required or any(row.get("status") != PASS for row in required):
            raise VerifierError("refusing to return success without every required check passing")
        statuses = {row["id"]: row["status"] for row in rows}
        if (
            statuses.get("V2-valid-behaviour") != PASS
            or statuses.get("V3-invalid-response") != PASS
        ):
            raise VerifierError("refusing success without passing dynamic observations")
        coverage = verdict.get("coverage", {})
        if coverage.get("cases_run") != coverage.get("cases_total"):
            raise VerifierError(
                "refusing success when the observations do not cover every corpus case"
            )
    schema = json.loads(_VERDICT_SCHEMA.read_text(encoding="utf-8"))
    errors = sorted(Draft202012Validator(schema).iter_errors(verdict), key=str)
    if errors:
        raise VerifierError(f"VerdictV1 schema validation failed: {errors[0].message}")


def validate_verdict(verdict: dict[str, Any]) -> None:
    """Enforce the success rule and the frozen VerdictV1 schema; raises if invalid.

    #108 review: a malformed verdict is a verifier bug, not a document to hand
    out. Validation raises; the CLI write boundary converts the raise into a
    separate {status:error,error:...} document (ADR-0010).
    """
    _assert_verdict_valid(verdict)


# ---------------------------------------------------------------------------
# Input validation and parsing
# ---------------------------------------------------------------------------
def _is_instruction_guard_manifest(manifest: dict[str, Any]) -> bool:
    """Return true for the #116 non-call instruction-guard edit manifest."""
    return manifest.get("kind") == INSTRUCTION_GUARD_MANIFEST_KIND


def _validate_inputs(inputs: MulticlassInputs) -> None:
    """Validate every input document and bind the frozen documents together."""
    if inputs.contract.get("schema_version") != 2:
        raise UnsupportedInput(
            "contract schema_version is not 2; use the legacy verifier for ContractV1"
        )
    validate_document(inputs.contract, "ContractV2", "contract")
    validate_document(inputs.cases, "CaseSetV1", "cases")
    instruction_manifest = _is_instruction_guard_manifest(inputs.manifest)
    if instruction_manifest:
        # #116: a non-call-site repair has its own repair-side manifest kind. The
        # verifier validates it against its own frozen schema and then re-derives
        # the call-site layout facts from the edits (never trusts the manifest).
        validate_document(
            inputs.manifest, "InstructionGuardManifestV1", "instruction guard manifest"
        )
    else:
        validate_document(inputs.manifest, "EditManifestV2", "manifest")
    validate_document(inputs.fixture_manifest, "FixtureManifestV2", "fixture manifest")
    if inputs.observations is not None:
        validate_document(inputs.observations, "ObservationV1", "observations")

    documents = {
        "contract": inputs.contract,
        "cases": inputs.cases,
        "fixture manifest": inputs.fixture_manifest,
    }
    if not instruction_manifest:
        documents["manifest"] = inputs.manifest
    fixture_id = inputs.fixture_manifest["fixture_id"]
    for label, document in documents.items():
        if document["fixture_id"] != fixture_id:
            raise UnsupportedInput(
                f"{label} fixture_id {document['fixture_id']!r} does not match {fixture_id!r}"
            )
    if inputs.contract["defect_class"] != inputs.fixture_manifest["defect_class"]:
        raise UnsupportedInput("contract and fixture manifest declare different classes")
    if inputs.contract["cwe"] != inputs.fixture_manifest["cwe"]:
        raise UnsupportedInput("contract and fixture manifest declare different CWEs")
    if not instruction_manifest:
        if inputs.manifest["defect_class"] != inputs.contract["defect_class"]:
            raise UnsupportedInput("manifest defect_class does not match the contract")
    if inputs.contract["binary_sha256"] != inputs.fixture_manifest["binary"]["sha256"]:
        raise UnsupportedInput(
            "contract binary_sha256 does not match the fixture manifest binary hash"
        )

    primitive = inputs.manifest["primitive"]
    if primitive not in KNOWN_PRIMITIVES:
        raise UnsupportedInput(f"primitive {primitive!r} has no static certificate")
    if primitive not in DSL_PRIMITIVES:
        if primitive not in inputs.contract["allowed_edits"]["primitives"]:
            raise UnsupportedInput(f"primitive {primitive!r} is not allowed by the contract")
        if primitive not in inputs.fixture_manifest["repair"]["primitives"]:
            raise UnsupportedInput(
                f"primitive {primitive!r} is not declared by the fixture manifest"
            )
    if instruction_manifest:
        # The manifest is bound by content to the two ELF images it was built
        # from; the cave must stay inside the frozen reserved range.
        if inputs.manifest["original_sha256"] != sha256_hex(inputs.original_bytes):
            raise UnsupportedInput(
                "instruction guard manifest original_sha256 does not match the original ELF bytes"
            )
        if inputs.manifest["candidate_sha256"] != sha256_hex(inputs.candidate_bytes):
            raise UnsupportedInput(
                "instruction guard manifest candidate_sha256 does not match the candidate ELF bytes"
            )
        cave_vaddr = hex_int(inputs.manifest["cave_vaddr"], "cave_vaddr")

        if inputs.manifest.get("injection") is None:
            reserved_start = hex_int(
                inputs.fixture_manifest["reserved_range"]["start"],
                "reserved_range.start",
            )
            reserved_end = hex_int(
                inputs.fixture_manifest["reserved_range"]["end"],
                "reserved_range.end",
            )
            if not reserved_start <= cave_vaddr < reserved_end:
                raise UnsupportedInput(
                    "instruction guard cave is outside the fixture reserved range"
                )
    declared = inputs.fixture_manifest["repair"].get("static_certificate")
    if declared is not None and declared not in KNOWN_PRIMITIVES:
        raise UnsupportedInput(
            f"fixture static_certificate {declared!r} has no verifier certificate"
        )


def _parse_original(original_bytes: bytes) -> ELF64:
    """Parse the frozen original; a non-ELF64 image is unsupported input."""
    try:
        original = ELF64.from_bytes(original_bytes, source="original ELF")
    except ELFError as exc:
        raise UnsupportedInput(f"original ELF is outside scope: {exc}") from exc
    if original.e_type != ET_EXEC or original.e_machine != EM_X86_64:
        raise UnsupportedInput("original ELF is not an ELF64 x86-64 ET_EXEC image")
    return original


def _parse_candidate(candidate_bytes: bytes) -> tuple[ELF64 | None, str | None]:
    """Parse the candidate; malformed bytes are a check failure, not a crash."""
    try:
        return ELF64.from_bytes(candidate_bytes, source="candidate ELF"), None
    except ELFError as exc:
        return None, str(exc)


def _observed_case_map(
    observations: dict[str, Any] | None,
) -> tuple[dict[str, dict[str, Any]], bool, bool]:
    """Index observations by case id; report duplicates and whether any exist."""
    if observations is None:
        return {}, False, False
    observed: dict[str, dict[str, Any]] = {}
    duplicates = False
    for case in observations["cases"]:
        case_id = case["id"]
        if case_id in observed:
            duplicates = True
        observed[case_id] = case
    return observed, duplicates, True


# ---------------------------------------------------------------------------
# V0 - identity
# ---------------------------------------------------------------------------
def _check_identity(
    inputs: MulticlassInputs,
    original: ELF64,
    candidate: ELF64 | None,
    observed: dict[str, dict[str, Any]],
    duplicate_ids: bool,
    observations_present: bool,
    contract_sha: str,
) -> tuple[dict[str, Any], list[str], bool]:
    """V0: frozen hashes, document binding, headers and changed-byte coverage."""
    original_sha = sha256_hex(inputs.original_bytes)
    candidate_sha = sha256_hex(inputs.candidate_bytes)
    manifest_original = inputs.manifest["original"]
    preview = inputs.manifest.get("preview") or {}
    preview_sha = preview.get("candidate_sha256_if_applied")
    corpus = {case["id"]: case for case in inputs.cases["cases"]}

    expected_cases_sha = None
    cases_record = inputs.fixture_manifest.get("cases")
    if isinstance(cases_record, dict):
        expected_cases_sha = cases_record.get("sha256")
    checks: dict[str, bool | None] = {
        "original_matches_contract": original_sha == inputs.contract["binary_sha256"],
        "original_matches_fixture_manifest": (
            original_sha == inputs.fixture_manifest["binary"]["sha256"]
            and len(inputs.original_bytes) == inputs.fixture_manifest["binary"]["size"]
        ),
        "contract_matches_fixture_manifest": (
            inputs.contract["binary_sha256"] == inputs.fixture_manifest["binary"]["sha256"]
        ),
        "original_matches_manifest": (
            original_sha == manifest_original["sha256"]
            and len(inputs.original_bytes) == manifest_original["size"]
        ),
        "candidate_matches_manifest_preview": (
            None if preview_sha is None else candidate_sha == preview_sha
        ),
    }
    unknown_ids: list[str] = []
    argv_mismatch: list[str] = []
    if observations_present:
        checks["candidate_matches_observations"] = (
            candidate_sha == inputs.observations["binary"]["sha256"]  # type: ignore[index]
        )
        unknown_ids = sorted(set(observed) - set(corpus))
        checks["observation_ids_known"] = not unknown_ids and not duplicate_ids
        argv_mismatch = sorted(
            case_id
            for case_id, observed_case in observed.items()
            if case_id in corpus
            and observed_case.get("argv_sha256") != argv_sha256(corpus[case_id]["argv"])
        )
        checks["observation_argv_matches_corpus"] = not argv_mismatch
    manifest_contract = inputs.manifest.get("contract")
    if manifest_contract is not None:
        checks["manifest_contract_matches"] = (
            None if inputs.contract_sha256 is None else manifest_contract["sha256"] == contract_sha
        )

    same_size = len(inputs.original_bytes) == len(inputs.candidate_bytes)
    injection_result = None
    injection_error: str | None = None
    if candidate is not None:
        try:
            injection_result = validate_injection(
                original,
                candidate,
                inputs.manifest,
                inputs.original_bytes,
                inputs.candidate_bytes,
            )
        except (InjectionError, IndexError, KeyError, TypeError, ValueError) as exc:
            injection_error = str(exc)
    changed_count: int | None = None
    uncovered: list[int] = []
    if candidate is None:
        checks["headers_byte_identical"] = None
        checks["changed_bytes_covered_by_edits"] = None
    elif injection_result is not None:
        checks.update(injection_result.checks)
        checks["headers_byte_identical"] = (
            injection_result.checks["injection_header_unchanged"]
            and injection_result.checks["injection_single_phdr_delta"]
        )
        changed = [
            offset
            for offset, (before, after) in enumerate(
                zip(inputs.original_bytes, inputs.candidate_bytes, strict=False)
            )
            if before != after
        ]
        changed_count = len(changed)
        allowed: set[int] = set()
        for edit in inputs.manifest["edits"]:
            offset = hex_int(edit["file_offset"], "edits[].file_offset")
            size = edit["size"]
            allowed.update(range(offset, offset + size))
        phdr_index = int(inputs.manifest["injection"]["phdr_index"])
        phdr_offset = original.e_phoff + phdr_index * original.e_phentsize
        allowed.update(range(phdr_offset, phdr_offset + original.e_phentsize))
        uncovered = [offset for offset in changed if offset not in allowed]
        checks["changed_bytes_covered_by_edits"] = not uncovered
    elif injection_error is not None:
        checks["injection_declared"] = False
        checks["injection_error"] = False
        checks["headers_byte_identical"] = False
        checks["changed_bytes_covered_by_edits"] = False
    else:
        checks["headers_byte_identical"] = (
            same_size
            and original.header_without_entry() == candidate.header_without_entry()
            and original.program_header_bytes() == candidate.program_header_bytes()
            and original.section_header_bytes() == candidate.section_header_bytes()
        )
        changed: list[int] = []
        if same_size:
            changed = [
                offset
                for offset, (before, after) in enumerate(
                    zip(inputs.original_bytes, inputs.candidate_bytes, strict=True)
                )
                if before != after
            ]
            changed_count = len(changed)
        allowed: set[int] = set()
        for edit in inputs.manifest["edits"]:
            try:
                offset = hex_int(edit["file_offset"], "edits[].file_offset")
                size = edit["size"]
            except (KeyError, TypeError, ValueError):
                checks["changed_bytes_covered_by_edits"] = False
                break
            allowed.update(range(offset, offset + size))
        else:
            uncovered = [offset for offset in changed if offset not in allowed]
            checks["changed_bytes_covered_by_edits"] = same_size and not uncovered

    if inputs.cases_bytes is not None:
        # #108: bind the corpus bytes to the fixture manifest's recorded cases
        # sha256. A mismatch is a V0 fail; a fixture manifest that records no
        # cases hash cannot bind and is treated as missing evidence.
        checks["cases_matches_fixture_manifest"] = (
            isinstance(expected_cases_sha, str)
            and sha256_hex(inputs.cases_bytes) == expected_cases_sha
        )
    else:
        # #108: without the raw corpus bytes V0 cannot bind the frozen case set.
        # The check is not_run and the success binding below stays false, so a
        # caller that only passes the parsed document can never get verified.
        checks["cases_matches_fixture_manifest"] = None
    status = _combine(checks)
    cases_bound = checks["cases_matches_fixture_manifest"] is True
    bound = bool(
        cases_bound
        and checks["original_matches_contract"]
        and checks["original_matches_fixture_manifest"]
        and checks["contract_matches_fixture_manifest"]
        and checks["original_matches_manifest"]
        and checks["candidate_matches_manifest_preview"] is True
        and (not observations_present or checks["candidate_matches_observations"] is True)
    )
    evidence = {
        "checks": checks,
        "original_sha256": original_sha,
        "candidate_sha256": candidate_sha,
        "contract_sha256": contract_sha,
        "contract_binary_sha256": inputs.contract["binary_sha256"],
        "fixture_binary_sha256": inputs.fixture_manifest["binary"]["sha256"],
        "manifest_original_sha256": manifest_original["sha256"],
        "manifest_preview_sha256": preview_sha,
        "observations_present": observations_present,
        "observations_binary_sha256": (
            inputs.observations["binary"]["sha256"] if observations_present else None
        ),
        "cases_sha256": (None if inputs.cases_bytes is None else sha256_hex(inputs.cases_bytes)),
        "fixture_cases_sha256": expected_cases_sha,
        "cases_bound": cases_bound,
        "changed_byte_count": changed_count,
        "uncovered_offsets": [f"0x{offset:x}" for offset in uncovered[:32]],
        "uncovered_offset_count": len(uncovered),
        "unknown_observation_ids": unknown_ids,
        "duplicate_observation_ids": duplicate_ids,
        "argv_mismatch_case_ids": argv_mismatch,
    }
    notes = _check_notes("V0-identity", checks)
    if inputs.cases_bytes is None:
        notes.append("V0 cases binding not_run: raw cases bytes were not supplied")
    elif checks["cases_matches_fixture_manifest"] is not True:
        notes.append("V0 cases binding fail: cases bytes do not match the fixture manifest")
    return evidence_row("V0-identity", True, status, evidence), notes, bound


# ---------------------------------------------------------------------------
# V1 - structure
# ---------------------------------------------------------------------------
def _is_inplace_literalize_manifest(manifest: dict[str, Any]) -> bool:
    """Return true for the #150-followup in-place literalize manifest (#206)."""
    if manifest.get("primitive") != "format_literalize":
        return False
    edits = manifest.get("edits")
    if not isinstance(edits, list):
        return False
    names = {edit.get("name") for edit in edits if isinstance(edit, dict)}
    return bool(names & {"literal_constant", "format_load_window", "call_target"})


def _inplace_structure(
    inputs: MulticlassInputs, original: ELF64, candidate: ELF64
) -> tuple[dict[str, Any], list[str]]:
    """V1 for in-place literalize: no cave/redirect, edits replayed in place."""
    manifest = inputs.manifest
    fixture = inputs.fixture_manifest
    patch_site = manifest["patch_site"]
    defect_site = fixture["defect_site"]
    patch_vaddr = hex_int(patch_site["vaddr"], "patch_site.vaddr")
    patch_offset = hex_int(patch_site["file_offset"], "patch_site.file_offset")
    declared_original = hex_bytes(patch_site["original_bytes"], "patch_site.original_bytes")
    declared_patch = hex_bytes(patch_site["patch_bytes"], "patch_site.patch_bytes")
    defect_vaddr = hex_int(defect_site["address"], "defect_site.address")
    defect_bytes = hex_bytes(defect_site["bytes"], "defect_site.bytes")
    original_loads = original.load_segments()
    candidate_loads = candidate.load_segments()
    checks: dict[str, bool | None] = {
        "candidate_is_elf64_x86_64_exec": (
            candidate.e_type == ET_EXEC and candidate.e_machine == EM_X86_64
        ),
        "entry_unchanged": candidate.e_entry == original.e_entry,
        "pt_load_count_unchanged": len(original_loads) == len(candidate_loads),
        "pt_load_segments_unchanged": (
            [_segment_tuple(segment) for segment in original_loads]
            == [_segment_tuple(segment) for segment in candidate_loads]
        ),
        "no_wx_segments": all(
            not (segment.writable and segment.executable) for segment in candidate_loads
        ),
        "dynamic_imports_unchanged": original.dynamic_needed() == candidate.dynamic_needed(),
        "no_cave_and_no_stub": (manifest.get("cave") is None and manifest.get("stub") is None),
        "patch_site_size_is_five": patch_site["size"] == 5
        and len(declared_original) == 5
        and len(declared_patch) == 5,
        "patch_site_original_bytes_match": (
            inputs.original_bytes[patch_offset : patch_offset + 5] == declared_original
        ),
        "patch_site_patch_bytes_match": (
            inputs.candidate_bytes[patch_offset : patch_offset + 5] == declared_patch
        ),
        "defect_site_matches_fixture": (
            patch_vaddr == defect_vaddr
            and declared_original == defect_bytes
            and inputs.original_bytes[patch_offset : patch_offset + len(defect_bytes)]
            == defect_bytes
        ),
        "defect_site_is_call": bool(defect_bytes and defect_bytes[0] == 0xE8),
    }
    checks["no_text_relocations"] = not [
        (name, offset)
        for name, offset in candidate.relocation_offsets()
        if candidate.vaddr_in_executable(offset)
    ]
    original_len = len(inputs.original_bytes)
    candidate_len = len(inputs.candidate_bytes)
    forward = bytearray(inputs.original_bytes)
    inverse = bytearray(inputs.candidate_bytes)
    preimages = postimages = mappings = sizes = applied = True
    allowed: set[int] = set()
    for edit in manifest["edits"]:
        try:
            offset = hex_int(edit["file_offset"], "edits[].file_offset")
            vaddr = hex_int(edit["vaddr"], "edits[].vaddr")
            size = edit["size"]
            before = hex_bytes(edit["original_bytes"], "edits[].original_bytes")
            after = hex_bytes(edit["patch_bytes"], "edits[].patch_bytes")
        except (KeyError, TypeError, ValueError):
            sizes = preimages = postimages = mappings = applied = False
            continue
        if size != len(before) or size != len(after):
            sizes = applied = False
            continue
        if offset < 0 or offset + size > original_len or offset + size > candidate_len:
            preimages = postimages = mappings = applied = False
            continue
        allowed.update(range(offset, offset + size))
        if inputs.original_bytes[offset : offset + size] != before:
            preimages = False
        if inputs.candidate_bytes[offset : offset + size] != after:
            postimages = False
        if not _maps_to(candidate, vaddr, size, offset):
            mappings = False
        forward[offset : offset + size] = after
        inverse[offset : offset + size] = inputs.original_bytes[offset : offset + size]
    checks["edit_sizes_consistent"] = sizes
    checks["edit_preimages_match_original"] = preimages
    checks["edit_postimages_match_candidate"] = postimages
    checks["edit_vaddrs_map_to_file_offsets"] = mappings
    checks["applied_edits_reproduce_candidate"] = (
        applied
        and original_len == candidate_len
        and sha256_hex(bytes(forward)) == sha256_hex(inputs.candidate_bytes)
    )
    checks["inverse_edits_restore_original"] = (
        applied
        and original_len == candidate_len
        and sha256_hex(bytes(inverse)) == sha256_hex(inputs.original_bytes)
    )
    changed = {
        index
        for index, (before, after) in enumerate(
            zip(inputs.original_bytes, inputs.candidate_bytes, strict=True)
        )
        if before != after
    }
    checks["changed_bytes_covered_by_edits"] = not (changed - allowed)
    status = _combine(checks)
    evidence = {
        "checks": checks,
        "inplace": True,
        "patch_site": {
            "vaddr": f"0x{patch_vaddr:x}",
            "file_offset": f"0x{patch_offset:x}",
            "declared_original": declared_original.hex(),
            "declared_patch": declared_patch.hex(),
        },
    }
    return evidence_row("V1-structure", True, status, evidence), _check_notes(
        "V1-structure", checks
    )


def _check_structure(
    inputs: MulticlassInputs,
    original: ELF64,
    candidate: ELF64 | None,
    candidate_error: str | None,
) -> tuple[dict[str, Any], list[str]]:
    """V1: ELF shape, fixed headers, no new imports, edit replay and range bounds."""
    if candidate is None:
        evidence = {"candidate_parse_error": candidate_error}
        note = (
            f"V1-structure fail: candidate is not a readable ELF64 x86-64 image ({candidate_error})"
        )
        return evidence_row("V1-structure", True, FAIL, evidence), [note]

    manifest = inputs.manifest
    fixture = inputs.fixture_manifest
    primitive = manifest["primitive"]
    if _is_inplace_literalize_manifest(manifest):
        return _inplace_structure(inputs, original, candidate)
    try:
        injection_result = validate_injection(
            original, candidate, manifest, inputs.original_bytes, inputs.candidate_bytes
        )
    except (InjectionError, IndexError, KeyError, TypeError, ValueError) as exc:
        return evidence_row(
            "V1-structure", True, FAIL, {"injection_error": str(exc)}
        ), [f"V1-structure fail: declared injection is unusable ({exc})"]
    raw_injection = manifest.get("injection")
    try:
        if raw_injection is not None:
            reserved_start = int(raw_injection["injected"]["p_vaddr"], 16)
            reserved_end = reserved_start + int(raw_injection["injected"]["p_memsz"])
        else:
            reserved_start = hex_int(
                fixture["reserved_range"]["start"], "reserved_range.start"
            )
            reserved_end = hex_int(
                fixture["reserved_range"]["end"], "reserved_range.end"
            )
        patch_site = manifest["patch_site"]
        if not isinstance(patch_site, dict):
            raise ValueError("patch_site is null")
        patch_vaddr = hex_int(patch_site["vaddr"], "patch_site.vaddr")
        patch_offset = hex_int(patch_site["file_offset"], "patch_site.file_offset")
        patch_size = patch_site["size"]
        declared_original = hex_bytes(patch_site["original_bytes"], "patch_site.original_bytes")
        declared_patch = hex_bytes(patch_site["patch_bytes"], "patch_site.patch_bytes")
        if primitive in INSTRUCTION_GUARD_PRIMITIVES:
            # #116: the defect is a non-call instruction declared in the frozen
            # contract (FixtureManifestV2.defect_site only models call sites).
            instruction = inputs.contract["stated_criteria"]["parameters"]["defect_instruction"]
            defect_vaddr = hex_int(instruction["address"], "defect_instruction.address")
            defect_bytes = hex_bytes(instruction["bytes"], "defect_instruction.bytes")
        else:
            defect_site = fixture["defect_site"]
            defect_vaddr = hex_int(defect_site["address"], "defect_site.address")
            defect_bytes = hex_bytes(defect_site["bytes"], "defect_site.bytes")
    except (KeyError, TypeError, ValueError) as exc:
        evidence = {"manifest_error": str(exc)}
        note = f"V1-structure fail: manifest patch site is not usable ({exc})"
        return evidence_row("V1-structure", True, FAIL, evidence), [note]

    if injection_result is not None:
        reserved_start = injection_result.injected.p_vaddr
        reserved_end = (
            injection_result.injected.p_vaddr + injection_result.injected.p_memsz
        )

    original_loads = original.load_segments()
    candidate_loads = candidate.load_segments()
    checks: dict[str, bool | None] = {
        "candidate_is_elf64_x86_64_exec": (
            candidate.e_type == ET_EXEC and candidate.e_machine == EM_X86_64
        ),
        "entry_unchanged": candidate.e_entry == original.e_entry,
        "manifest_entry_matches_original": (
            hex_int(manifest["original"]["entry"], "original.entry") == original.e_entry
        ),
        "pt_load_count_unchanged": (
            injection_result.checks["injection_load_count"]
            if injection_result is not None
            else len(original_loads) == len(candidate_loads)
        ),
        "pt_load_segments_unchanged": (
            injection_result.checks["injection_single_phdr_delta"]
            if injection_result is not None
            else (
                [_segment_tuple(segment) for segment in original_loads]
                == [_segment_tuple(segment) for segment in candidate_loads]
            )
        ),
        "no_wx_segments": all(
            not (segment.writable and segment.executable) for segment in candidate_loads
        ),
        "dynamic_section_unchanged": (
            _section_bytes(original, ".dynamic") == _section_bytes(candidate, ".dynamic")
        ),
        "dynsym_section_unchanged": (
            _section_bytes(original, ".dynsym") == _section_bytes(candidate, ".dynsym")
        ),
        "dynstr_section_unchanged": (
            _section_bytes(original, ".dynstr") == _section_bytes(candidate, ".dynstr")
        ),
        "dynamic_imports_unchanged": (original.dynamic_needed() == candidate.dynamic_needed()),
    }
    if injection_result is not None:
        checks.update(injection_result.checks)
    text_relocations = [
        (name, offset)
        for name, offset in candidate.relocation_offsets()
        if candidate.vaddr_in_executable(offset)
    ]
    checks["no_text_relocations"] = not text_relocations

    patch_segment = candidate.segment_for_vaddr(patch_vaddr, patch_size or 0)
    checks["patch_site_size_is_five"] = (
        patch_size == 5 and len(declared_original) == 5 and len(declared_patch) == 5
    )
    checks["patch_site_maps_to_file_offset"] = _maps_to(
        candidate, patch_vaddr, patch_size or 0, patch_offset
    )
    checks["patch_site_inside_executable_segment"] = (
        patch_segment is not None and patch_segment.executable
    )
    checks["patch_site_original_bytes_match"] = (
        inputs.original_bytes[patch_offset : patch_offset + 5] == declared_original
    )
    checks["patch_site_patch_bytes_match"] = (
        inputs.candidate_bytes[patch_offset : patch_offset + 5] == declared_patch
    )
    if primitive in INSTRUCTION_GUARD_PRIMITIVES:
        # The 5-byte displaced domain is instruction + NOP padding, so only the
        # instruction prefix is compared with the contract's defect_instruction.
        checks["defect_site_matches_contract_instruction"] = (
            patch_vaddr == defect_vaddr
            and inputs.original_bytes[patch_offset : patch_offset + len(defect_bytes)]
            == defect_bytes
        )
    else:
        checks["defect_site_matches_fixture"] = (
            patch_vaddr == defect_vaddr
            and declared_original == defect_bytes
            and inputs.original_bytes[patch_offset : patch_offset + len(defect_bytes)]
            == defect_bytes
        )
    target_vaddr = patch_site.get("target_vaddr")
    if target_vaddr is not None:
        try:
            declared_target = hex_int(target_vaddr, "patch_site.target_vaddr")
            fixture_target = hex_int(defect_site["target_vaddr"], "defect_site.target_vaddr")
            checks["patch_site_target_matches_fixture"] = declared_target == fixture_target
        except (KeyError, TypeError, ValueError):
            checks["patch_site_target_matches_fixture"] = False

    reserved_range_zero = _original_reserved_zero(
        original, reserved_start, reserved_end, inputs.original_bytes
    )
    if injection_result is None:
        checks["reserved_range_zero_filled"] = reserved_range_zero

    cave = manifest.get("cave")
    cave_values: tuple[int, int, int] | None = None
    if primitive == "bypass_call":
        checks["cave_not_required"] = True
    elif not isinstance(cave, dict):
        checks["cave_declared"] = False
    else:
        try:
            cave_vaddr = hex_int(cave["vaddr"], "cave.vaddr")
            cave_offset = hex_int(cave["file_offset"], "cave.file_offset")
            cave_size = cave["total_size"]
            cave_values = (cave_vaddr, cave_offset, cave_size)
            checks["cave_inside_reserved_range"] = (
                reserved_start <= cave_vaddr and cave_vaddr + cave_size <= reserved_end
            )
            checks["cave_maps_to_file_offset"] = _maps_to(
                candidate, cave_vaddr, cave_size, cave_offset
            )

            if injection_result is None:
                checks["cave_original_bytes_zero"] = all(
                    byte == 0
                    for byte in inputs.original_bytes[
                        cave_offset:cave_offset + cave_size
                    ]
                )
                checks["cave_reserved_end_matches_fixture"] = (
                    hex_int(cave["reserved_end"], "cave.reserved_end") == reserved_end
                )
        except (KeyError, TypeError, ValueError):
            checks["cave_declaration_usable"] = False

    if injection_result is not None:
        decl = injection_result.decl
        checks["injection_stub_range_matches_edit"] = (
            cave_values is not None
            and decl.stub_offset == cave_values[1]
            and decl.stub_length == cave_values[2]
        )
        checks["injection_stub_maps_to_cave"] = (
            cave_values is not None
            and _maps_to(
                candidate,
                cave_values[0],
                decl.stub_length,
                decl.stub_offset,
            )
        )

    stub = manifest.get("stub")
    if primitive == "bypass_call":
        checks["stub_not_required"] = True
    elif not isinstance(stub, dict):
        checks["stub_declared"] = False
    else:
        try:
            entry_vaddr = hex_int(stub["entry_vaddr"], "stub.entry_vaddr")
            blob = hex_bytes(stub["blob"], "stub.blob")
            code_size = stub["code_size"]
            data_size = stub["data_size"]
            data_vaddr = hex_int(stub["data_vaddr"], "stub.data_vaddr")
            checks["stub_blob_hash_matches"] = sha256_hex(blob) == stub["blob_sha256"]
            checks["stub_blob_matches_candidate"] = (
                _read_vaddr(candidate, entry_vaddr, len(blob)) == blob
            )
            checks["stub_entry_inside_reserved_range"] = (
                reserved_start <= entry_vaddr and entry_vaddr + len(blob) <= reserved_end
            )
            checks["stub_code_size_within_limits"] = (
                isinstance(code_size, int)
                and 0 < code_size <= MAX_CODE_BYTES
                and code_size <= len(blob)
            )
            checks["stub_data_size_within_limits"] = (
                isinstance(data_size, int) and 0 <= data_size <= MAX_DATA_BYTES
            )
            checks["stub_data_inside_reserved_range"] = (
                reserved_start <= data_vaddr and data_vaddr + data_size <= reserved_end
            )
            if cave_values is not None:
                checks["stub_entry_inside_cave"] = (
                    cave_values[0] <= entry_vaddr < cave_values[0] + cave_values[2]
                )
        except (KeyError, TypeError, ValueError):
            checks["stub_declaration_usable"] = False

    original_len = len(inputs.original_bytes)
    candidate_len = len(inputs.candidate_bytes)
    injection_mode = injection_result is not None
    forward = bytearray(inputs.original_bytes)
    if injection_mode:
        decl = injection_result.decl
        forward.extend(b"\x00" * (candidate_len - original_len))
        phdr_start = (
            original.e_phoff + decl.phdr_index * original.e_phentsize
        )
        phdr_size = original.e_phentsize
        forward[phdr_start:phdr_start + phdr_size] = inputs.candidate_bytes[
            phdr_start:phdr_start + phdr_size
        ]
    base = bytearray(forward)
    inverse = bytearray(inputs.candidate_bytes)
    preimages = postimages = mappings = sizes = in_ranges = True
    applied = True
    site_range = (patch_vaddr, patch_vaddr + (patch_size if isinstance(patch_size, int) else 5))
    for edit in manifest["edits"]:
        try:
            offset = hex_int(edit["file_offset"], "edits[].file_offset")
            vaddr = hex_int(edit["vaddr"], "edits[].vaddr")
            size = edit["size"]
            before = hex_bytes(edit["original_bytes"], "edits[].original_bytes")
            after = hex_bytes(edit["patch_bytes"], "edits[].patch_bytes")
        except (KeyError, TypeError, ValueError):
            sizes = preimages = postimages = mappings = in_ranges = applied = False
            continue
        if size != len(before) or size != len(after):
            sizes = False
            applied = False
            continue

        if (
            offset < 0
            or offset + size > candidate_len
            or (not injection_mode and offset + size > original_len)
        ):
            preimages = postimages = mappings = False
            applied = False
            continue
        preimage_source = base if injection_mode else inputs.original_bytes
        if preimage_source[offset:offset + size] != before:
            preimages = False
        if inputs.candidate_bytes[offset : offset + size] != after:
            postimages = False
        if not _maps_to(candidate, vaddr, size, offset):
            mappings = False
        if not (
            _range_inside(vaddr, size, *site_range)
            or _range_inside(vaddr, size, reserved_start, reserved_end)
            or (
                cave_values is not None
                and _range_inside(
                    vaddr, size, cave_values[0], cave_values[0] + cave_values[2]
                )
            )
        ):
            in_ranges = False

        forward[offset:offset + size] = after
        inverse[offset:offset + size] = (
            before if injection_mode else inputs.original_bytes[offset:offset + size]
        )
    if injection_mode:
        inverse[phdr_start:phdr_start + phdr_size] = inputs.original_bytes[
            phdr_start:phdr_start + phdr_size
        ]
        del inverse[original_len:]
    checks["edit_sizes_consistent"] = sizes
    checks["edit_preimages_match_original"] = preimages
    checks["edit_postimages_match_candidate"] = postimages
    checks["edit_vaddrs_map_to_file_offsets"] = mappings
    checks["edits_inside_site_or_reserved_range"] = in_ranges
    checks["applied_edits_reproduce_candidate"] = (
        applied
        and (original_len == candidate_len or injection_mode)
        and sha256_hex(bytes(forward)) == sha256_hex(inputs.candidate_bytes)
    )
    checks["inverse_edits_restore_original"] = (
        applied
        and (original_len == candidate_len or injection_mode)
        and sha256_hex(bytes(inverse)) == sha256_hex(inputs.original_bytes)
    )

    status = _combine(checks)
    evidence = {
        "checks": checks,
        "entry_original": f"0x{original.e_entry:x}",
        "entry_candidate": f"0x{candidate.e_entry:x}",
        "pt_load_count_original": len(original_loads),
        "pt_load_count_candidate": len(candidate_loads),
        "reserved_range": [f"0x{reserved_start:x}", f"0x{reserved_end:x}"],
        "patch_site": {
            "vaddr": f"0x{patch_vaddr:x}",
            "file_offset": f"0x{patch_offset:x}",
            "declared_original": declared_original.hex(),
            "declared_patch": declared_patch.hex(),
        },
        "cave": (
            None
            if cave_values is None
            else {
                "vaddr": f"0x{cave_values[0]:x}",
                "file_offset": f"0x{cave_values[1]:x}",
                "total_size": cave_values[2],
            }
        ),
        "edit_count": len(manifest["edits"]),
        "text_relocations": [
            {"section": name, "offset": f"0x{offset:x}"} for name, offset in text_relocations[:8]
        ],
    }
    return evidence_row("V1-structure", True, status, evidence), _check_notes(
        "V1-structure", checks
    )


# ---------------------------------------------------------------------------
# V2 - valid behaviour / V3 - invalid response
# ---------------------------------------------------------------------------
def _check_valid(
    inputs: MulticlassInputs,
    observed: dict[str, dict[str, Any]],
    observations_present: bool,
) -> tuple[dict[str, Any], list[str]]:
    """V2: every valid case matches ``expected_candidate`` exactly."""
    valid_cases = [case for case in inputs.cases["cases"] if case["kind"] == "valid"]
    return _check_cases(
        "V2-valid-behaviour",
        valid_cases,
        observed,
        observations_present,
        empty_reason="the frozen corpus has no valid cases",
    )


def _check_invalid(
    inputs: MulticlassInputs,
    observed: dict[str, dict[str, Any]],
    observations_present: bool,
) -> tuple[dict[str, Any], list[str]]:
    """V3: every invalid/PoC case matches ``expected_candidate``."""
    invalid_cases = [case for case in inputs.cases["cases"] if case["kind"] in ("invalid", "poc")]
    return _check_cases(
        "V3-invalid-response",
        invalid_cases,
        observed,
        observations_present,
        empty_reason="the frozen corpus has no invalid cases",
    )


def _check_cases(
    criterion: str,
    cases: list[dict[str, Any]],
    observed: dict[str, dict[str, Any]],
    observations_present: bool,
    *,
    empty_reason: str,
) -> tuple[dict[str, Any], list[str]]:
    """Compare one case family against ``expected_candidate`` with V2/V3 rules."""
    if not cases:
        return evidence_row(criterion, True, NOT_RUN, None), [
            f"{criterion} not_run: {empty_reason}"
        ]
    results: list[dict[str, Any]] = []
    for case in cases:
        case_id = case["id"]
        observed_case = observed.get(case_id)
        if observed_case is None:
            reason = "no guest observations" if not observations_present else "no observation"
            results.append({"id": case_id, "status": NOT_RUN, "differences": [reason]})
            continue
        differences = _case_differences(observed_case, case["expected_candidate"])
        results.append(
            {
                "id": case_id,
                "status": NOT_RUN if differences is None else (FAIL if differences else PASS),
                "differences": (
                    ["expected behaviour is crash_or_undefined"]
                    if differences is None
                    else differences
                ),
            }
        )
    status = aggregate([result["status"] for result in results])
    notes: list[str] = []
    if not observations_present:
        notes.append(f"{criterion} not_run: no guest observations")
    else:
        not_run_ids = sorted(result["id"] for result in results if result["status"] == NOT_RUN)
        failed_ids = sorted(result["id"] for result in results if result["status"] == FAIL)
        if not_run_ids:
            notes.append(f"{criterion} not_run: no observation for {', '.join(not_run_ids)}")
        if failed_ids:
            notes.append(f"{criterion} fail: mismatch on {', '.join(failed_ids)}")
    return evidence_row(criterion, True, status, {"cases": results}), notes


def _case_differences(observed: dict[str, Any], expected: dict[str, Any]) -> list[str] | None:
    """Return normalised differences, or None when the expectation is undefined."""
    if expected.get("crash_or_undefined"):
        return None
    differences: list[str] = []
    if observed.get("timed_out"):
        differences.append("timed_out is true")
    expected_signal = expected.get("signal")
    observed_signal = observed.get("signal")
    if expected_signal is not None:
        if observed_signal != expected_signal:
            differences.append(f"signal {observed_signal!r} != {expected_signal!r}")
    elif observed_signal is not None:
        differences.append(f"signal is {observed_signal!r}")
    if "exit_code" in expected and observed.get("exit_code") != expected["exit_code"]:
        differences.append(f"exit_code {observed.get('exit_code')!r} != {expected['exit_code']!r}")
    for expected_field, observed_field in (
        ("stdout", "stdout_b64"),
        ("stderr", "stderr_b64"),
    ):
        want = expected.get(expected_field, "").encode("utf-8")
        try:
            got = decode_b64(observed.get(observed_field, ""))
        except ValueError:
            differences.append(f"{observed_field} is not valid base64")
            continue
        if got != want:
            differences.append(f"{expected_field} differs")
    return differences


# ---------------------------------------------------------------------------
# V4 - per-primitive static certificate
# ---------------------------------------------------------------------------
def _check_static_certificate(
    inputs: MulticlassInputs,
    original: ELF64,
    candidate: ELF64 | None,
) -> tuple[dict[str, Any], list[str]]:
    """V4: decode the declared stub and certify the frozen primitive invariants."""
    primitive = inputs.manifest["primitive"]
    if candidate is None:
        evidence = {
            "primitive": primitive,
            "candidate_readable": False,
            "reason": "candidate is not a readable ELF64 image",
        }
        return evidence_row("V4-static-certificate", True, FAIL, evidence), [
            "V4-static-certificate fail: candidate is not a readable ELF64 image"
        ]
    try:
        if _is_inplace_literalize_manifest(inputs.manifest):
            checks, evidence = _inplace_literalize_certificate(inputs, original, candidate)
        elif primitive == "bypass_call":
            checks, evidence = _bypass_certificate(inputs, original, candidate, primitive)
        elif primitive == "dsl_site_guard":
            checks, evidence = _dsl_certificate(inputs, original, candidate)
        elif primitive in INSTRUCTION_GUARD_PRIMITIVES:
            checks, evidence = _instruction_guard_certificate(inputs, original, candidate)
        elif primitive in REDIRECT_PRIMITIVES:
            checks, evidence = _redirect_certificate(inputs, candidate, primitive)
        else:  # pragma: no cover - _validate_inputs rejects unknown primitives
            raise ValueError(f"no certificate for primitive {primitive!r}")
    except (KeyError, TypeError, ValueError) as exc:
        evidence = {
            "primitive": primitive,
            "manifest_fields_usable": False,
            "reason": str(exc),
        }
        return evidence_row("V4-static-certificate", True, FAIL, evidence), [
            "V4-static-certificate fail: manifest fields needed by the certificate "
            f"are not usable ({exc})"
        ]
    # #108: every stub fact the certificate needs is required evidence. A fact
    # the certificate cannot evidence is fail, never not_run.
    unevidenced = sorted(name for name, value in checks.items() if value is None)
    checks = {name: (False if value is None else value) for name, value in checks.items()}
    evidence["primitive"] = primitive
    evidence["checks"] = checks
    evidence["unevidenced_checks"] = unevidenced
    status = _combine(checks)
    return evidence_row("V4-static-certificate", True, status, evidence), _check_notes(
        "V4-static-certificate", checks
    )


#: Repair-side certificate checks the #116 instruction guard emits and V4 must
#: re-measure. The verifier never trusts the certificate's own all_passed flag.
INSTRUCTION_GUARD_CERTIFICATE_CHECKS = (
    "site_redirect_is_e9_jmp_to_cave",
    "displaced_instruction_replayed",
    "valid_path_returns_to_site_plus_five",
    "guard_check_precedes_reject",
    "message_follows_code",
)


def _reject_evidence_offset(evidence: Any) -> int | None:
    """Parse the repair-side control-flow marker 'reject at +<vaddr>'."""
    prefix = "reject at +"
    if not isinstance(evidence, str) or not evidence.startswith(prefix):
        return None
    try:
        return int(evidence[len(prefix) :])
    except ValueError:
        return None


def _message_evidence_sizes(evidence: Any) -> tuple[int, int] | None:
    """Parse the repair-side marker 'N code bytes, M data bytes'."""
    if not isinstance(evidence, str) or " code bytes, " not in evidence:
        return None
    left, right = evidence.split(" code bytes, ", 1)
    try:
        code = int(left)
    except ValueError:
        return None
    if not right.endswith(" data bytes"):
        return None
    try:
        data = int(right[: -len(" data bytes")])
    except ValueError:
        return None
    return code, data


def _et_dyn_relative_instruction(code: bytes) -> bool:
    """True when the replayed instruction has no RIP/absolute memory operand."""
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    insn = next(md.disasm(code, 0), None)
    if insn is None:
        return False
    for operand in insn.operands:
        if operand.type != X86_OP_MEM:
            continue
        if operand.mem.base == X86_REG_RIP:
            return False
        # Capstone reports an absolute memory operand with base == index == 0.
        if operand.mem.base == 0 and operand.mem.index == 0:
            return False
    return True


def _manifest_reject_mode(manifest: dict[str, Any]) -> str:
    """Return the declared guard reject mode (terminate by default, #223).

    The frozen terminate shape declares nothing and stays byte-identical. A
    continue guard is declared by one of the repair-side carriers: a manifest
    reject field (future schema), the guard object, the first EditManifestV2
    warning prefix, or the instruction-guard reject-mode certificate.
    """
    modes = ("terminate", "continue", "continue_stdout", "error_branch")
    guard = manifest.get("guard")
    if isinstance(guard, dict):
        for key in ("reject", "reject_mode"):
            value = guard.get(key)
            if value in modes:
                return str(value)
    for key in ("reject", "reject_mode"):
        value = manifest.get(key)
        if value in modes:
            return str(value)
    warnings = manifest.get("warnings")
    if isinstance(warnings, list):
        for item in warnings:
            if not isinstance(item, str):
                continue
            if item.startswith("reject_mode=continue_stdout"):
                return "continue_stdout"
            if item.startswith("reject_mode=error_branch"):
                return "error_branch"
            if item.startswith("reject_mode=continue"):
                return "continue"
    certificate = manifest.get("certificate")
    if isinstance(certificate, dict):
        value = certificate.get("reject_mode")
        if value in modes:
            return str(value)
        if certificate.get("kind") == "reject-mode-certificate":
            return str(certificate.get("reject_mode") or "continue")
        passed_ids = {
            str(check.get("id"))
            for check in certificate.get("checks") or []
            if isinstance(check, dict) and check.get("passed") is True
        }
        # Priority matters: the stdout certificate carries both generic and
        # stdout-specific checks, so classify by the strongest marker first.
        if passed_ids & {
            "reject_mode_continue_stdout",
            "reject_writes_stdout",
            "reject_writes_message_to_stdout",
        }:
            return "continue_stdout"
        if passed_ids & {
            "reject_mode_error_branch",
            "reject_branches_to_error_block",
        }:
            return "error_branch"
        if passed_ids & {"reject_mode_continue", "reject_branches_over_site"}:
            return "continue"
    return "terminate"


def _jmp_rel32_target(instruction: Any) -> int | None:
    """Return the absolute target of a 5-byte E9 rel32 jump, else None."""
    if instruction is None or instruction.mnemonic != "jmp":
        return None
    if not instruction.bytes or instruction.bytes[0] != 0xE9:
        return None
    return _immediate_target(instruction)


def _decoded_rel32_targets(decoded: list[Any] | None) -> list[int]:
    """Return the rel32 targets of every E9 jump in a decoded instruction list."""
    targets: list[int] = []
    for instruction in decoded or []:
        target = _jmp_rel32_target(instruction)
        if target is not None:
            targets.append(target)
    return targets


def _continue_site_guard_certificate(
    inputs: MulticlassInputs, original: ELF64, candidate: ELF64
) -> tuple[dict[str, bool | None], dict[str, Any]]:
    """V4 for a continue-mode dsl site guard (#223).

    Every fact is re-derived from the original/candidate bytes: the site is an
    E8 redirect to the stub entry, the candidate stub bytes equal the declared
    blob, the stub decodes completely, exactly one E9 rejects over the guarded
    call to site+5, the valid path tail-jumps to the original target, and the
    stub carries no syscall/ud2 or message bytes.
    """
    manifest = inputs.manifest
    stub = manifest.get("stub")
    patch_site = manifest.get("patch_site")
    if not isinstance(stub, dict) or not isinstance(patch_site, dict):
        raise ValueError("continue site guard needs stub and patch_site")
    entry_vaddr = hex_int(stub["entry_vaddr"], "stub.entry_vaddr")
    code_size = stub["code_size"]
    data_size = stub["data_size"]
    blob = hex_bytes(stub["blob"], "stub.blob")
    site_vaddr = hex_int(patch_site["vaddr"], "patch_site.vaddr")
    target_vaddr = hex_int(patch_site["target_vaddr"], "patch_site.target_vaddr")
    declared_original = hex_bytes(patch_site["original_bytes"], "patch_site.original_bytes")
    declared_patch = hex_bytes(patch_site["patch_bytes"], "patch_site.patch_bytes")
    candidate_stub = _read_vaddr(candidate, entry_vaddr, code_size)
    candidate_site = _read_vaddr(candidate, site_vaddr, 5)
    original_site = _read_vaddr(original, site_vaddr, 5)
    decoded = (
        None
        if candidate_stub is None
        else _decode(candidate_stub, entry_vaddr)
    )
    decoded_complete = (
        _decode_complete(decoded, entry_vaddr, code_size)
        if candidate_stub is not None
        and isinstance(code_size, int)
        and code_size > 0
        else False
    )
    targets = _decoded_rel32_targets(decoded)
    skip_target = site_vaddr + 5
    site_target = None
    if candidate_site is not None and len(candidate_site) == 5 and candidate_site[0] == 0xE8:
        site_target = site_vaddr + 5 + int.from_bytes(candidate_site[1:5], "little", signed=True)
    checks: dict[str, bool | None] = {
        "reject_mode_continue_declared": True,
        "candidate_stub_matches_manifest_view": (
            candidate_stub is not None and candidate_stub == blob
        ),
        "continue_stub_decodes_completely": decoded_complete,
        "reject_branch_targets_site_plus_patch": targets.count(skip_target) == 1,
        "valid_tail_jump_targets_declared_target": target_vaddr in targets,
        "continue_stub_has_no_syscall_or_ud2": (
            candidate_stub is not None
            and b"\x0f\x05" not in candidate_stub
            and b"\x0f\x0b" not in candidate_stub
        ),
        "continue_stub_has_no_message_data": (
            data_size == 0 and isinstance(code_size, int) and len(blob) == code_size
        ),
        "site_redirect_is_e8_to_stub_entry": (
            candidate_site is not None
            and len(candidate_site) == 5
            and candidate_site[0] == 0xE8
            and site_target == entry_vaddr
        ),
        "site_preimage_matches_original_bytes": (
            original_site is not None
            and original_site == declared_original
            and candidate_site is not None
            and candidate_site == declared_patch
        ),
    }
    evidence = {
        "primitive": "dsl_site_guard",
        "reject_mode": "continue",
        "site_vaddr": f"0x{site_vaddr:x}",
        "stub_entry_vaddr": f"0x{entry_vaddr:x}",
        "skip_target": f"0x{skip_target:x}",
        "candidate_stub": None if candidate_stub is None else candidate_stub.hex(),
        "decoded_jump_targets": [f"0x{target:x}" for target in targets],
        "checks": dict(checks),
    }
    return checks, evidence


def _continue_instruction_guard_certificate(
    inputs: MulticlassInputs, original: ELF64, candidate: ELF64
) -> tuple[dict[str, bool | None], dict[str, Any]]:
    """V4 for a continue-mode instruction guard (#223).

    The site is an E9 redirect to the cave; the candidate cave bytes replay the
    displaced instruction, contain a rel32 reject branch to the skip target, and
    carry no syscall/ud2 or message data. Terminate certificates stay untouched.
    """
    manifest = inputs.manifest
    stub = manifest.get("stub")
    if not isinstance(stub, dict):
        raise ValueError("instruction guard manifest view has no stub declaration")
    site_vaddr = hex_int(manifest["site_vaddr"], "site_vaddr")
    cave_vaddr = hex_int(manifest["cave_vaddr"], "cave_vaddr")
    blob = hex_bytes(stub["blob"], "stub.blob")
    code_size = stub["code_size"]
    data_size = stub["data_size"]
    instruction_length = _guard_instruction_length(manifest)
    patch_size = instruction_length if instruction_length > 5 else 5
    skip_target = site_vaddr + patch_size
    site_candidate = _read_vaddr(candidate, site_vaddr, 5)
    site_original = _read_vaddr(original, site_vaddr, 5)
    redirect_target = None
    if site_candidate is not None and len(site_candidate) == 5 and site_candidate[0] == 0xE9:
        redirect_target = site_vaddr + 5 + int.from_bytes(
            site_candidate[1:5], "little", signed=True
        )
    decoded = _decode(blob, cave_vaddr)
    decoded_complete = _decode_complete(decoded, cave_vaddr, code_size)
    targets = _decoded_rel32_targets(decoded)
    replay_ok = (
        site_original is not None and len(site_original) == 5 and blob.startswith(site_original)
    )
    checks: dict[str, bool | None] = {
        "reject_mode_continue_declared": True,
        "site_redirect_is_e9_jmp_to_cave": (
            site_candidate is not None
            and len(site_candidate) == 5
            and site_candidate[0] == 0xE9
            and redirect_target == cave_vaddr
        ),
        "displaced_instruction_replayed": replay_ok,
        "continue_stub_decodes_completely": decoded_complete,
        # The compiled continue layout has exactly two E9 jumps to the skip
        # target: the reject branch (before .valid) and the valid path's
        # explicit return jump. Requiring exactly two makes a retargeted reject
        # branch observable even though the valid path shares the same target.
        "reject_branch_targets_skip_target": targets.count(skip_target) == 2,
        "continue_stub_has_no_syscall_or_ud2": (
            b"\x0f\x05" not in blob and b"\x0f\x0b" not in blob
        ),
        "continue_stub_has_no_message_data": (
            data_size == 0 and isinstance(code_size, int) and len(blob) == code_size
        ),
    }
    evidence = {
        "primitive": "dsl_instruction_guard",
        "reject_mode": "continue",
        "site_vaddr": f"0x{site_vaddr:x}",
        "cave_vaddr": f"0x{cave_vaddr:x}",
        "skip_target": f"0x{skip_target:x}",
        "cave_code_size": code_size,
        "decoded_jump_targets": [f"0x{target:x}" for target in targets],
        "checks": dict(checks),
    }
    return checks, evidence


def _stdout_write_shape(
    decoded: list[Any] | None, code_bytes: bytes
) -> tuple[bool, bool, list[str]]:
    """Re-derive a write(1, ...) syscall from the decoded stub.

    Returns (write_stdout_seen, no_exit_or_ud2, notes). Register tracking starts
    from immediate moves/xor before each syscall; only rax=1 (write) and rdi=1
    (stdout) count. exit/exit_group and ud2 anywhere fail closed.
    """
    notes: list[str] = []
    if b"\x0f\x0b" in code_bytes:
        return False, False, ["ud2 byte sequence present"]
    writes = False
    exit_seen = False
    registers: dict[str, int | None] = {}
    for instruction in decoded or []:
        mnemonic = instruction.mnemonic
        operands = list(instruction.operands)
        if mnemonic in ("mov", "lea") and len(operands) == 2:
            destination = operands[0]
            if destination.type == X86_OP_REG:
                register = _reg64_name(instruction.reg_name(destination.reg))
                if operands[1].type == X86_OP_IMM:
                    registers[register] = int(operands[1].imm)
                else:
                    registers[register] = None
            continue
        if mnemonic == "xor" and len(operands) == 2:
            if (
                operands[0].type == X86_OP_REG
                and operands[1].type == X86_OP_REG
                and operands[0].reg == operands[1].reg
            ):
                registers[_reg64_name(instruction.reg_name(operands[0].reg))] = 0
            continue
        if mnemonic == "syscall":
            rax_value = registers.get("rax")
            rdi_value = registers.get("rdi")
            if rax_value in (60, 231):
                exit_seen = True
                notes.append("exit syscall " + str(rax_value))
            elif rax_value == 1 and rdi_value == 1:
                writes = True
                notes.append("write fd=1 syscall")
            else:
                notes.append(
                    "syscall rax=" + str(rax_value) + " rdi=" + str(rdi_value)
                )
            registers = {}
            continue
        if mnemonic == "call" or mnemonic.startswith("j"):
            registers = {}
    return writes, not exit_seen, notes


def _continue_stdout_site_guard_certificate(
    inputs: MulticlassInputs, original: ELF64, candidate: ELF64
) -> tuple[dict[str, bool | None], dict[str, Any]]:
    """V4 for a continue_stdout dsl site guard (#223b).

    The reject block writes the contract message to stdout (write fd=1) and
    branches over the guarded call; there is no exit/ud2. Message bytes and
    length are re-derived from the candidate and compared with the contract.
    """
    manifest = inputs.manifest
    stub = manifest.get("stub")
    patch_site = manifest.get("patch_site")
    if not isinstance(stub, dict) or not isinstance(patch_site, dict):
        raise ValueError("continue_stdout site guard needs stub and patch_site")
    entry_vaddr = hex_int(stub["entry_vaddr"], "stub.entry_vaddr")
    code_size = stub["code_size"]
    data_size = stub["data_size"]
    blob = hex_bytes(stub["blob"], "stub.blob")
    site_vaddr = hex_int(patch_site["vaddr"], "patch_site.vaddr")
    target_vaddr = hex_int(patch_site["target_vaddr"], "patch_site.target_vaddr")
    declared_original = hex_bytes(patch_site["original_bytes"], "patch_site.original_bytes")
    declared_patch = hex_bytes(patch_site["patch_bytes"], "patch_site.patch_bytes")
    candidate_stub = _read_vaddr(candidate, entry_vaddr, code_size)
    candidate_site = _read_vaddr(candidate, site_vaddr, 5)
    original_site = _read_vaddr(original, site_vaddr, 5)
    decoded = (
        None if candidate_stub is None else _decode(candidate_stub, entry_vaddr)
    )
    decoded_complete = (
        _decode_complete(decoded, entry_vaddr, code_size)
        if candidate_stub is not None and isinstance(code_size, int) and code_size > 0
        else False
    )
    targets = _decoded_rel32_targets(decoded)
    skip_target = site_vaddr + 5
    site_target = None
    if candidate_site is not None and len(candidate_site) == 5 and candidate_site[0] == 0xE8:
        site_target = site_vaddr + 5 + int.from_bytes(
            candidate_site[1:5], "little", signed=True
        )
    write_stdout, no_exit, write_notes = _stdout_write_shape(
        decoded, candidate_stub or b""
    )
    criteria = inputs.contract["stated_criteria"]
    message_value = criteria.get("invalid_stdout", criteria.get("invalid_stderr"))
    message = (
        str(message_value).encode("utf-8") if isinstance(message_value, str) else b""
    )
    candidate_message = (
        None
        if not isinstance(code_size, int) or not isinstance(data_size, int)
        else _read_vaddr(candidate, entry_vaddr + code_size, data_size)
    )
    checks: dict[str, bool | None] = {
        "reject_mode_continue_stdout_declared": True,
        "candidate_stub_matches_manifest_view": (
            candidate_stub is not None
            and isinstance(code_size, int)
            and candidate_stub == blob[:code_size]
        ),
        "continue_stdout_stub_decodes_completely": decoded_complete,
        "reject_branch_targets_site_plus_patch": targets.count(skip_target) == 1,
        "valid_tail_jump_targets_declared_target": target_vaddr in targets,
        "continue_stdout_writes_to_stdout": write_stdout,
        "continue_stdout_has_no_exit_or_ud2": no_exit,
        "continue_stdout_message_length_matches_contract": (
            bool(message) and data_size == len(message)
        ),
        "continue_stdout_message_bytes_match_contract": (
            candidate_message is not None and candidate_message == message
        ),
        "site_redirect_is_e8_to_stub_entry": (
            candidate_site is not None
            and len(candidate_site) == 5
            and candidate_site[0] == 0xE8
            and site_target == entry_vaddr
        ),
        "site_preimage_matches_original_bytes": (
            original_site is not None
            and original_site == declared_original
            and candidate_site is not None
            and candidate_site == declared_patch
        ),
    }
    evidence = {
        "primitive": "dsl_site_guard",
        "reject_mode": "continue_stdout",
        "site_vaddr": f"0x{site_vaddr:x}",
        "stub_entry_vaddr": f"0x{entry_vaddr:x}",
        "skip_target": f"0x{skip_target:x}",
        "write_notes": write_notes,
        "contract_message_len": len(message),
        "data_size": data_size,
        "decoded_jump_targets": [f"0x{target:x}" for target in targets],
        "checks": dict(checks),
    }
    return checks, evidence


def _continue_stdout_instruction_guard_certificate(
    inputs: MulticlassInputs, original: ELF64, candidate: ELF64
) -> tuple[dict[str, bool | None], dict[str, Any]]:
    """V4 for a continue_stdout instruction guard (#223b).

    Replays the displaced instruction, writes the contract message to stdout,
    and returns to the skip target without exit/ud2. Message bytes are
    re-derived from the candidate cave tail and compared with the manifest.
    """
    manifest = inputs.manifest
    stub = manifest.get("stub")
    if not isinstance(stub, dict):
        raise ValueError("instruction guard manifest view has no stub declaration")
    site_vaddr = hex_int(manifest["site_vaddr"], "site_vaddr")
    cave_vaddr = hex_int(manifest["cave_vaddr"], "cave_vaddr")
    blob = hex_bytes(stub["blob"], "stub.blob")
    code_size = stub["code_size"]
    data_size = stub["data_size"]
    instruction_length = _guard_instruction_length(manifest)
    patch_size = instruction_length if instruction_length > 5 else 5
    skip_target = site_vaddr + patch_size
    site_candidate = _read_vaddr(candidate, site_vaddr, 5)
    site_original = _read_vaddr(original, site_vaddr, 5)
    redirect_target = None
    if site_candidate is not None and len(site_candidate) == 5 and site_candidate[0] == 0xE9:
        redirect_target = site_vaddr + 5 + int.from_bytes(
            site_candidate[1:5], "little", signed=True
        )
    code = blob[:code_size] if isinstance(code_size, int) else b""
    decoded = _decode(code, cave_vaddr)
    decoded_complete = _decode_complete(decoded, cave_vaddr, code_size)
    targets = _decoded_rel32_targets(decoded)
    replay_ok = (
        site_original is not None
        and len(site_original) == 5
        and blob.startswith(site_original)
    )
    write_stdout, no_exit, write_notes = _stdout_write_shape(decoded, code)
    message_value = manifest.get("guard", {}).get("message")
    message = str(message_value).encode("utf-8") if isinstance(message_value, str) else b""
    candidate_message = (
        None
        if not isinstance(code_size, int) or not isinstance(data_size, int)
        else _read_vaddr(candidate, cave_vaddr + code_size, data_size)
    )
    checks: dict[str, bool | None] = {
        "reject_mode_continue_stdout_declared": True,
        "site_redirect_is_e9_jmp_to_cave": (
            site_candidate is not None
            and len(site_candidate) == 5
            and site_candidate[0] == 0xE9
            and redirect_target == cave_vaddr
        ),
        "displaced_instruction_replayed": replay_ok,
        "continue_stdout_stub_decodes_completely": decoded_complete,
        "reject_branch_targets_skip_target": targets.count(skip_target) == 2,
        "continue_stdout_writes_to_stdout": write_stdout,
        "continue_stdout_has_no_exit_or_ud2": no_exit,
        "continue_stdout_message_length_matches_manifest": (
            bool(message) and data_size == len(message)
        ),
        "continue_stdout_message_bytes_match_manifest": (
            candidate_message is not None and candidate_message == message
        ),
    }
    evidence = {
        "primitive": "dsl_instruction_guard",
        "reject_mode": "continue_stdout",
        "site_vaddr": f"0x{site_vaddr:x}",
        "cave_vaddr": f"0x{cave_vaddr:x}",
        "skip_target": f"0x{skip_target:x}",
        "write_notes": write_notes,
        "manifest_message_len": len(message),
        "data_size": data_size,
        "decoded_jump_targets": [f"0x{target:x}" for target in targets],
        "checks": dict(checks),
    }
    return checks, evidence


def _int_from_manifest(value: Any) -> int | None:
    """Parse an int/hex-string manifest value; None when unusable."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return None
    return None


def _manifest_error_block_vaddr(manifest: dict[str, Any]) -> int | None:
    """Return the manifest-declared program error-block address (#223-A).

    The repair side may record it as a manifest/guard field, a stub label, or
    the evidence string of the reject-branches-to-error-block certificate check.
    """
    containers: list[Any] = [
        manifest,
        manifest.get("guard"),
        (manifest.get("stub") or {}).get("labels")
        if isinstance(manifest.get("stub"), dict)
        else None,
        manifest.get("certificate"),
    ]
    for container in containers:
        if not isinstance(container, dict):
            continue
        for key in (
            "error_block_vaddr",
            "error_block",
            "error_block_address",
            "skip_target",
        ):
            value = _int_from_manifest(container.get(key))
            if value is not None:
                return value
    certificate = manifest.get("certificate")
    if isinstance(certificate, dict):
        for check in certificate.get("checks") or []:
            if not isinstance(check, dict):
                continue
            if check.get("id") != "reject_branches_to_error_block":
                continue
            evidence = check.get("evidence")
            if isinstance(evidence, str):
                import re

                matches = re.findall(r"0x[0-9a-fA-F]+", evidence)
                if matches:
                    return _int_from_manifest(matches[-1])
    warnings = manifest.get("warnings")
    if isinstance(warnings, list):
        import re

        for item in warnings:
            if not isinstance(item, str):
                continue
            found = re.search(r"error_block=(0x[0-9a-fA-F]+)", item)
            if found:
                return _int_from_manifest(found.group(1))
    return None


def _guard_instruction_length(manifest: dict[str, Any]) -> int:
    """Return the displaced instruction length from manifest/certificate bytes."""
    instruction_hex = manifest.get("instruction_hex")
    if isinstance(instruction_hex, str):
        try:
            length = len(bytes.fromhex(instruction_hex))
            if length > 0:
                return length
        except ValueError:
            pass
    certificate = manifest.get("certificate")
    if isinstance(certificate, dict):
        for check in certificate.get("checks") or []:
            if not isinstance(check, dict):
                continue
            if check.get("id") != "displaced_instruction_replayed":
                continue
            value = check.get("instruction_length")
            if isinstance(value, int) and value > 0:
                return value
            evidence = check.get("evidence")
            if isinstance(evidence, str):
                try:
                    length = len(bytes.fromhex(evidence))
                    if length > 0:
                        return length
                except ValueError:
                    continue
    return 5


def _changed_bytes_coverage(
    inputs: MulticlassInputs, manifest: dict[str, Any]
) -> tuple[bool, dict[str, Any]]:
    """Every changed byte must lie inside a declared manifest edit (#223-A)."""
    original = inputs.original_bytes
    candidate = inputs.candidate_bytes
    common = min(len(original), len(candidate))
    ranges: list[tuple[int, int]] = []
    for edit in manifest.get("edits") or []:
        if not isinstance(edit, dict):
            continue
        offset = _int_from_manifest(edit.get("file_offset", edit.get("offset")))
        size = _int_from_manifest(edit.get("size", edit.get("length")))
        if offset is None or size is None or size <= 0:
            continue
        ranges.append((offset, offset + size))
    if not ranges:
        return False, {"reason": "manifest declares no measurable edits"}
    if len(candidate) < len(original):
        return False, {"reason": "candidate is shorter than original"}
    appended_range: tuple[int, int] | None = None
    injection = manifest.get("injection")
    # A cave-free injection rewrites one program-header entry; that documented
    # range is part of the changed-bytes coverage even though it is not a stub
    # edit record (#202/ADR-0011 injection manifest).
    if isinstance(injection, dict):
        phdr_index = injection.get("phdr_index")
        if isinstance(phdr_index, int) and len(original) >= 64:
            import struct

            e_phoff = struct.unpack_from("<Q", original, 32)[0]
            e_phentsize = struct.unpack_from("<H", original, 54)[0]
            e_phnum = struct.unpack_from("<H", original, 56)[0]
            if (
                0 < e_phentsize <= 128
                and 0 <= phdr_index < e_phnum
                and e_phoff >= 0
                and e_phoff + (phdr_index + 1) * e_phentsize <= len(original)
            ):
                start = e_phoff + phdr_index * e_phentsize
                ranges.append((start, start + e_phentsize))
    if len(candidate) > len(original):
        appended = (
            injection.get("appended_range") if isinstance(injection, dict) else None
        )
        if not isinstance(appended, dict):
            return False, {"reason": "candidate grew without a declared injection"}
        start = _int_from_manifest(appended.get("file_offset"))
        length = _int_from_manifest(appended.get("length"))
        if start != len(original) or length != len(candidate) - len(original):
            return False, {"reason": "injected append range does not match candidate growth"}
        appended_range = (start, start + length)
    changed = [
        index
        for index, (before, after) in enumerate(
            zip(original[:common], candidate[:common], strict=False)
        )
        if before != after
    ]
    uncovered = [
        index
        for index in changed
        if not any(start <= index < end for start, end in ranges)
    ]
    return (bool(changed or appended_range) and not uncovered), {
        "changed_bytes": len(changed),
        "uncovered_bytes": len(uncovered),
        "appended_range": list(appended_range) if appended_range else None,
        "edit_ranges": [[start, end] for start, end in ranges],
    }


def _error_branch_site_guard_certificate(
    inputs: MulticlassInputs, original: ELF64, candidate: ELF64
) -> tuple[dict[str, bool | None], dict[str, Any]]:
    """V4 for an error_branch dsl site guard (#223-A).

    The reject block is a single rel32 jump into the program's own error block
    (manifest-declared); no message, no write/syscall, no ud2, data_size == 0.
    Every fact is re-derived from the original/candidate bytes.
    """
    manifest = inputs.manifest
    stub = manifest.get("stub")
    patch_site = manifest.get("patch_site")
    if not isinstance(stub, dict) or not isinstance(patch_site, dict):
        raise ValueError("error_branch site guard needs stub and patch_site")
    error_block = _manifest_error_block_vaddr(manifest)
    if error_block is None:
        raise ValueError("error_branch manifest has no error_block vaddr")
    entry_vaddr = hex_int(stub["entry_vaddr"], "stub.entry_vaddr")
    code_size = stub["code_size"]
    data_size = stub["data_size"]
    blob = hex_bytes(stub["blob"], "stub.blob")
    site_vaddr = hex_int(patch_site["vaddr"], "patch_site.vaddr")
    target_vaddr = hex_int(patch_site["target_vaddr"], "patch_site.target_vaddr")
    declared_original = hex_bytes(patch_site["original_bytes"], "patch_site.original_bytes")
    declared_patch = hex_bytes(patch_site["patch_bytes"], "patch_site.patch_bytes")
    candidate_stub = _read_vaddr(candidate, entry_vaddr, code_size)
    candidate_site = _read_vaddr(candidate, site_vaddr, 5)
    original_site = _read_vaddr(original, site_vaddr, 5)
    decoded = (
        None if candidate_stub is None else _decode(candidate_stub, entry_vaddr)
    )
    decoded_complete = (
        _decode_complete(decoded, entry_vaddr, code_size)
        if candidate_stub is not None and isinstance(code_size, int) and code_size > 0
        else False
    )
    targets = _decoded_rel32_targets(decoded)
    site_target = None
    if candidate_site is not None and len(candidate_site) == 5 and candidate_site[0] == 0xE8:
        site_target = site_vaddr + 5 + int.from_bytes(
            candidate_site[1:5], "little", signed=True
        )
    code_bytes = candidate_stub or b""
    covered, coverage = _changed_bytes_coverage(inputs, manifest)
    checks: dict[str, bool | None] = {
        "reject_mode_error_branch_declared": True,
        "candidate_stub_matches_manifest_view": (
            candidate_stub is not None
            and isinstance(code_size, int)
            and candidate_stub == blob[:code_size]
        ),
        "error_branch_stub_decodes_completely": decoded_complete,
        "reject_branch_targets_error_block": targets.count(error_block) == 1,
        "valid_tail_jump_targets_declared_target": target_vaddr in targets,
        "error_branch_stub_has_no_write_syscall_or_ud2": (
            b"\x0f\x05" not in code_bytes and b"\x0f\x0b" not in code_bytes
        ),
        "error_branch_stub_has_no_message_data": (
            data_size == 0 and isinstance(code_size, int) and len(blob) == code_size
        ),
        "site_redirect_is_e8_to_stub_entry": (
            candidate_site is not None
            and len(candidate_site) == 5
            and candidate_site[0] == 0xE8
            and site_target == entry_vaddr
        ),
        "site_preimage_matches_original_bytes": (
            original_site is not None
            and original_site == declared_original
            and candidate_site is not None
            and candidate_site == declared_patch
        ),
        "error_branch_changed_bytes_covered": covered,
    }
    evidence = {
        "primitive": "dsl_site_guard",
        "reject_mode": "error_branch",
        "site_vaddr": f"0x{site_vaddr:x}",
        "stub_entry_vaddr": f"0x{entry_vaddr:x}",
        "error_block": f"0x{error_block:x}",
        "coverage": coverage,
        "decoded_jump_targets": [f"0x{target:x}" for target in targets],
        "checks": dict(checks),
    }
    return checks, evidence


def _error_branch_instruction_guard_certificate(
    inputs: MulticlassInputs, original: ELF64, candidate: ELF64
) -> tuple[dict[str, bool | None], dict[str, Any]]:
    """V4 for an error_branch instruction guard (#223-A).

    The site E9 redirects to the cave; the cave replays the displaced
    instruction, rejects with one rel32 jump into the manifest-declared program
    error block, and returns to site+patch_size on the valid path. No
    message/write/syscall/ud2; data_size == 0; changed bytes stay in the edits.
    """
    manifest = inputs.manifest
    stub = manifest.get("stub")
    if not isinstance(stub, dict):
        raise ValueError("instruction guard manifest view has no stub declaration")
    error_block = _manifest_error_block_vaddr(manifest)
    if error_block is None:
        raise ValueError("error_branch manifest has no error_block vaddr")
    site_vaddr = hex_int(manifest["site_vaddr"], "site_vaddr")
    cave_vaddr = hex_int(manifest["cave_vaddr"], "cave_vaddr")
    blob = hex_bytes(stub["blob"], "stub.blob")
    code_size = stub["code_size"]
    data_size = stub["data_size"]
    instruction_length = _guard_instruction_length(manifest)
    patch_size = instruction_length if instruction_length > 5 else 5
    return_target = site_vaddr + patch_size
    site_candidate = _read_vaddr(candidate, site_vaddr, 5)
    site_original = _read_vaddr(original, site_vaddr, 5)
    redirect_target = None
    if site_candidate is not None and len(site_candidate) == 5 and site_candidate[0] == 0xE9:
        redirect_target = site_vaddr + 5 + int.from_bytes(
            site_candidate[1:5], "little", signed=True
        )
    code = blob[:code_size] if isinstance(code_size, int) else b""
    decoded = _decode(code, cave_vaddr)
    decoded_complete = _decode_complete(decoded, cave_vaddr, code_size)
    targets = _decoded_rel32_targets(decoded)
    replay_ok = (
        site_original is not None
        and len(site_original) == 5
        and blob.startswith(site_original)
    )
    covered, coverage = _changed_bytes_coverage(inputs, manifest)
    checks: dict[str, bool | None] = {
        "reject_mode_error_branch_declared": True,
        "site_redirect_is_e9_jmp_to_cave": (
            site_candidate is not None
            and len(site_candidate) == 5
            and site_candidate[0] == 0xE9
            and redirect_target == cave_vaddr
        ),
        "displaced_instruction_replayed": replay_ok,
        "error_branch_stub_decodes_completely": decoded_complete,
        "reject_branch_targets_error_block": targets.count(error_block) == 1,
        "valid_return_branch_targets_skip_target": (
            return_target != error_block and targets.count(return_target) == 1
        ),
        "error_branch_stub_has_no_write_syscall_or_ud2": (
            b"\x0f\x05" not in code and b"\x0f\x0b" not in code
        ),
        "error_branch_stub_has_no_message_data": (
            data_size == 0 and isinstance(code_size, int) and len(blob) == code_size
        ),
        "error_branch_changed_bytes_covered": covered,
    }
    evidence = {
        "primitive": "dsl_instruction_guard",
        "reject_mode": "error_branch",
        "site_vaddr": f"0x{site_vaddr:x}",
        "cave_vaddr": f"0x{cave_vaddr:x}",
        "error_block": f"0x{error_block:x}",
        "return_target": f"0x{return_target:x}",
        "coverage": coverage,
        "decoded_jump_targets": [f"0x{target:x}" for target in targets],
        "checks": dict(checks),
    }
    return checks, evidence


def _instruction_guard_certificate(
    inputs: MulticlassInputs,
    original: ELF64,
    candidate: ELF64,
) -> tuple[dict[str, bool | None], dict[str, Any]]:
    """V4 matcher for the #116 non-call instruction guard.

    The repair side emits a shape/effect certificate inside the edit manifest.
    The verifier re-derives every listed fact from the actual original/candidate
    bytes and requires the certificate to claim the same facts as passed. A
    missing or contradictory repair-side certificate is a required-evidence
    failure, never a not_run.
    """
    manifest = inputs.manifest
    reject_mode = _manifest_reject_mode(manifest)
    if reject_mode == "continue":
        return _continue_instruction_guard_certificate(inputs, original, candidate)
    if reject_mode == "continue_stdout":
        return _continue_stdout_instruction_guard_certificate(
            inputs, original, candidate
        )
    if reject_mode == "error_branch":
        return _error_branch_instruction_guard_certificate(
            inputs, original, candidate
        )
    certificate = manifest.get("certificate")
    if not isinstance(certificate, dict):
        raise ValueError("instruction guard manifest has no certificate object")
    if certificate.get("kind") != INSTRUCTION_GUARD_CERTIFICATE_KIND:
        raise ValueError(
            "instruction guard certificate kind is not " + INSTRUCTION_GUARD_CERTIFICATE_KIND
        )
    if certificate.get("schema_version") != 1:
        raise ValueError("instruction guard certificate schema_version is not 1")
    raw_checks = certificate.get("checks")
    if not isinstance(raw_checks, list) or not raw_checks:
        raise ValueError("instruction guard certificate has no checks")
    by_id: dict[str, dict[str, Any]] = {}
    for item in raw_checks:
        if isinstance(item, dict) and isinstance(item.get("id"), str):
            by_id[item["id"]] = item

    trampoline = any(check_id in by_id for check_id in TRAMPOLINE_CERTIFICATE_CHECKS)
    required = INSTRUCTION_GUARD_CERTIFICATE_CHECKS + (
        TRAMPOLINE_CERTIFICATE_CHECKS if trampoline else ()
    )
    checks: dict[str, bool | None] = {
        "certificate_kind": True,
        "certificate_schema_version": True,
        "certificate_checks_complete": all(check_id in by_id for check_id in required),
        "certificate_all_passed": certificate.get("all_passed") is True,
        "certificate_claims_all_passed": all(
            by_id.get(check_id, {}).get("passed") is True for check_id in required
        ),
    }

    site_vaddr = hex_int(manifest["site_vaddr"], "site_vaddr")
    cave_vaddr = hex_int(manifest["cave_vaddr"], "cave_vaddr")
    site = _read_vaddr(candidate, site_vaddr, 5)
    redirect_target: int | None = None
    if site is not None and len(site) == 5 and site[0] == 0xE9:
        redirect_target = site_vaddr + 5 + int.from_bytes(site[1:5], "little", signed=True)
    redirect_evidence = by_id.get("site_redirect_is_e9_jmp_to_cave", {}).get("evidence")
    checks["site_redirect_is_e9_jmp_to_cave"] = (
        site is not None
        and len(site) == 5
        and site[0] == 0xE9
        and redirect_target == cave_vaddr
        and site.hex() == redirect_evidence
    )

    stub = manifest.get("stub")
    if not isinstance(stub, dict):
        raise ValueError("instruction guard manifest view has no stub declaration")
    blob = hex_bytes(stub["blob"], "stub.blob")
    stub_code_size = stub["code_size"]
    stub_data_size = stub["data_size"]
    if not isinstance(stub_code_size, int) or not isinstance(stub_data_size, int):
        raise ValueError("instruction guard stub sizes are not integers")
    original_site = _read_vaddr(original, site_vaddr, 5)
    replay_evidence = by_id.get("displaced_instruction_replayed", {}).get("evidence")
    replay_index = 0
    if trampoline:
        prologue_evidence = by_id.get(
            "trampoline_prologue_saves_context", {}
        ).get("evidence")
        epilogue_evidence = by_id.get(
            "reject_path_restores_context", {}
        ).get("evidence")
        try:
            prologue = hex_bytes(prologue_evidence, "trampoline prologue evidence")
            epilogue = hex_bytes(epilogue_evidence, "trampoline epilogue evidence")
        except (TypeError, ValueError):
            prologue = b""
            epilogue = b""
        checks["trampoline_prologue_saves_context"] = (
            prologue == TRAMPOLINE_PROLOGUE
            and blob.startswith(prologue)
            and by_id.get("trampoline_prologue_saves_context", {}).get("passed") is True
        )
        epilogue_index = blob.find(epilogue) if epilogue else -1
        if original_site is not None:
            replay_index = blob.find(original_site)
        checks["reject_path_restores_context"] = (
            epilogue == TRAMPOLINE_EPILOGUE
            and epilogue_index >= len(TRAMPOLINE_PROLOGUE)
            and replay_index > epilogue_index
            and by_id.get("reject_path_restores_context", {}).get("passed") is True
        )
        checks["restore_precedes_replay"] = (
            replay_index > epilogue_index >= 0
        )
    checks["displaced_instruction_replayed"] = (
        original_site is not None
        and len(original_site) == 5
        and len(blob) >= replay_index + 5
        and blob[replay_index:replay_index + 5] == original_site
        and blob[replay_index:replay_index + 5].hex() == replay_evidence
    )
    if candidate.e_type == ET_DYN:
        checks["et_dyn_relative_redirect"] = _et_dyn_relative_instruction(
            blob[replay_index:replay_index + 15]
        )

    target = site_vaddr + 5
    valid_payloads: list[str] = []
    search_start = replay_index + 5 if trampoline else 6
    for index in range(search_start, max(search_start, len(blob) - 4)):
        if blob[index] != 0xE9:
            continue
        displacement = int.from_bytes(blob[index + 1 : index + 5], "little", signed=True)
        if cave_vaddr + index + 5 + displacement == target:
            valid_payloads.append(blob[index : index + 5].hex())
    valid_evidence = by_id.get("valid_path_returns_to_site_plus_five", {}).get("evidence")
    checks["valid_path_returns_to_site_plus_five"] = (
        bool(valid_payloads) and valid_evidence in valid_payloads
    )

    message = manifest["guard"]["message"].encode("utf-8")
    checks["stub_data_size_matches_guard_message"] = stub_data_size == len(message)
    code_size = stub_code_size
    data_size = stub_data_size
    checks["stub_code_and_data_fit"] = (
        code_size > 0 and data_size >= 0 and code_size + data_size == len(blob)
    )
    message_evidence = by_id.get("message_follows_code", {}).get("evidence")
    checks["message_follows_code"] = (
        code_size > 0
        and data_size == len(message)
        and _message_evidence_sizes(message_evidence) == (code_size, data_size)
        and blob[code_size : code_size + data_size] == message
    )

    reject_evidence = by_id.get("guard_check_precedes_reject", {}).get("evidence")
    reject_vaddr = _reject_evidence_offset(reject_evidence)
    checks["guard_check_precedes_reject"] = (
        reject_vaddr is not None
        and cave_vaddr + 5 < reject_vaddr < cave_vaddr + max(code_size, 5)
        and by_id.get("guard_check_precedes_reject", {}).get("passed") is True
    )

    evidence: dict[str, Any] = {
        "primitive": "dsl_instruction_guard",
        "site_vaddr": f"0x{site_vaddr:x}",
        "cave_vaddr": f"0x{cave_vaddr:x}",
        "cave_code_size": code_size,
        "cave_data_size": data_size,
        "certificate_kind": certificate.get("kind"),
        "repair_side_checks": raw_checks,
        "recomputed_checks": dict(checks),
    }
    return checks, evidence


_INPLACE_EDIT_NAMES = {
    "literal_constant": "constant",
    "format_load_window": "window",
    "call_target": "call",
}

#: Format register per rewritten printf-family target, and the first variadic
#: register the window must bind for the rewritten call.
_INPLACE_FORMAT_REGISTER = {
    "printf": "rdi",
    "fprintf": "rsi",
    "sprintf": "rsi",
    "snprintf": "rdx",
    "vprintf": "rdi",
    "vfprintf": "rsi",
    "vsprintf": "rsi",
    "vsnprintf": "rdx",
}
_INPLACE_VARIADIC_REGISTER = {
    "printf": "rsi",
    "fprintf": "rdx",
    "snprintf": "rcx",
    "vprintf": "rsi",
    "vfprintf": "rdx",
    "vsnprintf": "rcx",
}


def _inplace_edits(manifest: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Normalize the in-place edits by role; unusable records are explicit."""
    normalized: dict[str, dict[str, Any]] = {}
    for entry in manifest.get("edits") or []:
        if not isinstance(entry, dict):
            continue
        role = _INPLACE_EDIT_NAMES.get(entry.get("name"))
        if role is None:
            continue
        try:
            normalized[role] = {
                "name": entry["name"],
                "vaddr": hex_int(entry["vaddr"], "edits[].vaddr"),
                "file_offset": hex_int(entry["file_offset"], "edits[].file_offset"),
                "size": entry["size"],
                "pre": hex_bytes(entry["original_bytes"], "edits[].original_bytes"),
                "post": hex_bytes(entry["patch_bytes"], "edits[].patch_bytes"),
            }
        except (KeyError, TypeError, ValueError):
            normalized[role] = {"name": entry.get("name"), "unusable": True}
    return normalized


def _plt_import_name(elf: ELF64, target_vaddr: int) -> str | None:
    """Resolve a PLT stub vaddr to its imported symbol name from ELF bytes."""
    try:
        head = elf.read_vaddr(target_vaddr, 16)
    except (ValueError, TypeError):
        return None
    for start in (0, 4):
        if len(head) < start + 6:
            continue
        if head[start] != 0xFF or head[start + 1] != 0x25:
            continue
        disp = int.from_bytes(head[start + 2 : start + 6], "little", signed=True)
        got = target_vaddr + start + 6 + disp
        rela_section = elf.section_by_name(".rela.plt")
        dynsym_section = elf.section_by_name(".dynsym")
        dynstr_section = elf.section_by_name(".dynstr")
        if rela_section is None or dynsym_section is None or dynstr_section is None:
            return None
        rela = elf.section_bytes(rela_section) or b""
        dynsym = elf.section_bytes(dynsym_section) or b""
        dynstr = elf.section_bytes(dynstr_section) or b""
        for index in range(0, len(rela) - 23, 24):
            r_offset = int.from_bytes(rela[index : index + 8], "little")
            if r_offset != got:
                continue
            r_info = int.from_bytes(rela[index + 8 : index + 16], "little")
            sym = r_info >> 32
            if sym * 24 + 4 > len(dynsym):
                return None
            name_off = int.from_bytes(dynsym[sym * 24 : sym * 24 + 4], "little")
            if name_off >= len(dynstr):
                return None
            end = dynstr.find(b"\x00", name_off)
            if end < 0:
                return None
            return dynstr[name_off:end].decode("ascii", "replace")
    return None


_REG32_TO_64 = {
    "eax": "rax",
    "ecx": "rcx",
    "edx": "rdx",
    "ebx": "rbx",
    "esp": "rsp",
    "ebp": "rbp",
    "esi": "rsi",
    "edi": "rdi",
    "r8d": "r8",
    "r9d": "r9",
    "r10d": "r10",
    "r11d": "r11",
    "r12d": "r12",
    "r13d": "r13",
    "r14d": "r14",
    "r15d": "r15",
}


def _reg64_name(register: str) -> str:
    return _REG32_TO_64.get(register, register)


def _family_base(name: str | None) -> str | None:
    if not name:
        return None
    base = name.split("@", 1)[0]
    return base[1:] if base.startswith("v") else base


def _call_family_preserved(original_name: str | None, candidate_name: str | None) -> bool:
    """v* -> same non-v family is allowed; non-v -> v* is rejected (#206)."""
    if not original_name or not candidate_name:
        return False
    original = original_name.split("@", 1)[0]
    candidate = candidate_name.split("@", 1)[0]
    if original == candidate:
        return True
    if original.startswith("v") and not candidate.startswith("v"):
        return original[1:] == candidate
    return False


def _decode_inplace_window(
    elf: ELF64, vaddr: int, data: bytes
) -> tuple[list[Any], bool]:
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    insns = list(md.disasm(data, vaddr))
    return insns, sum(len(insn.bytes) for insn in insns) == len(data)


def _inplace_constant_literal(fixture: dict[str, Any]) -> bytes:
    literal = str((fixture.get("repair") or {}).get("literal_format", "%s"))
    return literal.encode("utf-8") + b"\x00"


def _inplace_literalize_certificate(
    inputs: MulticlassInputs, original: ELF64, candidate: ELF64
) -> tuple[dict[str, bool], dict[str, Any]]:
    """V4: re-derive every in-place literalize fact from the two byte images.

    The repair-side literalize certificate is evidence only; none of its
    booleans are read here. Missing/contradictory in-place evidence is a fail
    (required evidence), never not_run: the checks dict is always all-boolean.
    """
    manifest = inputs.manifest
    fixture = inputs.fixture_manifest
    patch_site = manifest["patch_site"]
    edits = _inplace_edits(manifest)
    site_vaddr = hex_int(patch_site["vaddr"], "patch_site.vaddr")
    site_offset = hex_int(patch_site["file_offset"], "patch_site.file_offset")
    site_bytes = inputs.original_bytes[site_offset : site_offset + 5]
    candidate_site = inputs.candidate_bytes[site_offset : site_offset + 5]
    frozen_literal = _inplace_constant_literal(fixture)
    checks: dict[str, bool] = {
        "inplace_edits_present": bool(edits.get("constant")),
        "inplace_edits_usable": all(
            isinstance(edit, dict) and not edit.get("unusable") for edit in edits.values()
        ),
        "no_redirect_and_no_cave": (manifest.get("cave") is None and manifest.get("stub") is None),
        "window_or_data_mode": ("window" in edits or "constant" in edits),
    }
    for role in ("constant", "window", "call"):
        edit = edits.get(role)
        if role == "call" and edit is None:
            # A window/data-mode repair leaves the call site untouched; the
            # manifest then records no call edit and the site bytes are the
            # evidence.
            checks["inplace_call_pre_matches_original"] = True
            checks["inplace_call_post_matches_candidate"] = True
            checks["inplace_call_size_consistent"] = True
            continue
        if not isinstance(edit, dict) or edit.get("unusable"):
            checks["inplace_" + role + "_pre_matches_original"] = False
            checks["inplace_" + role + "_post_matches_candidate"] = False
            checks["inplace_" + role + "_size_consistent"] = False
            continue
        offset = edit["file_offset"]
        size = edit["size"]
        pre = edit["pre"]
        post = edit["post"]
        checks["inplace_" + role + "_pre_matches_original"] = (
            size == len(pre) and inputs.original_bytes[offset : offset + size] == pre
        )
        checks["inplace_" + role + "_post_matches_candidate"] = (
            size == len(post) and inputs.candidate_bytes[offset : offset + size] == post
        )
        checks["inplace_" + role + "_size_consistent"] = size == len(pre) == len(post)
    constant = edits.get("constant") or {}
    if constant and not constant.get("unusable"):
        post = constant["post"]
        checks["constant_slot_starts_with_frozen_literal"] = post.startswith(frozen_literal)
        checks["constant_slot_padding_is_zero"] = all(
            byte == 0 for byte in post[len(frozen_literal) :]
        )
        checks["constant_slot_matches_candidate_bytes"] = (
            inputs.candidate_bytes[
                constant["file_offset"] : constant["file_offset"] + constant["size"]
            ]
            == post
        )
    else:
        checks["constant_slot_starts_with_frozen_literal"] = False
        checks["constant_slot_padding_is_zero"] = False
        checks["constant_slot_matches_candidate_bytes"] = False
    call = edits.get("call")
    declared_call = (
        call["post"] if isinstance(call, dict) and not call.get("unusable") else site_bytes
    )
    checks["call_post_matches_candidate_site"] = candidate_site == declared_call
    checks["call_pre_matches_original_site"] = site_bytes == (
        call["pre"] if isinstance(call, dict) and not call.get("unusable") else site_bytes
    )
    checks["call_site_is_e8_relative"] = bool(site_bytes) and site_bytes[0] == 0xE8
    original_target = (
        site_vaddr + 5 + struct.unpack("<i", site_bytes[1:5])[0]
        if site_bytes and len(site_bytes) == 5 and site_bytes[0] == 0xE8
        else None
    )
    candidate_target = (
        site_vaddr + 5 + struct.unpack("<i", candidate_site[1:5])[0]
        if len(candidate_site) == 5 and candidate_site[0] == 0xE8
        else None
    )
    original_name = (
        _plt_import_name(original, original_target) if original_target is not None else None
    )
    candidate_name = (
        _plt_import_name(candidate, candidate_target) if candidate_target is not None else None
    )
    checks["call_target_symbols_resolved"] = bool(original_name and candidate_name)
    checks["call_target_family_preserved"] = _call_family_preserved(original_name, candidate_name)
    allowed: set[int] = set()
    for edit in edits.values():
        if isinstance(edit, dict) and not edit.get("unusable"):
            allowed.update(range(edit["file_offset"], edit["file_offset"] + edit["size"]))
    changed = {
        index
        for index, (before, after) in enumerate(
            zip(inputs.original_bytes, inputs.candidate_bytes, strict=True)
        )
        if before != after
    }
    checks["changed_bytes_confined_to_inplace_edits"] = bool(allowed) and not (changed - allowed)
    window = edits.get("window")
    if isinstance(window, dict) and not window.get("unusable"):
        insns, complete = _decode_inplace_window(
            candidate, window["vaddr"], window["post"]
        )
        checks["window_decodes_completely"] = complete
        checks["window_has_no_non_literalize_instruction"] = bool(insns) and all(
            insn.mnemonic == "nop"
            or (
                insn.mnemonic in ("mov", "lea")
                and (
                    len(insn.operands) == 2
                    and insn.operands[0].type == X86_OP_REG
                    and insn.operands[1].type in (X86_OP_IMM, X86_OP_REG)
                )
            )
            for insn in insns
        )
        first = insns[0] if insns else None
        format_register = None
        constant_load = False
        if first is not None and first.mnemonic == "mov" and len(first.operands) == 2:
            if first.operands[0].type == X86_OP_REG and first.operands[1].type == X86_OP_IMM:
                format_register = _reg64_name(first.reg_name(first.operands[0].reg))
                constant_vaddr = (
                    constant.get("vaddr")
                    if isinstance(constant, dict) and not constant.get("unusable")
                    else None
                )
                constant_load = constant_vaddr is not None and (
                    first.operands[1].imm == constant_vaddr
                )
        checks["window_format_register_derivable"] = format_register is not None
        expected_format = _INPLACE_FORMAT_REGISTER.get((candidate_name or "").split("@", 1)[0])
        checks["format_register_matches_call_convention"] = (
            expected_format is not None and format_register == expected_format
        )
        checks["format_load_is_constant_immediate"] = bool(constant_load)
        rebind = None
        for insn in insns[1:]:
            if (
                insn.mnemonic == "mov"
                and len(insn.operands) == 2
                and insn.operands[0].type == X86_OP_REG
                and insn.operands[1].type == X86_OP_REG
            ):
                rebind = insn.reg_name(insn.operands[0].reg)
                break
        expected_variadic = _INPLACE_VARIADIC_REGISTER.get((candidate_name or "").split("@", 1)[0])
        checks["variadic_rebind_matches_call_convention"] = (
            rebind is None or rebind == expected_variadic
        )
        evidence_window = {
            "vaddr": f"0x{window['vaddr']:x}",
            "bytes": window["post"].hex(),
            "decoded": [f"{insn.mnemonic} {insn.op_str}" for insn in insns],
            "format_register": format_register,
            "variadic_rebind_register": rebind,
        }
    else:
        checks["window_decodes_completely"] = True
        checks["window_has_no_non_literalize_instruction"] = True
        checks["window_format_register_derivable"] = True
        checks["format_register_matches_call_convention"] = True
        checks["format_load_is_constant_immediate"] = True
        checks["variadic_rebind_matches_call_convention"] = True
        evidence_window = {"mode": "data", "code_bytes_changed": False}
        checks["data_mode_code_unchanged"] = not (
            changed
            - (
                set(
                    range(
                        constant["file_offset"],
                        constant["file_offset"] + constant["size"],
                    )
                )
                if isinstance(constant, dict) and not constant.get("unusable")
                else set()
            )
        )
    evidence = {
        "primitive": "format_literalize",
        "inplace": True,
        "window": evidence_window,
        "constant_vaddr_edit": (None if constant.get("unusable") else f"0x{constant['vaddr']:x}"),
        "call": {
            "original_target": None if original_target is None else f"0x{original_target:x}",
            "candidate_target": None if candidate_target is None else f"0x{candidate_target:x}",
            "original_symbol": original_name,
            "candidate_symbol": candidate_name,
        },
        "edits": {
            role: (
                {"file_offset": f"0x{edit['file_offset']:x}", "size": edit["size"]}
                if isinstance(edit, dict) and not edit.get("unusable")
                else {"unusable": True}
            )
            for role, edit in edits.items()
        },
    }
    return checks, evidence


def _redirect_certificate(
    inputs: MulticlassInputs,
    candidate: ELF64,
    primitive: str,
) -> tuple[dict[str, bool | None], dict[str, Any]]:
    """Certificate for length_guard, null_guard and format_literalize."""
    manifest = inputs.manifest
    fixture = inputs.fixture_manifest
    patch_site = manifest["patch_site"]
    if not isinstance(patch_site, dict):
        raise ValueError("patch_site is null")
    stub = manifest["stub"]
    if not isinstance(stub, dict):
        raise ValueError("stub is null")
    reserved_start = hex_int(fixture["reserved_range"]["start"], "reserved_range.start")
    reserved_end = hex_int(fixture["reserved_range"]["end"], "reserved_range.end")
    site_vaddr = hex_int(patch_site["vaddr"], "patch_site.vaddr")
    entry_vaddr = hex_int(stub["entry_vaddr"], "stub.entry_vaddr")
    code_size = stub["code_size"]
    data_size = stub["data_size"]
    data_vaddr = hex_int(stub["data_vaddr"], "stub.data_vaddr")
    if not isinstance(code_size, int) or code_size <= 0:
        raise ValueError("stub.code_size is not a positive integer")
    if not isinstance(data_size, int) or data_size < 0:
        raise ValueError("stub.data_size is not a non-negative integer")

    site = _read_vaddr(candidate, site_vaddr, 5)
    checks: dict[str, bool | None] = {}
    redirect_target: int | None = None
    checks["site_is_five_byte_e8"] = site is not None and len(site) == 5 and site[0] == 0xE8
    if checks["site_is_five_byte_e8"]:
        redirect_target = site_vaddr + 5 + int.from_bytes(site[1:5], "little", signed=True)
        checks["redirect_target_inside_reserved_range"] = (
            reserved_start <= redirect_target < reserved_end
        )
        checks["redirect_target_is_stub_entry"] = redirect_target == entry_vaddr
    else:
        checks["redirect_target_inside_reserved_range"] = None
        checks["redirect_target_is_stub_entry"] = None

    declared_target = _declared_target(inputs)
    code = _read_vaddr(candidate, entry_vaddr, code_size)
    decoded = None if code is None else _decode(code, entry_vaddr)
    complete = _decode_complete(decoded, entry_vaddr, code_size)
    checks["stub_decodes"] = True if complete else None
    checks["stub_ends_with_rel32_jmp_to_target"] = _tail_jump_status(
        decoded, complete, declared_target
    )
    if complete and decoded is not None:
        if primitive == "length_guard":
            checks["capacity_comparison_present"] = _capacity_comparison(decoded, inputs.contract)
        elif primitive == "null_guard":
            checks["test_rdi_rdi_present"] = _test_rdi(decoded)
        elif primitive == "format_literalize":
            checks["rsi_set_by_rip_relative_lea"] = _rip_relative_rsi_lea(decoded, data_vaddr)
    data = _read_vaddr(candidate, data_vaddr, data_size) if data_size else b""
    if primitive in ("length_guard", "null_guard"):
        message = inputs.contract["stated_criteria"].get("invalid_stderr")
        if message is not None:
            checks["message_size_declared"] = data_size >= len(message.encode("utf-8"))
        checks["message_matches_contract_invalid_stderr"] = _message_status(
            inputs.contract, candidate, data_vaddr
        )
    elif primitive == "format_literalize":
        literal = fixture["repair"].get("literal_format", "%s")
        checks["literal_size_declared"] = data_size >= len(literal.encode("utf-8")) + 1
        checks["literal_matches_at_data_vaddr"] = _literal_status(fixture, candidate, data_vaddr)
    evidence = {
        "primitive": primitive,
        "patch_site": {
            "vaddr": f"0x{site_vaddr:x}",
            "bytes": None if site is None else site.hex(),
            "redirect_target": _hex_or_none(redirect_target),
        },
        "reserved_range": [f"0x{reserved_start:x}", f"0x{reserved_end:x}"],
        "stub": {
            "entry_vaddr": f"0x{entry_vaddr:x}",
            "code_size": code_size,
            "data_size": data_size,
            "data_vaddr": f"0x{data_vaddr:x}",
            "data_bytes": None if data is None else data.hex(),
        },
        "declared_target": _hex_or_none(declared_target),
    }
    return checks, evidence


def _dsl_certificate(
    inputs: MulticlassInputs, original: ELF64, candidate: ELF64
) -> tuple[dict[str, bool | None], dict[str, Any]]:
    """Generic certificate for a model-authored guard (dsl-v1)."""
    from pipeline.verify import dsl_cert

    manifest = inputs.manifest
    reject_mode = _manifest_reject_mode(manifest)
    if reject_mode == "continue":
        return _continue_site_guard_certificate(inputs, original, candidate)
    if reject_mode == "continue_stdout":
        return _continue_stdout_site_guard_certificate(inputs, original, candidate)
    if reject_mode == "error_branch":
        return _error_branch_site_guard_certificate(inputs, original, candidate)
    stub = manifest.get("stub")
    if not isinstance(stub, dict):
        raise ValueError("stub is null")
    patch_site = manifest.get("patch_site")
    if not isinstance(patch_site, dict):
        raise ValueError("patch_site is null")
    entry_vaddr = hex_int(stub["entry_vaddr"], "stub.entry_vaddr")
    code_size = stub["code_size"]
    data_size = stub["data_size"]
    data_vaddr = hex_int(stub["data_vaddr"], "stub.data_vaddr")
    target_vaddr = hex_int(patch_site["target_vaddr"], "patch_site.target_vaddr")
    message = inputs.contract["stated_criteria"].get("invalid_stderr")
    message_bytes = message.encode("utf-8") if message is not None else b""
    blob = bytes.fromhex(stub["blob"])
    checks, evidence = dsl_cert.certify_guard(
        blob,
        entry_vaddr=entry_vaddr,
        code_size=code_size,
        data_size=data_size,
        data_vaddr=data_vaddr,
        target_vaddr=target_vaddr,
        message=message_bytes,
    )
    evidence["primitive"] = "dsl_site_guard"
    return checks, evidence


def _bypass_certificate(
    inputs: MulticlassInputs,
    original: ELF64,
    candidate: ELF64,
    primitive: str,
) -> tuple[dict[str, bool | None], dict[str, Any]]:
    """Certificate for bypass_call: five NOPs and no call to the release target."""
    manifest = inputs.manifest
    fixture = inputs.fixture_manifest
    patch_site = manifest["patch_site"]
    if not isinstance(patch_site, dict):
        raise ValueError("patch_site is null")
    site_vaddr = hex_int(patch_site["vaddr"], "patch_site.vaddr")
    site = _read_vaddr(candidate, site_vaddr, 5)
    checks: dict[str, bool | None] = {
        "site_bytes_are_five_nops": site == NOP_SITE,
    }
    declared_target = _declared_target(inputs)
    function = fixture["functions"].get(inputs.contract["target_function"])
    function_info: dict[str, Any] = {"name": inputs.contract["target_function"]}
    if not isinstance(function, dict):
        checks["release_call_absent_from_candidate_function"] = None
        checks["release_call_present_in_original_function"] = None
        function_info["declared"] = False
        return checks, {"primitive": primitive, "function": function_info}
    function_vaddr = hex_int(function["address"], "functions[].address")
    function_size = function["size"]
    original_code = _read_vaddr(original, function_vaddr, function_size)
    candidate_code = _read_vaddr(candidate, function_vaddr, function_size)
    original_calls = _call_targets(original_code, function_vaddr)
    candidate_calls = _call_targets(candidate_code, function_vaddr)
    function_info.update(
        {
            "vaddr": f"0x{function_vaddr:x}",
            "size": function_size,
            "release_target": f"0x{declared_target:x}",
            "original_release_calls": original_calls is not None
            and declared_target in original_calls,
        }
    )
    checks["release_call_present_in_original_function"] = (
        None if original_calls is None else declared_target in original_calls
    )
    if checks["release_call_present_in_original_function"] is None:
        checks["release_call_absent_from_candidate_function"] = None
    else:
        checks["release_call_absent_from_candidate_function"] = (
            None if candidate_calls is None else declared_target not in candidate_calls
        )
    return checks, {
        "primitive": primitive,
        "patch_site": {
            "vaddr": f"0x{site_vaddr:x}",
            "bytes": None if site is None else site.hex(),
        },
        "function": function_info,
    }


def _declared_target(inputs: MulticlassInputs) -> int:
    """Return the manifest target vaddr, else the fixture's defect-site target."""
    patch_site = inputs.manifest.get("patch_site") or {}
    declared = patch_site.get("target_vaddr") if isinstance(patch_site, dict) else None
    if declared is not None:
        return hex_int(declared, "patch_site.target_vaddr")
    defect_site = inputs.fixture_manifest["defect_site"]
    return hex_int(defect_site["target_vaddr"], "defect_site.target_vaddr")


def _tail_jump_status(decoded: list[Any] | None, complete: bool, target: int | None) -> bool | None:
    """Return whether the stub ends in a rel32 ``jmp`` to ``target``."""
    if not complete or decoded is None or target is None:
        return None
    last = decoded[-1]
    if last.mnemonic != "jmp":
        return None
    if not last.bytes or last.bytes[0] != 0xE9:
        return False
    return _immediate_target(last) == target


def _capacity_comparison(decoded: list[Any], contract: dict[str, Any]) -> bool | None:
    """Return whether a register compare against capacity/max_valid is present."""
    parameters = contract["stated_criteria"].get("parameters", {})
    accepted = {
        value
        for value in (
            parameters.get("capacity_bytes"),
            parameters.get("max_valid_input_bytes"),
        )
        if isinstance(value, int) and value > 0
    }
    if not accepted:
        return None
    for instruction in decoded:
        if instruction.mnemonic != "cmp" or len(instruction.operands) != 2:
            continue
        left, right = instruction.operands
        if left.type == X86_OP_REG and right.type == X86_OP_IMM:
            if right.imm in accepted:
                return True
    return None


def _test_rdi(decoded: list[Any]) -> bool | None:
    """Return whether the stub contains a ``test rdi, rdi`` style NULL check."""
    for instruction in decoded:
        if instruction.mnemonic != "test" or len(instruction.operands) != 2:
            continue
        left, right = instruction.operands
        if left.type != X86_OP_REG or right.type != X86_OP_REG or left.reg != right.reg:
            continue
        if instruction.reg_name(left.reg) in ("rdi", "edi"):
            return True
    return None


def _rip_relative_rsi_lea(decoded: list[Any], data_vaddr: int) -> bool | None:
    """Return whether ``lea rsi, [rip+...]`` points at ``data_vaddr``."""
    found = False
    for instruction in decoded:
        if instruction.mnemonic != "lea" or len(instruction.operands) != 2:
            continue
        destination, source = instruction.operands
        if destination.type != X86_OP_REG:
            continue
        if instruction.reg_name(destination.reg) != "rsi":
            continue
        if source.type != X86_OP_MEM or source.mem.base != X86_REG_RIP:
            continue
        found = True
        effective = instruction.address + instruction.size + source.mem.disp
        if effective != data_vaddr:
            return False
    return True if found else None


def _message_status(contract: dict[str, Any], candidate: ELF64, data_vaddr: int) -> bool | None:
    """Compare the bytes at ``data_vaddr`` with the contract invalid_stderr."""
    message = contract["stated_criteria"].get("invalid_stderr")
    if message is None:
        return None
    want = message.encode("utf-8")
    got = _read_vaddr(candidate, data_vaddr, len(want))
    if got is None:
        return None
    return got == want


def _literal_status(fixture: dict[str, Any], candidate: ELF64, data_vaddr: int) -> bool | None:
    """Compare the bytes at ``data_vaddr`` with the declared literal plus NUL."""
    literal = fixture["repair"].get("literal_format", "%s")
    want = literal.encode("utf-8") + b"\x00"
    got = _read_vaddr(candidate, data_vaddr, len(want))
    if got is None:
        return None
    return got == want


def _call_targets(code: bytes | None, base: int) -> set[int] | None:
    """Return every direct call target in ``code``, or None when undecodable."""
    if code is None:
        return None
    decoded = _decode(code, base)
    if not _decode_complete(decoded, base, len(code)):
        return None
    targets = set()
    for instruction in decoded or ():
        if instruction.mnemonic != "call":
            continue
        target = _immediate_target(instruction)
        if target is not None:
            targets.add(target)
    return targets


# ---------------------------------------------------------------------------
# V5 - reapply reproducibility (optional)
# ---------------------------------------------------------------------------
def _check_reapply(
    inputs: MulticlassInputs, candidate_sha: str
) -> tuple[dict[str, Any], list[str]]:
    """V5: compare a reapply artifact hashed by the verifier itself.

    #108: a caller-supplied hash string is never accepted. Only bytes hashed
    here can pass V5, so a stale or forged caller hash cannot produce a pass.
    """
    if inputs.reapply_bytes is None:
        return evidence_row("V5-reapply", False, NOT_RUN, None), [
            "V5-reapply not_run: no reapply candidate bytes were supplied "
            "(caller-supplied hashes are not accepted)"
        ]
    reapply_sha = sha256_hex(inputs.reapply_bytes)
    status = PASS if reapply_sha == candidate_sha else FAIL
    evidence = {
        "computed_reapply_sha256": reapply_sha,
        "actual_candidate_sha256": candidate_sha,
        "reapply_hash_source": "verifier-computed-from-bytes",
    }
    notes = []
    if status == FAIL:
        notes.append(
            f"V5-reapply fail: verifier-computed reapply hash {reapply_sha} "
            f"!= candidate {candidate_sha}"
        )
    return evidence_row("V5-reapply", False, status, evidence), notes


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------
def _disassembler() -> Cs:
    """Return the process-wide x86-64 disassembler (lazily built)."""
    global _DISASSEMBLER
    if _DISASSEMBLER is None:
        engine = Cs(CS_ARCH_X86, CS_MODE_64)
        engine.detail = True
        _DISASSEMBLER = engine
    return _DISASSEMBLER


def _decode(code: bytes, base: int) -> list[Any] | None:
    """Disassemble ``code`` at ``base``; capstone failures are a finding, not a crash."""
    try:
        return list(_disassembler().disasm(code, base))
    except Exception:  # noqa: BLE001 - a decode failure must not kill the verifier
        return None


def _decode_complete(decoded: list[Any] | None, base: int, size: int) -> bool:
    """Return true when ``decoded`` covers every byte of the declared code region."""
    if not decoded or size <= 0:
        return False
    if decoded[0].address != base:
        return False
    return decoded[-1].address + decoded[-1].size == base + size


def _immediate_target(instruction: Any) -> int | None:
    """Return the immediate operand of a branch instruction, or None."""
    if len(instruction.operands) != 1:
        return None
    operand = instruction.operands[0]
    if operand.type != X86_OP_IMM:
        return None
    return int(operand.imm)


def _read_vaddr(elf: ELF64, vaddr: int, size: int) -> bytes | None:
    """Return file bytes mapped at ``vaddr`` or None when unreadable."""
    if size < 0:
        return None
    try:
        return elf.read_vaddr(vaddr, size)
    except ELFError:
        return None


def _maps_to(elf: ELF64, vaddr: int, size: int, offset: int) -> bool:
    """Return true when the ELF maps ``vaddr`` at file ``offset``."""
    try:
        return elf.vaddr_to_offset(vaddr, size) == offset
    except ELFError:
        return False


def _range_inside(start: int, size: int, range_start: int, range_end: int) -> bool:
    """Return true when ``[start, start+size)`` is inside the given range."""
    return range_start <= start and start + size <= range_end


def _segment_tuple(segment: Any) -> tuple[int, int, int, int, int, int, int, int]:
    """Return the identity fields of one PT_LOAD program header."""
    return (
        segment.p_type,
        segment.p_flags,
        segment.p_offset,
        segment.p_vaddr,
        segment.p_paddr,
        segment.p_filesz,
        segment.p_memsz,
        segment.p_align,
    )


def _section_bytes(elf: ELF64, name: str) -> bytes | None:
    """Return the raw bytes of a named section (None when absent)."""
    return elf.section_bytes(elf.section_by_name(name))


def _original_reserved_zero(
    elf: ELF64, start_vaddr: int, end_vaddr: int, original_bytes: bytes
) -> bool:
    """Return true when the fixture reserved range is zero-filled in the original."""
    try:
        start = elf.vaddr_to_offset(start_vaddr, 1)
        end = elf.vaddr_to_offset(end_vaddr - 1, 1) + 1
    except ELFError:
        return False
    return all(byte == 0 for byte in original_bytes[start:end])


def _combine(checks: dict[str, bool | None]) -> str:
    """Combine boolean sub-checks; ``None`` means the check could not run."""
    if any(value is False for value in checks.values()):
        return FAIL
    if any(value is None for value in checks.values()):
        return NOT_RUN
    return PASS


def _check_notes(criterion: str, checks: dict[str, bool | None]) -> list[str]:
    """Turn failed/unknown sub-checks into deterministic limitation lines."""
    notes = []
    failed = sorted(name for name, value in checks.items() if value is False)
    unknown = sorted(name for name, value in checks.items() if value is None)
    if failed:
        notes.append(f"{criterion} fail: " + ", ".join(failed))
    if unknown:
        notes.append(f"{criterion} not_run: " + ", ".join(unknown))
    return notes


def _hex_or_none(value: int | None) -> str | None:
    """Format an optional address as lowercase hex."""
    return None if value is None else f"0x{value:x}"
