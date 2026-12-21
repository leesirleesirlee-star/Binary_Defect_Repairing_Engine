"""Load a FixPlanV2 and bind it to one fixture's frozen metadata.

This module is the trusted-metadata half of ``pipeline.repair.apply_plan``.  It
reads only the fixture directory's ``fixture-manifest.json``, ``contract.json``
and (for the legacy v1 fixture) the repository ``fixtures/registry.json``.  It
never reads ``fixtures/**/build/`` and never writes anything.

Binding rules (multi-class interface v2, ADR 0005):

* the plan names the same fixture and defect class as the frozen manifest;
* the plan's ``contract_sha256`` is the SHA-256 of the exact ``contract.json``
  bytes the fixture ships;
* the primitive is listed by both the contract and the fixture repair metadata;
* the primitive site is the frozen defect site;
* a plan that restates a frozen parameter must restate it exactly.

``stack-overflow-01`` keeps its v1 manifest and contract.  Its class, CWE and
allowed primitive are declared in ``fixtures/registry.json`` (the frozen
interface says so); the loader therefore accepts schema version 1 through the
same :class:`FixtureMeta` view.  This is the only legacy shape it accepts.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__all__ = [
    "BoundPlan",
    "FixtureMeta",
    "PlanV2Error",
    "bind_plan",
    "load_fixture",
    "load_plan",
]

SCHEMA_DIR = Path(__file__).resolve().parents[2] / "schemas"
PLAN_SCHEMA = SCHEMA_DIR / "FixPlanV2.schema.json"
_DEFAULT_LITERAL = "%s"


class PlanV2Error(ValueError):
    """Raised when a plan or fixture document cannot be loaded or bound."""


@dataclass(frozen=True)
class FixtureMeta:
    """Frozen metadata one plan must bind to, independent of schema generation."""

    fixture_dir: Path
    manifest_path: Path
    contract_path: Path
    elf_path: Path
    manifest: dict[str, Any]
    contract: dict[str, Any]
    contract_sha256: str
    manifest_schema: int
    fixture_id: str
    defect_class: str
    cwe: str
    site_vaddr: int
    site_bytes_declared: bytes | None
    target_name: str
    target_vaddr_declared: int | None
    parameters: dict[str, Any]
    contract_primitives: tuple[str, ...]
    manifest_primitives: tuple[str, ...]
    error_message: bytes | None
    literal_format: str | None
    reserved_start: int
    reserved_end: int
    binary_sha256: str

    @property
    def is_legacy(self) -> bool:
        """Return True for the frozen v1 ``stack-overflow-01`` documents."""
        return self.manifest_schema == 1

    @property
    def repair_primitives(self) -> tuple[str, ...]:
        """Return the primitives both the contract and the fixture allow."""
        return tuple(
            name
            for name in self.contract_primitives
            if name in self.manifest_primitives
        )


@dataclass(frozen=True)
class BoundPlan:
    """A schema-valid plan whose identifiers match the frozen fixture."""

    plan: dict[str, Any]
    plan_id: str
    primitive: str
    site_vaddr: int


def _read_json(path: Path, label: str) -> tuple[dict[str, Any], bytes]:
    """Read one JSON object plus its exact bytes."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise PlanV2Error(f"cannot read {label} {path}: {exc}") from exc
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PlanV2Error(f"{label} {path} is not valid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise PlanV2Error(f"{label} {path} must be a JSON object")
    return document, raw


def _address(document: dict[str, Any], key: str, label: str) -> int:
    """Read a ``0x``-prefixed virtual address from ``document[key]``."""
    value = document.get(key)
    if not isinstance(value, str) or not value.startswith("0x"):
        raise PlanV2Error(f"{label}.{key} must be a 0x-prefixed address string")
    try:
        return int(value, 16)
    except ValueError as exc:
        raise PlanV2Error(f"{label}.{key} is not a hexadecimal address: {value!r}") from exc


def _range_bounds(reserved: object, label: str) -> tuple[int, int]:
    """Read a reserved range in either the v2 or the legacy key spelling."""
    if not isinstance(reserved, dict):
        raise PlanV2Error(f"{label}.reserved_range must be an object")
    start_key = "start" if "start" in reserved else "start_vaddr"
    end_key = "end" if "end" in reserved else "end_vaddr"
    start = _address(reserved, start_key, f"{label}.reserved_range")
    end = _address(reserved, end_key, f"{label}.reserved_range")
    if end <= start:
        raise PlanV2Error(
            f"{label}.reserved_range must satisfy start < end "
            f"(got 0x{start:x}..0x{end:x})"
        )
    return start, end


def _primitives(container: object, label: str) -> tuple[str, ...]:
    """Read a non-empty string list of primitive names."""
    value = container.get("primitives") if isinstance(container, dict) else None
    if not isinstance(value, list) or not value:
        raise PlanV2Error(f"{label} must list at least one repair primitive")
    names: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item:
            raise PlanV2Error(f"{label} must contain non-empty primitive names")
        names.append(item)
    return tuple(names)


def _registry_entry(fixture_dir: Path, fixture_id: str) -> dict[str, Any]:
    """Return the registry row for a legacy fixture (required for class identity)."""
    registry_path = fixture_dir.parent / "registry.json"
    registry, _ = _read_json(registry_path, "fixture registry")
    rows = registry.get("fixtures")
    if not isinstance(rows, list):
        raise PlanV2Error(f"fixture registry {registry_path} has no fixtures list")
    for row in rows:
        if isinstance(row, dict) and row.get("fixture_id") == fixture_id:
            return row
    raise PlanV2Error(
        f"fixture {fixture_id!r} is not listed in the frozen registry "
        f"{registry_path}; its class cannot be trusted"
    )


def load_fixture(fixture_dir: str | Path) -> FixtureMeta:
    """Load and cross-check one fixture directory.

    A v2 fixture is fully described by its manifest and contract.  The frozen v1
    fixture (``stack-overflow-01``) gets its class, CWE and primitive from
    ``fixtures/registry.json``; every other field comes from its v1 documents.
    """
    directory = Path(fixture_dir)
    manifest_path = directory / "fixture-manifest.json"
    contract_path = directory / "contract.json"
    manifest, _ = _read_json(manifest_path, "fixture manifest")
    contract, contract_bytes = _read_json(contract_path, "fixture contract")

    manifest_schema = manifest.get("schema_version")
    contract_schema = contract.get("schema_version")
    if manifest_schema not in (1, 2):
        raise PlanV2Error(
            f"fixture manifest {manifest_path} has unsupported schema_version "
            f"{manifest_schema!r}"
        )
    if contract_schema != manifest_schema:
        raise PlanV2Error(
            f"fixture manifest schema_version {manifest_schema!r} and contract "
            f"schema_version {contract_schema!r} do not match"
        )

    fixture_id = manifest.get("fixture_id")
    if not isinstance(fixture_id, str) or not fixture_id:
        raise PlanV2Error(f"fixture manifest {manifest_path} has no fixture_id")
    if contract.get("fixture_id") != fixture_id:
        raise PlanV2Error(
            f"fixture manifest fixture_id {fixture_id!r} != contract fixture_id "
            f"{contract.get('fixture_id')!r}"
        )

    binary = manifest.get("binary")
    if not isinstance(binary, dict) or not isinstance(binary.get("path"), str):
        raise PlanV2Error(f"fixture manifest {manifest_path} has no binary.path")
    binary_sha256 = binary.get("sha256")
    if not isinstance(binary_sha256, str) or len(binary_sha256) != 64:
        raise PlanV2Error(f"fixture manifest {manifest_path} has no binary.sha256")
    elf_path = directory / binary["path"]
    if not elf_path.is_file():
        raise PlanV2Error(f"fixture binary {elf_path} does not exist")
    if contract.get("binary_sha256") != binary_sha256:
        raise PlanV2Error(
            "fixture contract binary_sha256 does not match the manifest "
            "binary.sha256"
        )

    contract_sha256 = hashlib.sha256(contract_bytes).hexdigest()
    reserved_start, reserved_end = _range_bounds(
        manifest.get("reserved_range"), "fixture manifest"
    )

    if manifest_schema == 2:
        return _load_v2_fixture(
            directory=directory,
            manifest_path=manifest_path,
            contract_path=contract_path,
            elf_path=elf_path,
            manifest=manifest,
            contract=contract,
            contract_sha256=contract_sha256,
            fixture_id=fixture_id,
            binary_sha256=binary_sha256,
            reserved_start=reserved_start,
            reserved_end=reserved_end,
        )
    return _load_v1_fixture(
        directory=directory,
        manifest_path=manifest_path,
        contract_path=contract_path,
        elf_path=elf_path,
        manifest=manifest,
        contract=contract,
        contract_sha256=contract_sha256,
        fixture_id=fixture_id,
        binary_sha256=binary_sha256,
        reserved_start=reserved_start,
        reserved_end=reserved_end,
    )


def _load_v2_fixture(
    *,
    directory: Path,
    manifest_path: Path,
    contract_path: Path,
    elf_path: Path,
    manifest: dict[str, Any],
    contract: dict[str, Any],
    contract_sha256: str,
    fixture_id: str,
    binary_sha256: str,
    reserved_start: int,
    reserved_end: int,
) -> FixtureMeta:
    """Build the v2 metadata view and cross-check manifest/contract identity."""
    defect_class = manifest.get("defect_class")
    cwe = manifest.get("cwe")
    if not isinstance(defect_class, str) or not defect_class:
        raise PlanV2Error(f"fixture {fixture_id!r} manifest has no defect_class")
    if not isinstance(cwe, str) or not cwe:
        raise PlanV2Error(f"fixture {fixture_id!r} manifest has no cwe")
    if contract.get("defect_class") != defect_class:
        raise PlanV2Error(
            f"fixture {fixture_id!r} manifest defect_class {defect_class!r} != "
            f"contract defect_class {contract.get('defect_class')!r}"
        )
    if contract.get("cwe") != cwe:
        raise PlanV2Error(
            f"fixture {fixture_id!r} manifest cwe {cwe!r} != contract cwe "
            f"{contract.get('cwe')!r}"
        )

    defect_site = manifest.get("defect_site")
    if not isinstance(defect_site, dict):
        raise PlanV2Error(f"fixture {fixture_id!r} manifest has no defect_site")
    if defect_site.get("kind") != "call":
        raise PlanV2Error(
            f"fixture {fixture_id!r} defect_site.kind must be 'call'"
        )
    site_vaddr = _address(defect_site, "address", f"fixture {fixture_id!r} defect_site")
    site_declared = defect_site.get("bytes")
    site_bytes_declared: bytes | None
    if isinstance(site_declared, str):
        try:
            site_bytes_declared = bytes.fromhex(site_declared)
        except ValueError as exc:
            raise PlanV2Error(
                f"fixture {fixture_id!r} defect_site.bytes is not hexadecimal"
            ) from exc
    elif site_declared is None:
        site_bytes_declared = None
    else:
        raise PlanV2Error(f"fixture {fixture_id!r} defect_site.bytes must be a string")
    target_name = defect_site.get("target")
    if not isinstance(target_name, str) or not target_name:
        raise PlanV2Error(f"fixture {fixture_id!r} defect_site.target is missing")
    target_vaddr_declared = (
        _address(defect_site, "target_vaddr", f"fixture {fixture_id!r} defect_site")
        if "target_vaddr" in defect_site
        else None
    )

    parameters = manifest.get("parameters")
    if not isinstance(parameters, dict):
        raise PlanV2Error(f"fixture {fixture_id!r} manifest has no parameters object")
    repair = manifest.get("repair")
    if not isinstance(repair, dict):
        raise PlanV2Error(f"fixture {fixture_id!r} manifest has no repair object")
    contract_primitives = _primitives(
        contract.get("allowed_edits"), f"fixture {fixture_id!r} contract.allowed_edits"
    )
    manifest_primitives = _primitives(
        repair, f"fixture {fixture_id!r} manifest.repair"
    )

    error_message = _message_value(repair.get("error_message"), fixture_id)
    literal_format = repair.get("literal_format")
    if literal_format is not None and not isinstance(literal_format, str):
        raise PlanV2Error(
            f"fixture {fixture_id!r} repair.literal_format must be a string"
        )
    return FixtureMeta(
        fixture_dir=directory,
        manifest_path=manifest_path,
        contract_path=contract_path,
        elf_path=elf_path,
        manifest=manifest,
        contract=contract,
        contract_sha256=contract_sha256,
        manifest_schema=2,
        fixture_id=fixture_id,
        defect_class=defect_class,
        cwe=cwe,
        site_vaddr=site_vaddr,
        site_bytes_declared=site_bytes_declared,
        target_name=target_name,
        target_vaddr_declared=target_vaddr_declared,
        parameters=dict(parameters),
        contract_primitives=contract_primitives,
        manifest_primitives=manifest_primitives,
        error_message=error_message,
        literal_format=literal_format,
        reserved_start=reserved_start,
        reserved_end=reserved_end,
        binary_sha256=binary_sha256,
    )


def _message_value(value: object, fixture_id: str) -> bytes | None:
    """Encode an ``invalid_stderr``/``error_message`` string as bytes."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise PlanV2Error(f"fixture {fixture_id!r} error message must be a string")
    return value.encode("utf-8")


def _legacy_defect_call(manifest: dict[str, Any]) -> dict[str, Any] | None:
    """Return the frozen v1 manifest defect-call record, if one is present.

    The v1 manifest names the record after the callee.  Reading the single
    suffixed call object keeps the loader data-driven instead of hardcoding one
    fixture's callee name.
    """
    keys = [key for key in manifest if key.endswith("_call")]
    if len(keys) != 1:
        return None
    value = manifest[keys[0]]
    return value if isinstance(value, dict) else None


def _load_v1_fixture(
    *,
    directory: Path,
    manifest_path: Path,
    contract_path: Path,
    elf_path: Path,
    manifest: dict[str, Any],
    contract: dict[str, Any],
    contract_sha256: str,
    fixture_id: str,
    binary_sha256: str,
    reserved_start: int,
    reserved_end: int,
) -> FixtureMeta:
    """Build the legacy metadata view; class identity comes from the registry."""
    row = _registry_entry(directory, fixture_id)
    defect_class = row.get("defect_class")
    cwe = row.get("cwe")
    if not isinstance(defect_class, str) or not defect_class:
        raise PlanV2Error(
            f"fixture registry row {fixture_id!r} has no defect_class"
        )
    if not isinstance(cwe, str) or not cwe:
        raise PlanV2Error(f"fixture registry row {fixture_id!r} has no cwe")
    primitives = _primitives(row, f"fixture registry row {fixture_id!r}")

    call = _legacy_defect_call(manifest)
    if not isinstance(call, dict):
        raise PlanV2Error(
            f"legacy fixture {fixture_id!r} has no defect-call object"
        )
    site_vaddr = _address(call, "address", f"legacy fixture {fixture_id!r} defect-call")
    site_declared = call.get("bytes")
    site_bytes_declared: bytes | None
    if isinstance(site_declared, str):
        try:
            site_bytes_declared = bytes.fromhex(site_declared)
        except ValueError as exc:
            raise PlanV2Error(
                f"legacy fixture {fixture_id!r} defect-call.bytes is not hexadecimal"
            ) from exc
    elif site_declared is None:
        site_bytes_declared = None
    else:
        raise PlanV2Error(
            f"legacy fixture {fixture_id!r} defect-call.bytes must be a string"
        )
    target_name = call.get("target")
    if not isinstance(target_name, str) or not target_name:
        raise PlanV2Error(
            f"legacy fixture {fixture_id!r} defect-call.target is missing"
        )

    criteria = contract.get("stated_criteria")
    if not isinstance(criteria, dict):
        raise PlanV2Error(
            f"legacy fixture {fixture_id!r} contract has no stated_criteria object"
        )
    raw_parameters = criteria.get("parameters")
    if not isinstance(raw_parameters, dict):
        # ContractV1 stores the class parameters directly under stated_criteria.
        raw_parameters = {
            key: value
            for key, value in criteria.items()
            if isinstance(value, (int, bool)) and not isinstance(value, str)
        }
    parameters = dict(raw_parameters)
    error_message = _message_value(criteria.get("invalid_stderr"), fixture_id)

    return FixtureMeta(
        fixture_dir=directory,
        manifest_path=manifest_path,
        contract_path=contract_path,
        elf_path=elf_path,
        manifest=manifest,
        contract=contract,
        contract_sha256=contract_sha256,
        manifest_schema=1,
        fixture_id=fixture_id,
        defect_class=defect_class,
        cwe=cwe,
        site_vaddr=site_vaddr,
        site_bytes_declared=site_bytes_declared,
        target_name=target_name,
        target_vaddr_declared=None,
        parameters=parameters,
        contract_primitives=primitives,
        manifest_primitives=primitives,
        error_message=error_message,
        literal_format=None,
        reserved_start=reserved_start,
        reserved_end=reserved_end,
        binary_sha256=binary_sha256,
    )


def _plan_schema() -> dict[str, Any]:
    """Load the frozen FixPlanV2 schema once."""
    try:
        return json.loads(PLAN_SCHEMA.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PlanV2Error(f"cannot read the FixPlanV2 schema {PLAN_SCHEMA}: {exc}") from exc


def _validate_plan_schema(plan: dict[str, Any], path: Path) -> None:
    """Validate ``plan`` against the frozen FixPlanV2 JSON Schema."""
    try:
        import jsonschema
    except ImportError as exc:  # pragma: no cover - requirements include jsonschema
        raise PlanV2Error("jsonschema is required to validate FixPlanV2") from exc
    try:
        jsonschema.Draft202012Validator(_plan_schema()).validate(plan)
    except jsonschema.ValidationError as exc:
        location = "/".join(str(part) for part in exc.absolute_path) or "<root>"
        raise PlanV2Error(
            f"FixPlanV2 validation failed for {path} at {location}: {exc.message}"
        ) from exc


def load_plan(plan_path: str | Path) -> dict[str, Any]:
    """Read and schema-validate one FixPlanV2 document."""
    path = Path(plan_path)
    plan, _ = _read_json(path, "fix plan")
    _validate_plan_schema(plan, path)
    return plan


def _check_parameters(plan: dict[str, Any], fixture: FixtureMeta) -> None:
    """Refuse a plan parameter that contradicts the frozen fixture parameters."""
    parameters = plan["primitive"].get("parameters")
    if parameters is None:
        return
    if not isinstance(parameters, dict):
        raise PlanV2Error("plan primitive.parameters must be an object")
    for key in ("capacity_bytes",):
        if key not in parameters:
            continue
        expected = fixture.parameters.get(key)
        if expected is None:
            raise PlanV2Error(
                f"plan sets {key} but fixture {fixture.fixture_id!r} does not "
                f"declare it"
            )
        if parameters[key] != expected:
            raise PlanV2Error(
                f"plan {key}={parameters[key]!r} contradicts the frozen fixture "
                f"parameter {key}={expected!r}"
            )
    if "literal_format" in parameters:
        expected = fixture.literal_format or _DEFAULT_LITERAL
        if parameters["literal_format"] != expected:
            raise PlanV2Error(
                f"plan literal_format={parameters['literal_format']!r} contradicts "
                f"the frozen fixture literal_format={expected!r}"
            )


def bind_plan(plan: dict[str, Any], fixture: FixtureMeta) -> BoundPlan:
    """Bind a schema-valid plan to ``fixture`` or raise :class:`PlanV2Error`."""
    if plan.get("fixture_id") != fixture.fixture_id:
        raise PlanV2Error(
            f"plan fixture_id {plan.get('fixture_id')!r} != fixture fixture_id "
            f"{fixture.fixture_id!r}"
        )
    if plan.get("defect_class") != fixture.defect_class:
        raise PlanV2Error(
            f"plan defect_class {plan.get('defect_class')!r} != fixture "
            f"defect_class {fixture.defect_class!r}"
        )
    if plan.get("cwe") != fixture.cwe:
        raise PlanV2Error(
            f"plan cwe {plan.get('cwe')!r} != fixture cwe {fixture.cwe!r}"
        )
    if plan.get("contract_sha256") != fixture.contract_sha256:
        raise PlanV2Error(
            "plan contract_sha256 does not match the frozen contract.json bytes "
            f"(plan {plan.get('contract_sha256')!r}, fixture "
            f"{fixture.contract_sha256!r})"
        )

    primitive = plan["primitive"]
    name = primitive.get("name")
    if not isinstance(name, str) or not name:
        raise PlanV2Error("plan primitive.name is missing")
    if name not in fixture.contract_primitives:
        raise PlanV2Error(
            f"primitive {name!r} is not allowed by the contract "
            f"(allowed: {', '.join(fixture.contract_primitives)})"
        )
    if name not in fixture.manifest_primitives:
        raise PlanV2Error(
            f"primitive {name!r} is not allowed by the fixture repair metadata "
            f"(allowed: {', '.join(fixture.manifest_primitives)})"
        )

    site_text = primitive.get("site_address")
    try:
        site_vaddr = int(site_text, 16) if isinstance(site_text, str) else None
    except ValueError:
        site_vaddr = None
    if site_vaddr != fixture.site_vaddr:
        raise PlanV2Error(
            f"plan primitive.site_address {site_text!r} != fixture defect site "
            f"0x{fixture.site_vaddr:x}"
        )

    _check_parameters(plan, fixture)

    plan_id = plan.get("plan_id")
    if not isinstance(plan_id, str) or not plan_id:
        raise PlanV2Error("plan plan_id is missing")
    return BoundPlan(
        plan=plan,
        plan_id=plan_id,
        primitive=name,
        site_vaddr=fixture.site_vaddr,
    )
