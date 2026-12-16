# Capability registry data (P1-1, issue #300)

Owner: contract (`module:contract`). This directory is the initial versioned
capability registry source consumed by `CapabilityProfileV1` loaders
(`pipeline.analyze.capability_support.load_capability_profiles`), the
support-matrix producer and the persisted GUI view.

## Registry version 1 rows

| File / capability_id | Scope | Derived status | Notes |
|---|---|---|---|
| `elf-x86-64-et-exec-s1.json` | Linux x86-64 ELF ET_EXEC, static, non-PIE, non-stripped, stack-buffer-overflow / memory-access site, S1 direct patch, OracleExitV1, Lima config_record guest profile | `EXPERIMENTAL` | Implementation exists in P0 PRs, but no production capability certification or bound positive/negative/attack evidence is issued yet; must not be presented as SUPPORTED. |
| `elf-x86-64-pie-stripped.json` | Linux x86-64 PIE/ET_DYN, stripped, dynamic | `UNSUPPORTED` | Explicit unsupported row: requests for PIE/stripped scope refuse rather than being treated as supported. |

Both rows are honest, non-SUPPORTED entries: no `CapabilityProfileV1` in this
registry claims `SUPPORTED` until real hash-bound positive/negative/attack
evidence, independent compliance/behaviour proof records, a valid certification
window, dependency versions and a reviewed recertification process exist.

## Validation and consumption

```bash
# Contract tests validate schema + semantics for every registry row:
python -m pytest -q tests/contract/test_capability_registry_data.py

# Produce the persisted GUI view from this registry (analysis module):
python -m pipeline.analyze.capability_view \
  --registry schemas/capabilities \
  --now 2026-12-16T12:00:00Z \
  --out var/capability-view.json
```

Unknown scopes (for example aarch64, PE, Mach-O, WASM, other defect classes,
PIE/stripped requests) are not matched by any supported row and must fail closed
with explicit status/reason codes in the consumer (`EXPERIMENTAL`/
`ANALYSIS_ONLY`/`UNSUPPORTED`/`STALE`/`BLOCKED`, or `no_capability_profile_match`).

## Rules

- Every row must validate as `CapabilityProfileV1` and pass
  `schemas.capability_semantics.capability_profile_errors`.
- A capability id/version pair is unique; file names match capability id.
- Adding a `SUPPORTED` row requires real hash-bound evidence, certification
  window/dependency versions and the review process in ADR-0016; never copy an
  illustrative example into this directory as a support claim.
- Scope, evidence, status and limitations must agree; changes require contract
  review and an updated ADR/interface note when semantics change.
