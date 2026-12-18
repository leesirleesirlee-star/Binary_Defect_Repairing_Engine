# 36 — Legacy S1.1 API compatibility boundary and WS2c migration contract

**Status:** M2 implementation proposal, 2026-12-16; this document does not approve or implement M3/M5-owned adapters.  
**Owners:** M5 owns `pipeline.repair` legacy engine compatibility; M3 owns `pipeline.verify` legacy compliance compatibility; M2 owns infra wrappers and GUI/job wiring.  
**Parent work:** [34 — Generality delivery plan](34-generality-delivery-plan.md), WS2b-4 / WS2c.  
**Baseline inspected:** PR stack through #273 head `7b16539854d22f62b78c0c6a98078d353501c7a0` (2026-12-16).

> **Retirement note (2026-12-18, #354 / #283-A):** scripts/gui_live_repair.py is now a retired shim that always returns legacy_gui_live_repair_retired (exit 3); the former independent live driver is retained only at tests/legacy/gui_live_repair_reference.py with explicit BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR=1 opt-in. Production repair must use RepairJobV1 through the unified Jobs Service. Historical descriptions below describe the pre-retirement state; removal of /api/pipeline/live and GUI capability/evidence integration are tracked in #355.

## 1. Purpose and non-negotiable boundary

The old B-line S1.1 tools and the promoted generic S1 modules are **different APIs with different contracts**. The old tools are fixture/ContractV2-oriented and support behaviours that the generic S1 engine deliberately does not support. Replacing the old files with aliases to the generic modules would silently break existing S1.1 replay and the current GUI-live caller.

This compatibility work must therefore preserve two explicit surfaces:

1. **Generic general-upload S1:** `RepairJobV1` → `S1InputContextV1` + `StrategyArtifactV1` → the promoted zero-cave engine and independent generic compliance checker → behaviour proof. This is the Jobs service path. Missing proofs remain `not_run` / `unverified`.
2. **Legacy S1.1 fixture/replay:** `ContractV2` + fixture manifest + fixture directory + legacy Strategy Artifact semantics, including the currently supported injection and site-override paths. It remains a separately named compatibility surface until the owner explicitly deprecates it.

**Prohibited shortcuts**

- Do not alias a legacy call directly to `pipeline.repair.s1_engine.apply_strategy` or `pipeline.verify.contract_compliance.check_candidate`.
- Do not synthesize a `RepairContractV1` or `S1InputContextV1` from a fixture directory merely to make the signatures line up.
- Do not silently drop `site_override`, `parameters`, `rebuild`, ContractV2 injection, legacy manifest fields, or CLI options.
- Do not let a legacy replay result satisfy the new general-upload two-proof gate.
- Do not move implementation ownership into `benchmark/b-line/tools` or make `pipeline/*` import from `benchmark/*`.
- Do not claim a production behaviour pass while the attested production `GuestBackend` remains unavailable.

## 2. Observed callable/API differences

The signatures below are taken from the current PR-stack source, not proposed future signatures.

| Concern | Legacy S1.1 surface | Promoted generic S1 surface |
|---|---|---|
| Repair engine | `benchmark/b-line/tools/strategy_engine.py` | `pipeline/repair/s1_engine.py` |
| Main apply call | `apply_strategy(artifact, *, case_dir, out_dir, parameters=None, site_override=None)` | `apply_strategy(context, artifact, out_dir, *, artifact_root=None, parameters=None)` |
| Contract | `ContractV2` loaded from the fixture's `contract.json` | `RepairContractV1` bound in `S1InputContextV1` |
| Input identity | `case_dir/vuln.elf`, `fixture-manifest.json`, `contract.json` | Frozen content-addressed binary, contract, case-set and strategy descriptors |
| Edit capability | Contract-authorized zero-cave **and** supported legacy injection path(s); optional blind-localisation `site_override` | Explicit zero-cave path; refuses new segments/injection in this slice |
| Apply outputs | Legacy `candidate` / `manifest` paths and S1.1 manifest shape | Candidate + generic Strategy manifest bound to job/context/contract/strategy hashes |
| Compliance checker | `benchmark/b-line/tools/contract_compliance.py` | `pipeline/verify/contract_compliance.py` |
| Main check call | `check_candidate(*, case_dir, candidate_path, manifest_path, artifact_path=None, rebuild=False, site_override=None, parameters=None)` | `check_candidate(*, context, candidate_path, manifest_path, artifact_root=None)` |
| Compliance result | Legacy `compliant`, `checks`, `failed`, `rebuilt`, and reconstruction details | `ContractComplianceRecordV1` with `status` and frozen-input bindings |
| CLI shape | `--artifact/--case-dir/--out/--parameters`; checker `--case-dir/--candidate/--manifest/--artifact/--rebuild` | Context/artifact-root based generic CLI and Jobs `execute-s1` boundary |

The legacy engine also exposes `validate_contract(contract)` and `validate_artifact(artifact, *, fixture_manifest, case_id=None)`. The current `run_open_strategy.py` imports `StrategyError`, `apply_strategy` and `validate_artifact` from the legacy module. The GUI-live script dynamically loads the same legacy engine and checker and calls the legacy keyword arguments above.

The old checker’s optional `rebuild=True` path re-applies the legacy strategy and compares the rebuilt candidate and manifest with the supplied files. A package migration must preserve this diagnostic/reproduction behaviour, but the rebuild comparison must not replace the checker's own byte/contract/manifest derivation or be represented as an independent proof by itself.

## 3. Required package-owned adapters

The package module names below are suggested names; M3/M5 own the final module design.

### 3.1 M5 — repair compatibility adapter (`module:repair`)

Create a package-owned module such as `pipeline/repair/legacy_s1_engine.py` that owns the legacy S1.1 implementation or a behaviour-preserving extraction of it.

It must:

- preserve the observed legacy public call signatures and exception semantics for `StrategyError`, `validate_contract`, `validate_artifact`, and `apply_strategy`;
- continue to load and enforce `ContractV2` and the legacy fixture manifest contract;
- preserve the currently supported zero-cave and contract-authorised injection behaviour, including manifest reconstruction fields and bounds;
- preserve `parameters` and `site_override` semantics, including checking the override bytes against the original binary;
- preserve the current result keys and generated candidate/manifest semantics;
- provide the legacy CLI entry point or an explicit package-owned CLI function so the benchmark wrapper can preserve the existing command flags;
- have no import dependency on `benchmark/*`.

Do not implement this by making the generic `s1_engine` accept a second undocumented contract shape. Keep the generic and legacy contracts explicit.

### 3.2 M3 — verify compatibility adapter (`module:verify`)

Create a package-owned module such as `pipeline/verify/legacy_contract_compliance.py` that owns the legacy checker.

It must:

- preserve the observed `check_candidate` signature and the legacy result structure (`compliant`, `checks`, `failed`, `rebuilt`, reconstruction detail);
- continue independently reading the original binary, fixture manifest, ContractV2, candidate and manifest and checking all current allowed-edit/injection constraints;
- preserve `artifact_path`, `rebuild`, `site_override` and `parameters` behaviour;
- the M3 verifier must not import or call `pipeline/repair` (the `module:verify` registry explicitly forbids this dependency). The legacy public facade in M2 may invoke the M5 package-owned public CLI as a separate subprocess when `rebuild=True`, compare the regenerated candidate/manifest, and append those fields as diagnostic-only `rebuilt` metadata. The M3 checker must independently derive and return `compliant/checks/failed`; rebuild equality must never influence that verdict;
- keep its legacy result/status vocabulary separate from `ContractComplianceRecordV1`;
- have no import dependency on `benchmark/*`.

M3 must not delegate the compliance verdict to the engine, trust engine-declared checks, or convert a legacy `compliant` boolean directly into generic `status="passed"`.

### 3.3 M2 — compatibility shims and infra (`module:infra`)

Only after the package-owned M5 and M3 adapters exist:

- reduce `benchmark/b-line/tools/strategy_engine.py` to a compatibility shim that explicitly re-exports the legacy package API and preserves `__all__`, `StrategyError`, `main()`, and the existing CLI flags;
- reduce `benchmark/b-line/tools/contract_compliance.py` to the equivalent shim, preserving its public checker and CLI;
- keep the wrappers importable by both normal Python imports and the existing `importlib.util.spec_from_file_location` callers;
- keep `run_open_strategy.py` and the current GUI-live caller working until the explicit WS2c migration is separately tested;
- do not change the legacy wrapper to import the generic S1 engine/checker as a substitute.

This is a compatibility extraction, not a bulk rewrite of the seven frozen fixtures or their evidence.



### 3.4 M2 — legacy compatibility facade and rebuild diagnostic

The old `contract_compliance.check_candidate(..., rebuild=True)` signature is part of the compatibility surface, but the old implementation loaded the repair engine dynamically. That coupling must not be copied into `pipeline/verify`.

The M2-owned benchmark compatibility facade preserves the old public function and CLI contract. For `rebuild=True`, it may invoke the M5 package-owned legacy engine through its public subprocess CLI, compare the regenerated candidate/manifest with the supplied files, and attach the comparison under the legacy `rebuilt` diagnostic field. The facade obtains `compliant/checks/failed` only from the M3 package checker. A rebuild mismatch may be reported as a diagnostic; it may not turn an independently non-compliant candidate into a compliant one, and rebuild equality may not bypass the independent checker.

This is an explicit facade/orchestration responsibility, not a dependency from M3 to M5. Keep the two packages independent and test the subprocess boundary and forged-diagnostic cases.

## 4. GUI and job-service handoff

The GUI migration has two separate responsibilities. They must not be conflated.

### 4.1 General-upload route

The current `app/g4.py` `_general_task()` snapshot stores `repair_job`, but initializes `approval.approved=false` and does not yet store a `strategy_artifact` descriptor. Its general-upload `g4.options` are empty, and `select_option()` refuses a general task with no options. This is an acknowledged handoff gap, not permission to bypass the gate.

Before the general GUI can dispatch WS2b-4, it must:

1. call the approved Strategy Authoring path for the already admitted/frozen Job;
2. store the resulting immutable StrategyArtifactV1 in the content-addressed store and attach the exact descriptor `{artifact_ref, size, sha256, schema}`;
3. render that exact artifact and its frozen Job/contract bindings for human review;
4. on approval, persist the `GeneralS1ApprovalV1` binding using the canonical digest implementation already enforced by `scripts/run_task.py` (job id + request fingerprint + full strategy descriptor); any change to the job or artifact invalidates the approval;
5. invoke the existing public Jobs CLI/runner path and display the returned `S1ExecutionResultV1` without inferring a verdict in the GUI.

A missing descriptor, malformed binding, changed artifact, stale approval, missing proof or unavailable guest backend must remain fail-closed. Keep runner `execution` separate from Jobs `claim_status`; the GUI must render `unverified` when the behaviour proof is `not_run`.

### 4.2 Legacy fixture/demo route

Frozen fixture replay remains an explicit legacy/demo route while the package adapters are introduced. Do not silently convert a fixture task into a general-upload task, and do not let a legacy GUI record satisfy the general-upload result schema.

The existing `scripts/gui_live_repair.py` is not yet a thin Jobs caller: it dynamically loads the benchmark engine/checker, runs its own mechanism/strategy application, guest-verification and evidence-assembly flow, and directly invokes legacy APIs. Keep its behaviour stable during adapter extraction. The later WS2c PR must then make the product entry point explicit:

- general uploads use one Jobs service/CLI/result path, with the frozen strategy + human approval handoff above;
- retained fixture replay uses the named legacy adapter path and is labelled as legacy/demo;
- remove duplicate live repair/compliance/evidence orchestration and hard-coded mappings only when the replacement path is wired and regression-tested;
- remove backend labels that do not select and invoke an actual backend;
- preserve historical evidence and do not rewrite its hashes or denominators.

## 5. Required tests and proof before wrapper replacement

The M5/M3 adapter PRs and the later M2 wrapper PR must collectively provide:

1. **API compatibility:** tests for the exact public function names, keyword-only arguments, defaults, return keys, exception classes and CLI options listed above.
2. **Legacy replay regression:** retain and run `tests/test_strategy_engine.py`, `tests/test_s11_contract_revision.py`, the current compliance tests, and all callers in `benchmark/b-line/tools/run_open_strategy.py` and `scripts/gui_live_repair.py`.
3. **Capability regression:** exercise at least one legacy zero-cave case, every currently supported injection kind/negative policy case, and `site_override` success + binary-byte mismatch rejection.
4. **Differential extraction check:** for the same frozen inputs, compare pre-extraction and post-extraction candidate bytes, candidate SHA-256, manifest JSON and compliance check IDs/results. Any intentional semantic change requires a separately approved design and explicit fixture/evidence impact assessment.
5. **Independence:** prove the M3 checker still derives compliance from original bytes + ContractV2 + manifest; engine rebuild equality is supplementary only. A forged engine result or modified manifest must not pass.
6. **Import boundary:** `check_modules` must pass; no `pipeline/*` module imports from `benchmark/*`; infra continues to invoke pipeline services through public subprocess CLIs rather than importing implementations.
7. **General-path negative tests:** no strategy descriptor, malformed descriptor, stale approval, changed Job, changed strategy, missing proof and unavailable backend must not yield `verified`.
8. **Full CI:** ruff, full host suite, `check_modules`, and the PR workflow all pass on the final head. Never execute candidate/uploaded ELFs on the host as part of these tests.

## 6. Ownership and sequencing

| Step | Owner / module | Deliverable | Dependency |
|---|---|---|---|
| A | M5 / `module:repair` | Package-owned legacy S1.1 engine adapter | #272 stack base |
| B | M3 / `module:verify` | Package-owned legacy compliance adapter | A if `rebuild=True` calls the package engine |
| C | M2 / `module:infra` | Benchmark files become thin compatibility shims | A + B |
| D | M2 with M3/M5 review | WS2c GUI and authoring/approval handoff | C + Strategy Authoring contract |
| E | M2/M3/M4/M5 | WS2d integration and attack tests | D |

Each step remains a separate module-scoped PR. Preserve the current stacked-PR review/merge order; do not bypass the one-module label rule or treat a prior head's approval as approval of a new head. M2 is not an approver and must not self-approve.

## 7. Explicit completion criteria

WS2b-4 legacy compatibility is complete only when both package-owned adapters exist and the benchmark wrappers are thin re-exports without changing S1.1 replay behaviour.

WS2c is complete only when the general GUI stores and obtains human approval for the frozen StrategyArtifact descriptor before dispatching the Jobs CLI, while the legacy fixture route remains separately labelled and regression-tested. A GUI that merely calls the old benchmark files, or a runner that refuses every general upload because the GUI has not supplied a strategy, is not WS2c completion.

This proposal does not claim that the adapters, authoring handoff, GUI migration, production GuestBackend, WS2d attack suite, or WS3 two-proof generalisation already exist.
