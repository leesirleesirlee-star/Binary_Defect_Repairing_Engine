# pipeline/ai - provider transport, prompt builder and Strategy Authoring

Owner: M4 (ai module). Gate: G2.

## Legacy G2 audit path

### Input

- DisassemblyViewV1.
- ContractV1 (stated criteria, allowed edits, diagnostic hypothesis marked as a
  hypothesis).
- PoC input and its observed output.
- FixPlanV1 JSON Schema.

### Output

- A parsed, schema-validated FixPlanV1 or a typed failure
  (provider_failed, invalid_output, timeout, unauthorized).

### Rules

- The prompt never contains source, source paths, the valid/invalid corpus, the
  reference fix, the verifier code or a key.
- Model output is untrusted data. It cannot change the contract, the tools, the
  scope or the verdict.
- Record prompt hash, response hash, model id, token usage and timestamp.
- Three runs for the audit; no silent retry that hides a failure.
- The transport is adapted from the archive binaryrepair_ai/client.py; the old
  candidate schema and old prompts are not reused.

## Generic Strategy Authoring interface (issue #278, StrategyAuthoringInterfaceV1)

Public boundary for GUI/Infra. It proposes a frozen StrategyArtifactV1 from
frozen job inputs; it never authors a contract, case set, oracle or verdict,
never executes a candidate or any ELF, never imports pipeline.repair,
pipeline.verify, pipeline.jobs, pipeline.audit or benchmark code, and never
reads fixtures/**/build/, hidden holdout or secrets.

### Public Python API (pipeline.ai exports)

- author_strategy(request, *, root=None, transport=None) -> result dict
- preflight_request(request, *, root=None) -> preflight dict
- approval_digest(job_id, request_fingerprint, strategy_descriptor) -> hex
- approval_binding_payload(...), review_binding(...)
- validate_approval_binding(approval, *, job_id, request_fingerprint,
  strategy_descriptor, review_binding_digest=None) -> list[str]
- validate_approval_with_cas(root, *, approval, job_id, request_fingerprint,
  strategy_descriptor, contract=None, review_binding_digest=None) -> dict
- validate_strategy_artifact(artifact, *, contract, capability=None) -> dict
- validate_strategy_descriptor(descriptor) -> list[str]
- strategy_descriptor_from_bytes(data), canonical_artifact_bytes(artifact)
- analysis_facts_digest(facts), authoring_request_fingerprint(request)
- store_cas_blob(root, data), load_cas_blob(root, ...), verify_cas_blob(...),
  store_strategy_artifact(root, artifact), load_strategy_from_cas(root, descriptor, ...)

Tests inject a model transport through author_strategy(transport=...) or by
patching pipeline.ai.strategy_authoring.call_chat for the default transport.
The provider key is read only from the host process environment
(DEEPSEEK_API_KEY) inside the default transport; it is never in the request,
the prompt, the artifact, the result, a CLI argument or a log.

### Public CLI (subprocess-safe; GUI must not import pipeline.ai)

    python -m pipeline.ai.strategy_authoring author --root ROOT --request REQ.json --out RESULT.json
    python -m pipeline.ai.strategy_authoring preflight --root ROOT --request REQ.json [--out RESULT.json]
    python -m pipeline.ai.strategy_authoring approval-digest [--input FILE]
    python -m pipeline.ai.strategy_authoring validate-approval --root ROOT [--input FILE]

All commands read one strict JSON object from --request/--input or stdin (for
author/preflight, --request FILE; otherwise stdin when omitted) and write one
JSON object to stdout. Exit codes:

- author: 0 authored, 3 needs_input/refused/failed (structured result written)
- preflight: 0 ready, 3 needs_input/refused
- approval-digest: 0 ok, 2 malformed input
- validate-approval: 0 valid, 3 invalid, 2 malformed input
- malformed JSON / transport-shape errors: {"error": "invalid_request", ...}, exit 2

--out is optional and writes the same result JSON atomically; it refuses
symlinks, paths under fixtures/ and paths equal to the request file (the
output path is checked before any authoring work or provider call). Input
files under fixtures/ or fixtures/**/build/ are refused and never read. The
CLI never accepts a provider key argument.

### Inputs and versioned request shape (StrategyAuthoringRequestV1)

Request object keys (strict; unknown keys are request_invalid):

- schema_version: "StrategyAuthoringRequestV1"
- job: full RepairJobV1 (general_upload, admission.status=accepted,
  contract.schema=RepairContractV1; binary/contract/cases/evidence all
  content-addressed under var/artifacts/sha256/<sha256>)
- analysis_facts: bounded StrategyAuthoringAnalysisFactsV1 document
- analysis_facts_sha256: hex digest of analysis_facts under domain
  "StrategyAuthoringAnalysisFactsV1\n" + canonical JSON
- capability: StrategyAuthoringCapabilityV1 support facts
- budgets: explicit budgets (see below)
- provider: {"name", "requested_model"}

The frozen RepairContractV1 bytes and validated CaseSet are taken from the
job's content-addressed references and re-verified, never from a caller-supplied
copy. All job artifacts (binary, contract, case raw artifacts, stdin artifacts,
evidence) are re-read from CAS and checked for exact ref shape, no symlinks in
any path component, regular file, declared size and SHA-256 before authoring.

#### StrategyAuthoringAnalysisFactsV1

Typed Python interface (not yet a contract-owned schema; proposed for
schemas/ versioning):

    {
      "schema_version": "StrategyAuthoringAnalysisFactsV1",
      "job_id": "tsk_...",
      "job_request_fingerprint": sha256,
      "binary_sha256": sha256,
      "contract_sha256": sha256,
      "case_set_sha256": sha256,
      "analyzer_version": str,
      "sufficient_evidence": bool,
      "binary_facts": {
        "class": "ELF64", "endianness": "little", "machine": "EM_X86_64",
        "type": "ET_EXEC", "os_abi": "System V"|"Linux",
        "entry": optional str,
        "segments": [{"vaddr": "0x...", "filesz": int, "memsz": int, "flags": "R-X"}, ...]
      },
      "finding": {
        "defect_class": str, "cwe": optional str, "function": str,
        "address": "0x...", "instruction": str, "instruction_hex": hex,
        "confidence": optional number, "status": str,
        "evidence": [str, ...]            # 1..16 items, each <= 512 chars
      },
      "site_window": [                    # 1..32 instructions, must include site
        {"address": "0x...", "bytes": hex, "mnemonic": str, "op_str": str}
      ],
      "operand_map": {"<semantic name>": "<register>", ...}
    }

Limits: 64 KiB canonical document, 32 segments, 32 site instructions,
16 evidence items, 16 operand_map entries. analysis_facts must agree with the
job/contract on all hashes, job_id, analyzer_version, defect_class, function,
site address/instruction bytes and operand_map. The site address+bytes must
appear in site_window. sufficient_evidence=false or a missing site window
yields needs_input insufficient_evidence. The binary must be the declared
ELF64 little-endian ET_EXEC x86-64 System V/Linux envelope.

#### StrategyAuthoringCapabilityV1

    {
      "schema_version": "StrategyAuthoringCapabilityV1",
      "supported": true,
      "reason_codes": [],
      "repair_backend": "s1",
      "architecture": "x86-64",
      "format": "ELF64",
      "edit_mode": "zero_cave_bounded_patch",
      "zero_cave_available": true,
      "support_matrix_version": str,
      "allowed_reject_atoms": ["write_stream","skip_site","branch_error_block","exit"],
      "allowed_predicate_ops": ["and","or","not","lt","le","eq","ne","ge","gt","ult","ule","ugt","uge"],
      "allowed_operand_kinds": ["operand","constant","memory"],
      "error_block_recoverable": false
    }

supported=false or any scope/envelope/zero-cave mismatch yields needs_input
(capability_unsupported or unsupported_scope). write_stream is available only
when the contract stated_criteria.expected_invalid_stderr is non-empty;
branch_error_block additionally requires error_block_recoverable=true. At least
one terminal atom (skip_site / branch_error_block / exit) must be available.

#### Budgets and provider

    "budgets": {
      "max_attempts": 1..5,
      "timeout_seconds": > 0 and <= 600,
      "max_prompt_tokens": >= 1,
      "max_completion_tokens": >= 1,
      "max_total_tokens": >= 1,
      "max_response_bytes": >= 1,
      "max_artifact_bytes": >= 1
    }

Prompt token estimates are conservative deterministic estimates (UTF-8 bytes
/ 3, minimum 1) and are checked before any provider call. Provider-reported
usage (prompt_tokens / completion_tokens / total_tokens) is checked per attempt
and cumulatively against max_total_tokens; exceeding any budget fails closed
with no artifact. max_response_bytes bounds message content bytes;
max_artifact_bytes bounds canonical StrategyArtifactV1 bytes. timeout_seconds
is a wall-clock budget across all attempts; the remaining time is passed to the
transport and a late response is discarded as provider_timeout. Retries happen
only up to budgets.max_attempts, and every attempt (including failures and
declared prompt/response hashes) is recorded in provenance.attempts.

provider keys: {"name": lowercase [a-z0-9._-] 1..64,
"requested_model": [A-Za-z0-9][A-Za-z0-9._:/-] 1..128}. No key/endpoint field
is accepted.

### Output (StrategyAuthoringResultV1)

Common keys: schema_version, interface_version, status
(authored|needs_input|refused|failed), reason_codes, errors,
request_fingerprint (authoring request), input_bindings, artifact (full
StrategyArtifactV1 or null), strategy_artifact (descriptor or null),
validation, review, provenance.

Authored result semantics:

- artifact: schema+semantic validated StrategyArtifactV1.
- strategy_artifact: {"artifact_ref": "var/artifacts/sha256/<sha256>",
  "size": int, "sha256": hex, "schema": "StrategyArtifactV1"} for the canonical
  artifact bytes stored in CAS. The blob re-hashes to the descriptor.
- review: {"approved": false, "required": true, "binding": <GeneralS1ApprovalV1
  payload + binding_digest>}. Authoring never marks any task approved.
- validation: {"valid": true, "schema_valid": true, "semantic_valid": true,
  "errors": []}.
- provenance: interface/schema versions, request_fingerprint, input_bindings,
  provider {name, requested_model, actual_model, provider_response_model,
  model_declared_by_model, transport}, prompt {version, system_prompt_sha256,
  user_prompt_sha256, prompt_sha256, estimated_prompt_tokens}, response_sha256,
  tool_versions (interface, prompt version/file hash, python, jsonschema,
  schema file hashes), budget {limits, usage}, attempts, tool_calls (empty; no
  tools exposed), provider_called, generated_at.

prompt_sha256 = sha256(system + "\n\n" + user); response_sha256 =
sha256(message content UTF-8). Artifact provenance is bound by the host:
author="model", model = provider-reported model or requested_model,
model_declared_by_model = model's own claim (untrusted), requested_model,
provider_response_model, prompt_sha256 and response_sha256. Any model-supplied
provenance/identity is overwritten; the declared model name is never
authoritative.

### Status / reason codes

needs_input (frozen inputs missing, invalid, inconsistent, unsupported or
insufficient; no model call): job_invalid, job_not_accepted,
unsupported_intake_mode, contract_missing, contract_not_repair_contract_v1,
contract_invalid, contract_binding_mismatch, cases_missing, cases_invalid,
cases_binding_mismatch, cases_incomplete, oracle_expectation_unsupported,
oracle_expectation_mismatch, analysis_facts_invalid, analysis_binding_mismatch,
insufficient_evidence, operand_binding_missing, capability_invalid,
capability_unsupported, unsupported_scope, model_unable_to_author.

refused (request/policy/integrity refusal): request_invalid,
input_integrity_failed, prompt_content_rejected, budget_prompt_exceeded.

failed (provider or model-output failure; no strategy stored): provider_key_missing,
provider_timeout, provider_http_error, provider_error, provider_malformed_response,
provider_non_json, provider_non_object, forbidden_content, schema_invalid,
semantic_invalid, budget_tokens_exceeded, budget_response_exceeded,
budget_artifact_exceeded, cas_error.

The exit-code oracle scope requires every valid case expectation.exit_code to
be an integer and at least one valid_regression + one invalid_poc case; when
contract stated_criteria.expected_valid_exit_code / expected_invalid_exit_code
are present they must match the case expectations. Unsupported oracle
expectations yield needs_input, never a guessed strategy.

### Prompt policy

prompts/strategy-authoring.v1.md is the versioned generic system prompt; it has
no fixture ids, registers, paths, defect labels or expected strings. The user
payload projects an explicit allow-list: contract id/defect_class/allowed_edits/
repair_policy.stub/site_binding (without free-form evidence)/stated_criteria
valid_behavior+invalid_behavior, bounded analysis binary facts/finding/site
window/operand_map, capability facts, StrategyArtifactV1 schema and bindings.
Case expectations/inputs, expected exit codes, expected_invalid_stderr, job
original_name, evidence artifact contents, budgets, provider config and secrets
are never projected. Every assembled prompt is checked for source markers,
build/fixture paths, oracle/verdict/verifier material and credential-like
strings (including the host env key); a hit returns refused
prompt_content_rejected with no provider call. Binary-derived strings are
treated as untrusted data.

### Human approval binding (GeneralS1ApprovalV1)

The canonical digest matches scripts/run_task.py byte-for-byte:

    payload = {
      "schema_version": "GeneralS1ApprovalV1",
      "job_id": <RepairJobV1.job_id>,
      "job_request_fingerprint": <RepairJobV1.provenance.request_fingerprint>,
      "strategy_artifact": {artifact_ref, size, sha256, schema}
    }
    binding_digest = sha256("GeneralS1ApprovalV1\n" + canonical_json(payload))

It binds Job ID + job request fingerprint (binary/case bundle/evidence bundle/
contract/backends/admission policy) + full Strategy descriptor. Any change to
the job inputs or to the artifact bytes changes the fingerprint/descriptor and
invalidates prior approval; validate-approval also re-reads the CAS blob
(no-follow, size, SHA-256) and can validate the artifact schema (+ semantics
when a contract is supplied). Approval records are {approved: true,
binding_digest, strategy_sha256, job_request_fingerprint, optional schema_version/
job_id/strategy_artifact}; validate_approval_binding returns an error list and
validate-approval also accepts an optional review_binding_digest. The CLI
approval-digest / validate-approval inputs accept request_fingerprint or the
alias job_request_fingerprint (if both are present they must agree).

The authoring request_fingerprint (analysis facts + capability + budgets +
provider + job) is also exposed in the result for audit. Note: GeneralS1ApprovalV1
as enforced by scripts/run_task.py does not include the authoring request
fingerprint; if a future approval version binds it, the contract owner should
version that extension.

### Limitations and honest scope

- This interface proposes a strategy only. It does not compile or execute it,
  does not run the S1 engine, does not run the independent compliance checker,
  does not execute any candidate or ELF, and never writes a verdict/proof.
  Engine compile/apply remains authoritative for final strategy acceptance.
- Tests exercise the authoring flow with a test double model transport and
  synthetic in-envelope facts/CAS inputs. No live model run is claimed by the
  test suite; the default DeepSeek transport is exercised only through a
  patched call_chat test double. CLI author success is tested in-process via
  that double; subprocess CLI tests cover preflight/refusal/approval paths
  without network access.
- Analysis facts and capability shapes are authoring-local typed Python
  interfaces (StrategyAuthoringAnalysisFactsV1 / StrategyAuthoringCapabilityV1)
  pending contract-owned schema versioning. StrategyAuthoringRequestV1 and
  StrategyAuthoringResultV1 themselves are also typed Python interfaces.
- Parameter predicate operands are deliberately unsupported in this interface
  (the S1 v1 engine receives no parameters); only contract operand_map names,
  constants and memory operands are allowed. Predicate node/depth limits mirror
  the engine (32 nodes, 16 depth). Operand map must be explicit in the contract;
  no implicit register default is assumed.
- Provider-reported token usage is only enforceable when the provider returns
  it; when absent, prompt estimates and response/artifact byte limits still
  apply and usage fields are reported as null.
- Prompt token counting is a deterministic estimate, not the provider tokenizer.
- GeneralS1ApprovalV1 binds job request fingerprint + strategy descriptor, not
  the analysis/capability/budget provenance; see above.
- The interface supports one strategy proposal per request; a new authoring
  request creates a new request fingerprint and artifact descriptor.

## Capability context (P1-1, issue #300)

`pipeline/ai/capability_context.py` consumes the contract-owned
`CapabilityProfileV1` (ADR-0016) through the shared analysis matcher so AI
authoring uses the same versioned capability source as analysis/repair/verify:

- `authoring_capability_context(profile, request, now=...,
  current_dependency_versions=..., require_supported=True,
  require_complete_request=True)` builds a prompt-safe context: capability
  id/version, canonical `capability_profile_sha256`, derived status, declared
  scope summary (format/architecture/environment/binary features/defect/
  analysis toolchain/repair backend+atoms/verification/guest), known
  limitations, evidence counts and reference kinds, certification
  version/rule/valid_until/revoked_at, `missing_scope_fields`,
  `dependency_versions_provided`/`dependency_snapshot_complete`/
  `dependency_snapshot_sha256`, `evidence_trust` (`self_declared`),
  `independent_verification_required: true` and
  `self_declared_evidence_only`.
- Execution authoring is strict: `{}`, partial requests and empty required
  lists raise `CapabilityContextError(code="missing_scope_fields", ...)`;
  unknown fields/types raise `invalid_capability_request`; omitted dependency
  snapshots fail with `invalid_capability_profile` carrying
  `dependency_versions_missing`; omitted `now` uses actual UTC.
- In this P1-1 slice self-assembled profiles are capped at `EXPERIMENTAL`, so
  the default `require_supported=True` raises `capability_not_supported` and
  no supported AI context can be produced. `require_supported=False` is
  display-only and still requires a complete request by default
  (`require_complete_request=False` is explicit display-only partial matching).
- `authoring_context_from_registry(profiles, request, ...)` selects exactly one
  scope-matching valid profile; missing scope fields return
  `missing_scope_fields`; ambiguity/missing/invalid profiles fail closed.
- `render_capability_prompt_block(context)` renders a deterministic prompt
  block carrying the capability hash, status, `evidence_trust: self_declared`,
  `independent_verification_required: True` and known limitations; it contains
  no keys, private evidence payloads or source, and declared limitations are
  marked as untrusted descriptive data.
- The context does not change the model-output trust boundary: model output
  remains untrusted data and cannot alter the contract, capability profile or
  verdict. Wiring the block into the strategy-authoring prompt/provenance and
  binding `capability_profile_sha256` through persisted outcomes remain
  follow-up work under #300. Independent issuer signature/artifact verification
  and held-out evaluation admission are future work (see ADR-0016).
