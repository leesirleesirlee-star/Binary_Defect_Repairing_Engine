# D3 Oracle Authority / Expiry / Trust-Boundary Impact Analysis (M1 decision support)

**Status: D3 FORMALLY DECIDED by M1 (@leesirleesirlee-star) 2026-12-18 (#387 issuecomment-7843857469; verbatim in 30-m1-decision-records-2026-12-18.md). Oracle authority limited to declared behavioural criterion/profile (currently OracleExitV1) on frozen CaseSet; M3 Independent Verify is sole writer/signature issuer of final claim status; state semantics and production Verified/Release conditions per M1 decision; currently NO production SUPPORTED capability admitted; D4 remains PENDING_FORMAL_M1_D4. Original analysis/options retained as support material.** No OracleProfileV1 schema change, no expiry policy implementation, no production Verified/Release semantic change, and no code change is made or authorized by this document. M2 does not decide D3. All options below are for M1 comparison.**

- Date: 2026-12-18 23:02 Asia/Singapore.
- Related: #387 threat model (D1), 22-m1-governance-decision-request.md (D1-D4), #382 parity audit G-2 (Oracle expiry not representable in OracleProfileV1), #383 P0-09 audit, #355/#367/#368/#369 open stack.
- Current facts: OracleProfileV1 immutable versioned profile has no expiry/valid_until/revoked field; current four-surface tests document G-2 and treat capability valid_until / guest attestation expires_at as closest expiry analogues fail-closed. No persisted expired-Oracle acceptance exists; do not invent one in tests. Agent signer authenticity for Oracle/verifier is D1 (#387) and unresolved.

## 1. Decisions M1 must make (D3 output fields)

| Field | Required content |
|---|---|
| ORACLE_AUTHORITY | Final authority scope of Oracle vs Independent Verifier vs human Release; who may declare pass/fail |
| EXPIRY_POLICY | Point-in-time strict, bounded execution lease, check-at-start, or other; when Oracle evidence is valid |
| CLOCK_TRUST_POLICY | Trusted UTC source(s), allowed skew, behavior on clock jump/rollback/unavailable; monotonic clock use for local lease intervals only |
| SIGNER_TRUST_POLICY | Oracle issuer identity/trust root, key rotation/revocation/history semantics; relationship to D1 |
| EXECUTION_EXPIRY_POLICY | What happens if Oracle expires/revokes during execution; atomic boundary; already-started jobs |
| REPLAY_POLICY | Historical replay validity vs current production Verified authorization; key validity at original signing time vs now |
| BINDING_POLICY | Required bindings to Job/Request, Original, Candidate, Contract, CaseSet (canonical digest), OracleProfile/version, Verifier/version, Capability/Backend, Outcome/EvidenceBundle |
| FAILURE_STATE_POLICY | oracle_expired/revoked/unknown_signer/binding_mismatch/not_run/unsupported/uncertain/budget_exhausted/verifier_failed behavior and monotonicity |
| PRODUCTION_VERIFIED_GATE | Necessary conditions for production Verified (Oracle PASS + Independent Verifier PASS + D1 authenticity + D3 binding/failure rules + R1 policy) |
| RELEASE_GATE | Evidence integrity/authenticity and human release authorization remain separate; no automatic Release from Oracle/Verifier PASS |

Each decision record must include DECISION, DECIDED_BY, DATE, BOUNDARIES (allowed/forbidden), REQUIRED_PR, RESIDUALS, EFFECT_ON_VERIFIED_RELEASE. Until recorded: PENDING_M1_DECISION.

## 2. Policy options (at least two)

| Option | Meaning | Security impact | Implementation cost | Availability | Key risk / D2 coupling |
|---|---|---|---|---|---|
| A: Strict point-in-time validity | At final verification/claim persistence, require Oracle evidence unexpired and trusted by current policy; reject expired/revoked before any Verified claim | Strongest temporal check; minimizes stale Oracle usage | Medium: needs trusted time, issuer/expiry fields or signed validity record, schema/version decision, failure states | Long-running tasks may fail if expire mid-run; need re-issuance | Depends on trusted UTC/clock skew and issuer trust D1; in-flight expiry must be defined |
| B: Bounded execution lease | Validate Oracle before execution and authorize a bounded lease/window; final verification honors lease + bindings + revocation rules; lease expiry/revocation fail closed | Better for long tasks; bounded stale window; requires atomic authorization | High: lease state, atomic transitions, execution binding, audit, expiry/cleanup, D2 interaction | Better for long tasks | Lease does NOT equal strong revocation; D2 must define atomic boundary/revocation semantics; lease TOCTOU if not atomic |
| C: Check at task start only | Validate Oracle at start, no checks during execution | Weakest; stale/revoked Oracle can produce Verified after expiry | Low | Highest | Not recommended as production default; long tasks may verify under expired/revoked authority |
| D: External trusted Oracle authority / refresh service | Verifier queries or refreshes signed Oracle validity from an external trusted authority with replay/revocation support | Strong if trust root/protocol robust; external dependency | High | Depends on service availability; offline issues | New trust/availability boundary; M1 architecture decision; not implemented |

Recommendation (not decision): evaluate A vs B against real task durations/offline requirements; avoid C as production default; consider D only if a trusted authority service is in scope. B must be coupled with D2; A still needs clock/issuer rules. Do not implement any option before M1 decision.

## 3. Issuer and trust-chain scenarios

- Oracle signed while key valid, verified after key rotation -> policy for historical signature validity.
- Oracle signed then key revoked -> whether historical evidence is invalidated, re-issued, or marked revoked.
- Unknown signer / untrusted root / signer outside authorized scope for Contract/CaseSet/Profile -> fail closed.
- Profile version updated while old evidence submitted -> require exact Profile/version/digest binding.
- Signing time vs validity window vs actual execution time inconsistent -> fail closed; current policy must be defined.
- Replay: historical evidence may be reproducible under original trust state, but current production Verified must be separately authorized; replay must not extend expiry or upgrade status.
- M1 must decide whether rotated-but-not-revoked historical signatures remain trusted; whether revoked-key history is always invalid; whether replay uses original-time trust snapshot; whether production Verified requires currently valid root. Proposed separation: replay/reproducibility vs current production authorization.

## 4. Clock trust and skew

Analyze and decide:
- wall-clock forward jump/rollback; cross-machine skew between issuer and verifier; time source unavailable; missing/malformed/contradictory time fields; time adjustment during execution.
- Trusted UTC source/authority; maximum allowed skew; fail-closed when time uncertainty exceeds policy; whether monotonic clock is used to measure local lease intervals; whether offline verification is allowed and how time is anchored.
- Monotonic clocks can measure local elapsed time but cannot replace trusted cross-machine UTC for Oracle expiry.
- Failure behavior: expired/uncertain/unknown time must not upgrade to Verified; clock rollback must not extend validity; jump must not silently shorten/extend.

## 5. Required binding relationships

| Bound object | Must prove |
|---|---|
| Job / Request | Oracle result belongs to this exact job/request (job id + request fingerprint) |
| Original Binary | Oracle result addresses the correct original binary (SHA-256, size) |
| Candidate | Oracle result addresses this exact candidate (SHA-256, size; manifest binding) |
| Contract | Current frozen Contract (canonical digest + contract freeze; not mutable name) |
| CaseSet | Exact CaseSet/ExecutionCaseSet canonical content digest, not name/label only |
| Oracle Profile | Exact Profile id/version/SHA-256 and version binding; no name-only matching |
| Verifier | Independent verifier identity/version/verdict binding; no self-reporting |
| Capability / Backend | Allowed capability/backend matching profile/attestation policy |
| Outcome / EvidenceBundle | Final result remains bound to original verification evidence; no rebinding/rewriting |

Bound digests must be canonical content digests; names/labels/versions alone insufficient.

## 6. Failure-state semantics matrix

| State | Meaning | May enter Verified? |
|---|---|---|
| oracle_expired | Oracle evidence expired | No |
| oracle_revoked | Oracle authorization revoked | No |
| oracle_unknown_signer | Unknown/untrusted signer or out-of-scope issuer | No |
| oracle_binding_mismatch | Oracle not bound to current job/binary/candidate/contract/case-set/profile/verifier | No |
| not_run | Verification not executed | No |
| unsupported | Capability unsupported | No |
| uncertain | Verification result uncertain | No |
| budget_exhausted | Execution/verification budget exhausted | No |
| verifier_failed | Independent verifier failed | No |
| oracle_pass + verifier_pass | Both pass | Only if all other Verified conditions (D1 authenticity, bindings, failure/time/revocation, R1 policy, contract/caseSet) are met |
| release | Human Release Approval | Separate gate; never implied by proof PASS/Evidence integrity |

Monotonicity: non-PASS/expired/revoked/uncertain states must not be upgraded to Verified by retry, GUI rendering, manual JSON edit, or EvidenceBundle rebinding. Oracle pass + verifier pass still does not authorize Release.

## 7. Negative test requirements for future implementation (after M1 decision)

D3-N01 expired Oracle fail closed; N02 Oracle expires during execution (per selected policy/lease); N03 revoked Oracle fail closed; N04 unknown signer fail closed; N05 key rotation per history policy; N06 clock rollback must not extend validity; N07 clock forward jump must not extend/shorten silently; N08 skew beyond allowed -> fail closed; N09 Profile version mismatch fail closed; N10 Contract digest mismatch fail closed; N11 CaseSet content changed with same name fail closed; N12 Candidate replaced reusing old Oracle fail closed; N13 Verifier version not permitted fail closed; N14 Oracle PASS + Verifier FAIL not Verified; N15 Oracle FAIL + Verifier PASS not Verified; N16 expired Oracle replay must not extend validity; N17 EvidenceBundle rebound to another job fail closed; N18 forged oracle_pass metadata cannot bypass real evidence verification.

If M1 selects Option B (lease), also require: lease timeout; lease renewal failure; revocation during execution; execution-state vs lease-state race; duplicate consumption by multiple executors; state store unavailable; authorization succeeded but Apply not started; revocation after Apply started. These become formal acceptance tests only after M1 decision.

## 8. Responsibility boundaries / non-goals

- M1: ORACLE_AUTHORITY, EXPIRY_POLICY, CLOCK_TRUST_POLICY, SIGNER_TRUST_POLICY, EXECUTION_EXPIRY_POLICY, REPLAY_POLICY, BINDING_POLICY, FAILURE_STATE_POLICY, PRODUCTION_VERIFIED_GATE, RELEASE_GATE; coordination with D1/D2/D4.
- M2: prepare analysis/options/test matrices and, after decision, scoped implementation PRs with module boundaries/tests; no schema/expiry/verified-semantics change before decision.
- Proposed architectural distinction for M1 review: Oracle evaluates declared case expectations; the Independent Verifier independently derives and validates contract-bound edit constraints and candidate properties. The final authority relationship and conflict-resolution policy remain PENDING_M1_DECISION. Neither is self-certified by AI/Engine; human Release approval remains separate.
- Non-decisions: no OracleProfileV1 expiry field/schema version chosen, no lease/lock implementation, no key algorithm/store selected, no historical evidence reclassification, no production Verified/SUPPORTED/Release claim.
- Pending evidence: PRODUCTION_SANDBOX_ACCEPTANCE remains NOT CONFIRMED (24); G-2 Oracle expiry remains OPEN pending this D3; #275 publication acceptance DEFERRED.


## Decision record link
- See 30-m1-decision-records-2026-12-18.md D3; this analysis remains the M1 support material; no schema/expiry/Verified semantic change implemented by M2.
