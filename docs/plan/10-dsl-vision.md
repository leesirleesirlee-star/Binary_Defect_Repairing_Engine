# Vision: from audited primitives to an audited DSL (C phase)

**Status:** proposal for the team discussion, 2026-12-03. Not approved.
**Owner:** M1 to decide, M5 to build, M3 to certify, M4 to prompt, M2 to surface.
**Related:** ADR 0005, `docs/plan/07-multi-class.md`,
`docs/plan/09-team-assignments.md`.

## 1. Why this phase exists

The current engine lets the model choose one of four audited primitives. That is
safe and cheap, but the model does not author the repair logic: every new class
still needs a new primitive written by us. The course review asks whether an
AI-assisted repair engine can do more than one class; the next question is
whether the model can compose a repair the primitive library does not contain.

The C phase keeps the project's evidence discipline and gives the model a
**bounded authorship**: it writes the guard as an audited program, the engine
compiles it, the verifier certifies it, the human reviews it, and the guest
decides the dynamic outcome.

Two variants are on the table:

| Variant | Model writes | Strength | Risk |
|---|---|---|---|
| **C′ composed predicates** | an ordered list of 1-2 audited checks over role-bound registers | high, every check is a known template | moderate; the certificate is still a shape check |
| **C free DSL** | a small guard program (compare, branch, scan, reject) | highest expressiveness | the certificate proves structure, not semantics; wrong logic is easier |

**Recommendation:** build C′ first. It answers the teacher's point (the model
composes a repair) while every compiled predicate is still an audited template.
Treat C as a research extension only if C′ leaves a real class unsupported.

## 2. The DSL (C′)

A plan selects an **action** and its **checks**, with frozen parameters:

```json
{
  "schema_version": 3,
  "action": "site_guard",
  "site": "0x401451",
  "checks": [
    {"predicate": "nul_within", "role": "source", "limit": 32},
    {"predicate": "nonnull", "role": "destination"}
  ],
  "reject": {"message_criterion": "invalid_stderr", "exit_code": 1},
  "accept": "tail_jump_site_target"
}
```

Supported actions (each an audited template):

| Action | Effect |
|---|---|
| `site_guard` | compile the checks at the call site; accept tail-jumps, reject writes and exits |
| `literalize_format` | rewrite the format argument to a fixed literal, then tail-jump |
| `bypass_call` | replace the call with NOPs |
| `clamp_size` (future) | compare a size argument and replace it with a safe value |

Supported predicates (each a compiled template with a certified shape):

| Predicate | Meaning | Compiles to |
|---|---|---|
| `nul_within(role, n)` | the source string terminates inside `n` bytes | bounded NUL scan |
| `nonnull(role)` | the pointer is not NULL | `test reg, reg` |
| `no_byte(role, value)` | the string contains no byte `value` | bounded byte scan |
| `value_le(role, n)` | an integer argument is `<= n` | `cmp reg, imm` |
| `same_region(role_a, role_b)` (future) | two pointers are in the same allocation | range compare |

**Role binding** is the safety mechanism that keeps the model from checking the
wrong register: the finding declares which register holds the destination, the
source and the size (`roles`: `destination=rdi`, `source=rsi`, ...). The planner
may only reference a role, never a register name, and the compiler maps the role
to the register recorded in the finding. A plan that names `rdi` directly is
rejected.

**Limits:** at most two checks per site, at most 32 bytes per check parameter,
compiled stub <= 256 bytes, data <= 64 bytes, no new imports, no memory writes
outside the fixed scan reads, syscalls limited to `write` and `exit_group`.

## 3. Compile, certify, review

```text
model plan (JSON, roles + predicates)
        │  validate: schema, allowed action, allowed predicates, role binding
        v
pipeline/repair/dsl.py
        │  compile each predicate from the audited template, then the reject path
        v
compiled stub + EditManifestV2 (primitive = "dsl:<action>", predicates recorded)
        │
        v
pipeline/verify/multiclass.py
        │  V4-generic: redirect in range, whitelist decode, predicate shapes present,
        │  reject path writes the contract message and exits 1, accept path is one
        │  tail-jump, no other effects, size limits
        v
human review (plan + compiled stub)  ->  guest records V2/V3  ->  verdict
```

The certificate becomes **generic** rather than per-primitive: it does not care
which predicate was selected, only that the stub is a whitelisted composition,
that the role mapping matches the finding, and that the accept/reject paths are
exactly as declared. The per-predicate part is a decode-and-match of the
template, so a wrong template is `not_run`, never `pass`.

## 4. What each layer must change

| Layer | Change |
|---|---|
| Analysis (M4) | finding v3 records role bindings (destination/source/size registers) and the site target; no new class logic |
| Planning (M4) | `FixPlanV3`: action + checks + parameters; prompt v3 teaches the catalogue and refuses register names |
| Repair (M5) | `pipeline/repair/dsl.py`: compiler + validator; `apply_plan` accepts `FixPlanV3`; the four current primitives become the first entries of the catalogue |
| Verification (M3) | generic V4 certificate; per-predicate template match; negative tests for wrong role, wrong order, extra byte, wrong message |
| Console (M2) | show action, checks, role mapping and the compiled stub; approval wording says "model-authored, machine-checked, not yet guest-verified" |
| Audit (M4) | rubric adds "predicate adequacy": do the chosen checks actually cover the contract? |

## 5. Phased plan

| Phase | Content | Gate |
|---|---|---|
| **C0** | spec + schema + compiler/validator + generic certificate; the four existing repairs re-expressed as DSL plans and byte-compared with the primitives | parity on four classes, validator rejects five negative programs |
| **C1** | model-generated DSL plans for the four classes (three runs each), human scoring, comparison with the primitive route | an audit report; no correctness claim yet |
| **C2** | one proof class that needs composition: CWE-190 size clamp + copy bound, or a double-free guard | new fixture, frozen contract, DSL plan, static certificate |
| **C3** | guest evidence for C0-C2; verdicts | dynamic criteria pass on a Linux guest |

C0 and C1 are the decision point. If the validator cannot keep the certificate
deterministic, stop at C′ with the primitive catalogue and say so in the report.

## 6. Threat model and mitigations

| Threat | Mitigation |
|---|---|
| model checks the wrong register | role binding; plans may not name registers; validator maps roles to finding registers |
| model picks a check that passes but is semantically wrong | predicate catalogue + audit rubric "adequacy" + human review + guest evidence |
| compiled stub has an unintended effect | whitelist decode; fixed reject path; accept path must be exactly one tail-jump; size limits |
| certificate drifts into "it looks right" | `not_run` on any unrecognised layout; negative tests in the verifier suite |
| console presents a model plan as verified | provenance badge; `not_run` never rendered as success; verdict only from the verifier |
| scope creep before guest evidence exists | C0 starts only after W1-3 (guest run) is scheduled |

## 7. Open questions for the team

1. **Is C′ enough?** It answers "the model composes the repair" without free
   assembly. Does the course review need free DSL, or is composition credible?
2. **What is the stop criterion?** Proposed: if C0's certificate cannot be made
   deterministic on four classes, we publish C as future work and keep the
   primitive library.
3. **Which proof class?** CWE-190 (size clamp + copy bound) exercises two checks
   and a value predicate; CWE-415 (double free) needs lifetime state and is
   likely out of reach. Recommend CWE-190.
4. **Who signs the DSL spec?** M5 authors, M1 approves, M3 certifies; the spec is
   frozen before the model is prompted.
5. **Key and Linux availability?** C1 needs a provider key and three runs per
   class; C3 needs a Linux guest. Without either, C stays at construction level.
6. **Time budget.** Rough: C0 two weeks, C1 one week, C2 one week, C3 two days,
   plus review. Decide against the course deadline before starting.
7. **What do we tell the teacher now?** The honest line: the engine is
   class-extensible today; letting the model author checks is the next step, and
   its limit is still the contract and the guest, not the model's knowledge.

## 8. Non-goals

- Not "repair any vulnerability". The DSL widens what the model may compose; it
  does not remove the need for a contract, a certificate and dynamic evidence.
- Not arbitrary machine code. The model never emits bytes; the engine compiles a
  whitelisted program.
- Not a replacement for the signed single-class chain. MVP2's CWE-121 evidence
  stays the reference.
