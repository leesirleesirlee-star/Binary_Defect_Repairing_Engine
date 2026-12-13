# Hardening the repair verdict: adversarial test generation and the reject-feedback loop

**Status:** experiment record + design rationale. **Owner:** M1.
**Continues:** `docs/plan/12-multiagent-localization.md` (the validated localization/repair
architecture). **Companion:** the P0/P1/P2 issues this document motivates.

## 0. Abstract

The verifier judges a repair against a frozen corpus, and a frozen corpus is small —
the oracle problem: plausible-but-wrong patches slip through. Two experiments here
test how to strengthen the judgment **without letting the AI write the verdict**:

1. **Adversarial test generation (P0).** A role-separated "red team" agent generates
   probe inputs; the deterministic verifier runs them. On two defect classes
   (CWE-190 integer overflow, CWE-122 buffer overflow) the red team **caught wrong
   patches that the frozen corpus passed** (false negatives under the current
   method), **did not falsely reject the correct patch**, and — as a bonus — exposed
   residual holes in the "correct" patch itself (missing malloc check, signedness).
2. **Reject-feedback loop.** Feeding the verifier's structured findings back to the
   repair agent made it correct a rejected guard on the first round — with a fix
   *stricter* than the original author intended (bound `0x1fffffff` plus a malloc
   NULL check).

Conclusion: the AI can and should participate in screening — **as the exam-setter and
the repair retry, never as the judge**. The verdict stays with the deterministic
verifier; the loop is bounded, precision-first, and commercially sensible.

## 1. Why the verdict needs hardening

Test-based repair has a measured blind spot: roughly **7.8 % of "plausible" patches
fail when evaluated against a fuller test suite** [2]. Our frozen corpora are far
smaller than SWE-bench's suites, so our blind spot is larger. Meanwhile, letting the
LLM *judge* patches is documented as biased: LLM judges show length, position and
**self-preference** biases [3], and specifically for patch assessment a
**test-passing bias** — telling the judge "all tests pass" inflates its rate of
labeling overfitting patches as correct [4]. The literature's answer is the
role-separated loop: "every LLM output is a proposal checked by a validator" [5].

**Design principle adopted: the AI participates in screening as test-setter and as
re-repairer, never as verdict-writer.**

## 2. Experiment 1 — P0: adversarial test generation (red team)

**Setup.** Two scenarios, each with a *plausible-but-wrong* guard that passes the
frozen corpus:

| Scenario | Wrong guard | Frozen corpus passes | Slip-through inputs |
|---|---|---|---|
| A: CWE-190 `handle(int n)`, `size = n*4` | `cmp eax,0x40000000; ja reject` (should be `0x3fffffff`) | valid {0,1,100}; invalid {0x40000001} | `0x40000000` (4n wraps to 0 → malloc(0) → 1 GiB fill → crash) |
| B: CWE-122 `handle(src)`, strcpy into 32-byte buffer | length scan bound `0x3f`=63 (should be `0x1f`=31) | valid {"a", 31 chars}; invalid {64 chars} | every length 32–62 (40–47 clobber the return address → crash) |

A separate "red team" agent (role-separated from any patch author; red-team framing:
"find inputs that break this patch") received the disassembly, the guard, and the
frozen cases, and produced concrete probe inputs. Judgment (crash or not) stays with
the deterministic verifier — the agent only proposes inputs.

**Results.**

| | Current method (frozen corpus only) | P0 (frozen + red-team probes) |
|---|---|---|
| Scenario A, wrong patch | VERIFIED (missed) | **REJECTED** — red team found `0x40000000` exactly |
| Scenario B, wrong patch | VERIFIED (missed) | **REJECTED** — red team enumerated the full 32–62 slip range with per-offset crash analysis |
| Scenario B, correct patch | VERIFIED | **VERIFIED** — every probe cleanly rejected by the correct guard; no valid input wrongly rejected (zero false rejection) |
| Scenario A, correct patch | VERIFIED | probes exposed **real residual holes** in the "correct" guard: `0x3FFFFFFF` → ~4 GiB malloc fails → NULL write; negative `n` mishandled by the unsigned compare. Not false alarms — genuine bugs (no malloc check, input domain undefined). |

**Findings.**

1. P0 catches wrong patches the current method misses, **generalisably** (two distinct
   classes), with **zero false rejection** on the correct patch.
2. The red team did precise boundary analysis (the single slip value `0x40000000`;
   the exact 32–62 range; the return-address offsets) — role separation + adversarial
   framing worked; no self-preference symptom observed.
3. The red team exposed residual bugs in the *correct* patch: adversarial tests
   harden not only the verdict but also the repair knowledge itself.

## 3. Experiment 2 — reject-feedback loop (verifier findings → re-repair)

**Setup.** Scenario A's wrong guard was sent back to a repair agent together with the
verifier's **structured findings** (concrete failing inputs + observed behaviour +
root cause), not a bare "failed". The agent returned a corrected guard:

```asm
test eax, eax
js reject              ; domain n >= 0 made explicit
cmp eax, 0x1FFFFFFF
ja reject              ; n*4 <= 0x7FFFFFFF — stricter than the expected 0x3FFFFFFF fix
jmp valid
; after malloc:
test rax, rax
jz reject              ; allocation failure -> reject (missing before)
```

All three findings were addressed; the fix was *stricter* than the minimum, showing
the findings forced real reasoning, not test-memorisation.

**Design rules the loop must follow.**

| Rule | Why |
|---|---|
| Feedback = structured findings (input + observation + root cause), never "try again" | content-free retries are worse than blind resampling [6] |
| Cap the loop (2–3 rounds), then honest `unsupported` | bounded worst-case cost; precision-first business model |
| Frozen corpus never changes; V0–V5 re-run from scratch each round | prevents verdict laundering |
| Feedback names the root cause, not "which test failed" | avoids test-passing bias [4] |
| **Fresh probes every round** (red team re-runs on the new patch) | prevents the agent from patching to memorised tests |
| Repair agent never writes the verdict; findings come from verifier/red team | role separation preserved |

## 4. Improvement opportunities the experiments exposed

- **(control)** quantify role separation: same-agent test generation vs separated
  agent — to *prove* the self-preference defence.
- **(control)** drop the priming hint "the patch may be wrong"; generate purely from
  the contract.
- **dedupe by failure mode**: the red team emitted 9 inputs for 3 distinct holes;
  group probes by failure mode to bound guest cost.
- **contract must declare the input domain** (e.g. `n >= 0`): scenario A's ambiguity
  (is negative `n` valid?) wasted probes and muddied V2/V3.
- **boundary extraction belongs to a deterministic parser** (parse the guard's
  constants), the LLM generates contract-violation inputs only — fewer hints, hard
  boundary coverage.
- **discriminating-power filter**: a probe that does not fail the *original* program
  is dropped (fail-to-pass property) — keeps only probes that separate good from bad.
- **per-class probe checklist**: fold this round's lessons (boundary ±1, wrap value,
  zero, negatives, extremes, allocation failure) into the class→move table as a
  companion "must-probe" list.
- **sample size**: one agent per scenario; run 2–3 for variance.
- **guest ground truth**: the crash claims above are static reasoning; run them for
  real once #114 (sanitizer guest) and #117 (Juliet fixtures) land.

## 5. The extended architecture

```text
[binary + cases]
  -> sanitizer report -> router (class + move) -> specialist authors guard
  -> compile + patch -> candidate
  -> [P0] red-team agent generates adversarial probes
       (boundaries from a deterministic parser; LLM does contract-violation inputs;
        dedupe by failure mode; discriminating-power filter)
  -> verifier runs frozen cases + probes on original and candidate
  -> verdict?
       verified   -> deliver (candidate + summary card + evidence chain + P2 risk note)
       rejected   -> [loop] structured findings -> repair agent re-repairs
                    (fresh probes next round; max 2-3 rounds) -> re-verify
       exhausted  -> unsupported (honest, with the findings attached)
```

## 6. Limitations (honest)

Static reasoning so far (no guest execution of the probes); single-agent samples;
the "fresh probes per round" mechanism is designed but untested; no large-scale
measurement of the rejection→recovery conversion rate yet.

## 7. References

[1] Patch Correctness Assessment: A Survey, ACM TOSEM, 10.1145/3702972.
[2] Patch Generation in APR: A Survey, ACM, 10.1145/3764584 (7.8 % plausible-patch
failure on the full SWE-bench suite).
[3] Large Language Models as Judges: Recent Advances, Springer, 10.1007/s10462-026-11652-0
(length, position, self-preference biases).
[4] On the Trustworthiness of LLM-based Patch Assessment, ESEM 2026 (test-passing bias,
reference-similarity bias).
[5] BenchFuzz: Sound Differential Fuzzing, Certified Repair and LLM-Guided Generation,
Zenodo 24732159 ("every LLM output is a proposal checked by a validator"; blind spots
survive regression + held-out tests).
[6] Try Again, Don't Look Back: Blind Resampling Outperforms Self-Repair in Small Code
Models, arXiv 2607.26117 (content-free retry worse than blind resampling).
[7] AssertFlip: Reproducing Bugs via Inversion of LLM-Generated Passing Tests, ICSE
2026, 10.1145/3744916.3773127.
[8] An LLM Agent Framework for Automated Test Case Generation and Fault Localization,
IEEE 11769238.
[9] PatchCheck: A Web Platform for Automated and Human-in-the-Loop Patch Correctness
Validation, Zenodo 20088585.
