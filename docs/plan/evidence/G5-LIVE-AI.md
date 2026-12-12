# G5.x — Live model-authored guard and guest verdict (2026-12-12)

**Status:** evidence record for the first **live** (real provider, not mock)
model-authored machine-code repair; addendum to the G5 record. It does not
reopen G0–G4 and does not change any frozen fixture, contract, corpus or
verifier rule.

**Why this record exists:** the project's brief asks the model to author the
machine-instruction patch directly. Before this record the guard-DSL path was
tested only with a mock provider (the "parts ready, never switched on" state).
Here a real model call authored a `FixPlanV3`, the engine compiled it, and the
disposable guest judged the candidate.

## 1. Inputs and provenance

| Item | Value |
|---|---|
| Fixture | `null-deref-01` (CWE-476, fixture revision 2) |
| Defect site | `0x401432` (`call strcpy@plt`) |
| Provider / model | live DeepSeek-compatible API; the gateway reports `deepseek-flash` |
| Audits | 3 independent runs, same prompt hash |
| Prompt SHA-256 | `a11ab656def951b3c1b162a08fbe24f5a49e9775001106b371240aa8f67f3c08` |
| Schema validity | **3/3** schema-valid `FixPlanV3` |
| Token usage | 9459 / 9500 / 9607 |
| Chosen plan | run 1, `plan-675caf0a34ed` (run 3 authored the same guard) |
| Candidate SHA-256 | `04115ddd8dfc8f6fbfdd13623c395d08a0263dfc6b7a70209f2726b234a65b83` |

The chosen guard source (model-authored):

```asm
test {destination}, {destination}
jnz .valid
jmp .reject
```

Run 2 is retained in the raw records as a real model error: its length-scan
path can accept a NULL destination (it jumps to `.valid` after the scan even
when `rdi == 0`), so plan selection picks run 1/3. The raw model text is
untrusted display data, never a verdict.

## 2. Host-side compilation

```bash
python scripts/live_evidence.py \
  --fixture fixtures/null-deref-01 \
  --plan docs/plan/evidence/live-ai-2026-12-12/plan.json \
  --finding docs/plan/evidence/live-ai-2026-12-12/finding-v3.json \
  --out var/live/null-deref-01
```

Observed: `candidate_written: true`, `fixture_unchanged: true`,
`executed_on_host: false`. Host static verifier: V0/V1/V4 pass, V2/V3
`not_run`, verdict `unverified` (no execution on the host).

The DSL fix in this change binds the documented engine-owned `.reject` label:
the prompt tells the model it may branch there, but the compiler did not define
it, so the model's first live guard failed to assemble. Binding the label adds
no bytes; the audited primitives remain byte-identical (parity tests).

## 3. Guest execution and deterministic verdict

The guest was a Lima Ubuntu VM on the analysis host. The host is aarch64, so the
x86-64 fixture was executed through the VM's registered `qemu-x86_64` binfmt
handler. Environment (full copy:
`docs/plan/evidence/live-ai-2026-12-12/guest/environment.txt`):

```text
Linux lima-binaryrepair 6.8.0-149-generic #149-Ubuntu SMP ... aarch64 GNU/Linux
glibc 2.39
qemu-x86_64 version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.18)
binfmt qemu-x86_64: enabled, interpreter /usr/libexec/qemu-binfmt/x86_64-binfmt-P
```

Commands (inside the VM; observations copied back to the host):

```bash
ulimit -c 0   # qemu-user core dumping made one crash case time out; no core is needed
python3 guest/run_cases.py --fixture fixtures/null-deref-01 --timeout 10 --out original.json
python3 guest/run_cases.py --fixture fixtures/null-deref-01 \
  --elf candidate.elf --out candidate.json
```

Observed:

- Original check: `outcome: observed_original`, `reason: all_cases_match` —
  all five valid cases exit 0 with the input + LF, both invalid cases
  `SIGSEGV`.
- Candidate: `verified_against_stated_criteria`; V0/V1/V2/V3/V4 pass, V5
  `not_run`; verdict SHA-256
  `5e3b8f9ddd97ee0233af1ea07ef0d3c6839be73a020f82154f51b9bb64bb28ea`.

## 4. Files

`docs/plan/evidence/live-ai-2026-12-12/`:

| File | Content |
|---|---|
| `plan.json` | chosen model-authored `FixPlanV3` |
| `finding-v3.json` | site + role binding used by the compiler (destination=rdi, source=rsi) |
| `audit-records-3-runs.json` | all three live runs: raw response, plan, prompt hash, usage |
| `disassembly-view.json` | prompt input view (deterministic) |
| `edit-manifest.json` | `EditManifestV2` replaying the candidate |
| `candidate.elf` | compiled candidate (16 KiB) |
| `verdict-static-host.json` | host static verdict (V2/V3 `not_run`) |
| `guest/original.json`, `guest/candidate.json` | guest observations |
| `guest/original-check.json` | G1 original oracle check |
| `guest/verdict.json` | deterministic verdict |
| `guest/environment.txt` | guest kernel/qemu/binfmt facts |

The provider key is not in this directory, the records or the logs.

## 5. Boundaries and follow-ups

- **Emulated guest.** The execution is real but the x86-64 target ran under
  `qemu-user` on aarch64. The original oracle matches on all cases, which
  corroborates emulation fidelity for this fixture; a native x86-64 rerun
  remains recommended before quoting this as the canonical dynamic evidence.
- **One class, one site.** This is a live instance of the guard-DSL route for
  CWE-476, not a claim for the other classes or for arbitrary binaries.
- **Console path still limited.** `app/live_audit.supports_task` keeps live
  audit on the signed schema-1 fixture; this run used the audit harness directly
  (the multi-class console path is follow-up #96).
- **Scope of the verdict** remains the frozen ContractV2 + CaseSetV1; it is not
  a proof of whole-program correctness or security.

## 6. Reproduce

See `docs/plan/evidence/live-ai-2026-12-12/README.md` for the exact commands
(audit harness, compile, guest run, verifier). CI cannot own this leg yet: the
OAuth token used for this branch cannot push a new workflow file
(`workflow` scope); the YAML and commands are recorded in the evidence README
so the owner can add it with a workflow-scoped token or in the M1 session.
