# Guest evidence runbook (multi-class)

**Purpose.** The four multi-class fixtures have construction and static evidence
only. The verdict for them is `unverified` because the dynamic criteria (V2 valid
behaviour, V3 invalid/poc response) need a real Linux execution. This runbook is
the exact procedure that turns `not_run` into evidence. It does not change the
contract, the corpus or the verifier.

## 1. Requirements

- Linux x86-64 (native host, VM, or WSL2 on Windows), glibc, Python 3.11+.
- The repository at the multi-class commit, with `requirements.txt` installed.
- No network, no provider key, no client binaries. Execution is confined to the
  disposable guest; the analysis host never runs an ELF.

## 2. Prepare

```bash
python3 -m pip install -r requirements.txt
python3 -m pytest -q -m "not guest"
python3 fixtures/_builder/build.py --fixture fixtures/null-deref-01 --check
```

`--check` rebuilds the fixture in memory and fails if the committed `vuln.elf`
does not match the checked-in assembly listing. Repeat for the other three
fixtures (`heap-overflow-01`, `use-after-free-01`, `format-string-01`).

## 3. Observe the original

```bash
python3 guest/run_cases.py \
  --fixture fixtures/null-deref-01 \
  --out var/observations/null-deref-01/original.json
```

Expected on the first run: valid cases exit 0 with the input and a LF on stdout;
the 32/64-byte invalid cases terminate with `SIGSEGV`. If a case does not match
the frozen `expected_original`, stop: the fixture or the environment differs
from the contract, and that is a finding to report, not to patch away.

## 4. Produce the candidate

The offline chain writes a candidate without executing anything:

```bash
python3 scripts/demo_multiclass.py --fixtures null-deref-01
# candidate: var/demo-multiclass/null-deref-01/artifacts/candidate.elf
# manifest:  var/demo-multiclass/null-deref-01/artifacts/edit-manifest.json
```

For a real run, replace the demo plan with the approved `FixPlanV2`:

```bash
python3 -m pipeline.repair.apply_plan \
  --fixture-dir fixtures/null-deref-01 \
  --plan var/plans/approved-plan.json \
  --out-dir var/artifacts/null-deref-01
```

## 5. Observe the candidate

```bash
python3 guest/run_cases.py \
  --fixture fixtures/null-deref-01 \
  --elf var/artifacts/null-deref-01/candidate.elf \
  --out var/observations/null-deref-01/candidate.json
```

## 6. Verify

```bash
python3 -m pipeline.verify.verdict \
  --fixture-dir fixtures/null-deref-01 \
  --contract fixtures/null-deref-01/contract.json \
  --cases fixtures/null-deref-01/cases/cases.json \
  --observations var/observations/null-deref-01/candidate.json \
  --manifest var/artifacts/null-deref-01/edit-manifest.json \
  --original-elf fixtures/null-deref-01/vuln.elf \
  --candidate-elf var/artifacts/null-deref-01/candidate.elf \
  --out var/artifacts/null-deref-01/verdict.json
```

Exit 0 with `verified_against_stated_criteria` means every required criterion
passed on matching hashes, scoped to the written contract. Exit 1 with
`unverified` or `rejected` is a real result too; report it with the failing
criteria instead of adjusting the corpus.

## 7. WSL2 alternative

On a Windows host with WSL2 installed, the existing driver runs the original and
the candidate in one guest session:

```bash
python3 guest/live_guest.py \
  --original fixtures/null-deref-01/vuln.elf \
  --candidate var/artifacts/null-deref-01/candidate.elf \
  --cases fixtures/null-deref-01/cases/cases.json \
  --out-dir var/observations/null-deref-01
python3 -m pipeline.verify.verdict \
  --fixture-dir fixtures/null-deref-01 \
  --observations var/observations/null-deref-01/observations-candidate.json \
  ... # the remaining arguments as in step 6
```

## 8. Record the evidence

For each class write down: fixture id, class, binary hash, candidate hash,
manifest hash, contract hash, corpus hash, guest environment (`uname`/libc), the
command lines, the observed exit codes/signals, and the verdict with its
criteria rows. Add the row to `docs/plan/evidence/G5-RECORD.md`. Do not edit
`cases/`, `contract.json` or `fixture-manifest.json` to make a run pass; a change
to the criteria is a new fixture version and a new gate.

## 9. What this does not prove

A passing dynamic run shows the stated criteria held for this corpus on this
guest. It does not prove the program is secure, does not cover inputs outside the
corpus, and does not establish whole-program correctness. The verdict text keeps
that scope next to the label.
