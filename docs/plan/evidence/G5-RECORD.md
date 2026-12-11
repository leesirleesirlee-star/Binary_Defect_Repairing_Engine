# G5 — multi-class static evidence

**Gate:** G5 (additive multi-class increment; it does not reopen G0-G4)
**Date:** 2026-12-03
**Owner / signatory:** M1 (`@leesirleesirlee-star`)
**Branch:** `feat/integration/multiclass-2026-12-03`
**Commit:** `06b23cd64e6fdc64d1fa2b7eac167710a7dd735c`
**Decision record:** ADR 0005 (`docs/adr/0005-multi-class-repair.md`)
**Scope and class matrix:** `docs/plan/07-multi-class.md`

**What this record signs:** four additional defect classes are wired through the
same detection -> permanent primitive -> static certificate chain, with frozen
fixtures, contracts and corpora; the offline chain produces candidates and the
verifier returns `unverified` with the dynamic criteria `not_run`.

**What this record does not sign:** any dynamic proof for the four new classes.
There is no guest observation on the analysis host, so no
`verified_against_stated_criteria` is claimed. A static certificate is not a
repair proof.

## 0. Dynamic evidence addendum (2026-12-11)

The dynamic criteria are no longer `not_run`. The
`.github/workflows/guest-evidence.yml` workflow ran on a disposable `ubuntu-latest`
runner (a GitHub Actions x86-64 VM) and produced real dynamic verdicts for the four
classes:

| Fixture | V0 | V1 | V2 | V3 | V4 | Verdict |
|---|---|---|---|---|---|---|
| `heap-overflow-01` | pass | pass | pass | pass | pass | `verified_against_stated_criteria` |
| `format-string-01` | pass | pass | pass | pass | pass | `verified_against_stated_criteria` |
| `null-deref-01` | pass | pass | **fail** | pass | pass | `rejected` |
| `use-after-free-01` | pass | pass | **fail** | pass | pass | `rejected` |

Two classes now have dynamic proof; two are `rejected` on V2 (valid behaviour): the
candidate breaks correct inputs. Both rejections fail the same way — V2 fails on the
valid cases (`null-deref-01`: `valid-0/1/5/31/punct`; `use-after-free-01`:
`valid-0/1/5/punct`), while V3 (invalid response) and V4 (static certificate) pass.
The rejection is triaged in issue #104 (assigned to M5, with M3 to cross-check the
contract). It is a real finding, not a hidden failure.

**Guest environment:** `ubuntu-latest` (GitHub-hosted x86-64), a fresh VM per run.
The workflow uploads the observations and verdicts as evidence artifacts.

This addendum supersedes the `unverified` / `not_run` labels in section 2 for these
four classes. The signed single-class (CWE-121) chain and G1-G4 are unchanged.

## 1. Frozen inputs

| Fixture | Class | Binary SHA-256 | Contract SHA-256 | Corpus SHA-256 (prefix) |
|---|---|---|---|---|
| `heap-overflow-01` | CWE-122 heap-buffer-overflow | `811b8b1f4a48fc50d8741d3dea667246346a1b848c6188a2f183d7af4ca23807` | `abdf0144f112cf91b3e6827cc4e26e3a337d9baab76a1a185634b1d936ac8084` | `7f3b01c1ac6b110c3ad839e053010626…` |
| `null-deref-01` | CWE-476 null-pointer-dereference | `8510fef9e7db85579e0e0c7786f304f48447225c214d448db0ee96a071407f83` | `cebcc6312d1a9c753e6b170dc372c034d66172460b08ce1903ee391f4bd6bce0` | `09068c93473043b5420d136f5f5791ba…` |
| `use-after-free-01` | CWE-416 use-after-free | `c16673a9f01eff2b37557b300b174db06c72eb3f4919d172b59461f56c0e4277` | `80106bcce0dd10a548d329233dd953baa733df7271aca12dc12c4418028ce387` | `570217367feb95bd6b4d5a5a40bc7bc9…` |
| `format-string-01` | CWE-134 uncontrolled-format-string | `fb75489c691fcc74510890c3ba13e0946703c66de5fad09caaa39501a1424f37` | `d340db4f55e2b848709e88410ed21c39fd769e9a80be7b9e5aa4d7966df363a4` | `a9dd1b244759e13457bfd8d246827353…` |

Each fixture also records the full corpus/poc/assembly hashes in its
`fixture-manifest.json` and `SHA256SUMS`. All four rebuild deterministically from
`build/handle.s` with `fixtures/_builder/build.py --check`.

The signed `stack-overflow-01` fixture, its contract, corpus, manifest, audit
records and G1-G4 evidence are unchanged: the diff against `origin/main` over
`fixtures/stack-overflow-01`, `docs/audit`, `docs/plan/evidence` and the V1
schemas is empty.

## 2. Offline chain evidence

Command (re-runnable, no provider key, no guest, no ELF execution):

```bash
python scripts/demo_multiclass.py
```

Observed 2026-12-03 on this host (Python 3.14.6, capstone 5.0.7, pyelftools 0.33):

| Fixture | Site | Primitive | Edits | Candidate SHA-256 | V0 | V1 | V2 | V3 | V4 | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|
| `heap-overflow-01` | `0x401451` | `length_guard` | 2 | `ff405f6b373009e4a8fd44329e6c3e5849a2a7505484f412ac869cd92a669ac5` | pass | pass | not_run | not_run | pass | `unverified` |
| `null-deref-01` | `0x401418` | `null_guard` | 2 | `b0263624b61dd9ebddc36688a35ab48aeaed959ff5b3e79370ff7ac85df51751` | pass | pass | not_run | not_run | pass | `unverified` |
| `use-after-free-01` | `0x401448` | `bypass_call` | 1 | `da71904cefc35a9967ef8ead4c91d16f16bb61f2628b0fc1d1fdfab51c11c432` | pass | pass | not_run | not_run | pass | `unverified` |
| `format-string-01` | `0x401417` | `format_literalize` | 2 | `a6daa409177dba6c90c020427e2f51169a2d76345228fea9f747d56684d40e80` | pass | pass | not_run | not_run | pass | `unverified` |

`V5-reapply` is `not_run` (the CLI has no reapply artifact; the API can supply
one). Every candidate differs from the original only in the edits recorded in its
`edit-manifest.json`; the manifest replays and the fixture bytes are unchanged
(`fixture_unchanged: true`).

The plans used by the demo are deterministic human templates built from the
frozen contract/manifest, not model output; the demo says so in its summary and
the console labels the same provenance.

## 3. Console evidence

The console can create, select, approve, decide and start a schema-2 task for a
frozen registry fixture. Verified with a real `scripts/run_task` subprocess (no
ELF executed):

- task for `null-deref-01`: `supported: true`, `audit_mode: template`,
  `plan_mode: template`, plan cards `[feasible, infeasible, infeasible]`;
- plan file `var/plans/null-deref-01-cebcc631.json` validates against
  `FixPlanV2`; canonical hash recorded on selection;
- audit stage: skipped with error code `template_plan_no_ai_audit` — never
  `satisfied_by_signed_g2`;
- execution: `completed`, seven steps; verifier verdict `unverified`, V2/V3
  `not_run`; no success label appears in the journal;
- export bundle records `plan_origin: human_template` and the limitation
  `plan origin: human template; no AI audit`.

The legacy `stack-overflow-01` binding digest and default plan path are unchanged
(snapshot digest `ab16f6bb8566cf2ec1b22777733c84bb91c2cf9a843764c4b07b13a0ebc6dca4`,
binding `b910cdf8765438efaf4b2a2dc33ba6215b490bead8dd1eff03cb9d253e52a015`).

## 4. Test evidence

Host suite, `python -m pytest -m "not guest" tests`:

- **659 passed, 1 skipped, 118 subtests passed**.
- **2 failed, both pre-existing Windows-host limitations** that pass on the
  Linux CI image (`ubuntu-latest`): `test_assistant_key.py` asserts POSIX file
  mode `0o600` (Windows reports `0o666`), and `test_loader.py` needs
  `SeCreateSymbolicLinkPrivilege` (`WinError 1314`). Neither touches the
  multi-class code.
- `ruff check .`: all checks passed.
- `python scripts/check_modules.py --base origin/main --labels module:integration`:
  every changed file matches the declared module (touched modules: ai, analysis,
  audit, contract, fixture, guest, gui, infra, repair, verify).

Local environment note: this Windows sandbox denies directories created with
POSIX mode `0o700`, which `tmp_path` requests. The run above used a gitignored
pytest plugin under `var/` that only widens the directory-creation mode; no test,
skip or repository shim was added.

## 5. Not run

| Item | State | Why |
|---|---|---|
| Guest observations for the four classes | **superseded** | produced by the `guest-evidence` CI workflow on `ubuntu-latest`; see the addendum in section 0 |
| Live DeepSeek audit for the new classes | `not_run` | no provider key, no network; AI layer tested with mock provider only |
| Browser DOM end-to-end | `not_run` | no browser harness; the UI modules pass `node --check` and the API tests |
| Live AI audit in the console for v2 classes | refused by design | `app/live_audit.supports_task` keeps live audit on the signed fixture |

## 6. Class support boundary

Supported (analysis + audited primitive + static certificate):
`stack-buffer-overflow`, `heap-buffer-overflow`, `null-pointer-dereference`,
`use-after-free`, `uncontrolled-format-string`.

Unsupported and refused as `unsupported`: CWE-190, CWE-787, CWE-125, CWE-415,
CWE-78/94, build-time hardening. The reasons are in
`docs/plan/07-multi-class.md` section 4. "Any vulnerability" is not claimed: a
class needs an audited primitive **and** a certificate **and** a contract.

## 7. Limitations to repeat next to every verdict

- The four new fixtures are builder-injected assembly over the frozen gcc-built
  ELF skeleton, not independent C builds (ADR 0005).
- `use-after-free-01`'s repair suppresses the release and accepts a leaked page;
  the process exits immediately and the leak is a recorded limitation.
- A static certificate proves the patch has the expected shape, not that the
  program is correct.
- Dynamic evidence for the four classes now exists (section 0): two verified
  (CWE-122, CWE-134), two `rejected` on V2 (CWE-476, CWE-416, issue #104).

## 8. Signature

Signed by M1 as a **static-evidence gate**: the class-generic chain is complete
and reproducible. The dynamic claims were later resolved by the CI guest run
(section 0 addendum): two classes verified, two `rejected`. The next work is the
repair of the two rejected classes (issue #104) and the autonomous roadmap
(`docs/plan/11-forward-roadmap.md`).
