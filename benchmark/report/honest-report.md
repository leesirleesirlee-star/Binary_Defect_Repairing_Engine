# A-line sweep — honest report (protocol v1)

**Status:** complete, no sweep blockers. This is the controlled **A-line** corpus
result under the frozen protocol v1 (`benchmark/protocol/metrics.md`, SHA-256
`cb5f3b2f8b51ff5f584b1d18855dea168471dcb5a01d1e0b786c96b1b149ba5c`). The authoritative machine readout is
[summary.json](a-line/summary.json) (`2be676d9aaf28101f8c592b4fdbf3c279366dafe6645ac84d31ea8e52ce752ee`) and the
harness-rendered [summary.md](a-line/summary.md) (`2309b5881a6af5a71d069733f4041a711e30b532d0a18819df20a1b6766bd3f1`); every
number below is read from `summary.json`, never estimated. Re-run instructions:
[runbook.md](runbook.md).

> **Scope, up front.** These numbers cover the **controlled A-line corpus only**.
> They are **not** a real-CVE result, not a B-line (Juliet / real CVE) result, and
> not a live-LLM result: the repair candidates on this path are deterministic
> offline templates (`provider_calls = 0`, `tokens = 0`). `unsupported` is
> single-listed and is **never** counted as a failure (there were none in this
> run). A 100% rate below is a property of a corpus generated for the five
> declared repair primitives under frozen ground truth — not evidence of general
> repair capability.

---

## 1. Run identity and hash binding

| field | value |
|---|---|
| protocol | v1, frozen before the first sweep |
| metrics doc | `benchmark/protocol/metrics.md` · `cb5f3b2f8b51ff5f584b1d18855dea168471dcb5a01d1e0b786c96b1b149ba5c` |
| manifest schema | `benchmark/protocol/corpus-manifest.schema.json` · `60b6edfb7cec1d01ca54e26a6129549d4cbd903391b2975e1e827588ace92829` |
| harness | `scripts/benchmark_sweep.py` · `9fa3b9385222c20b7508793460cb09c884a375b3286f06ace08d641f4016ff57` |
| corpus manifest | `benchmark/a-line/manifest.json` · `711ff1fafde9236ae11094d1d8a6b2ec25f34c7e541b29831244ab500fb39f92` |
| frozen tag | `a-line-corpus-2026-12-12` (annotated tag object `5fc390ac17f36433cc90e181e723ef0d046de7d4` → commit `99f1cc967740c91c9e4f4a566973f523d605c0bd`) |
| content-freeze commit | `2e8f043` (parent of the tag commit; frozen file bytes identical at both) |
| corpus root / mode | `benchmark/a-line` / `manifest` |
| cases declared / eligible | `60` / `60` |
| pinned verifier timestamp | `2026-12-12T00:00:00Z` |
| git commit at run start | `3998196787758ec7972d8644a56712e1ab885d7c` (the Lead commits on the same worktree; the frozen binding is the file hashes above, not the branch tip) |
| host (macOS, no ELF executed) | macOS 13.5 / `arm64`, python `3.11.8` |
| guest (only place an ELF runs) | Lima `binaryrepair`: `Linux` `aarch64`, kernel `6.8.0-149-generic`, python `3.12.3`, `qemu-x86_64` 8.2.2 |
| run wall clock | `184.449` s host wall (diagnostic only; never inside `cost_per_case`) |
| outcomes | `{"error": 0, "rejected": 0, "unsupported": 0, "unverified": 0, "verified": 60}` |
| corpus errors | `0` |
| offline template path | `{"plan_sources": ["deterministic-template", "human-authored-template"], "provider_calls": 0, "tokens": 0}` |

Frozen tag check: the tag tree contains the whole 60-case corpus
(60 case directories, 496 files) and the frozen protocol/harness bytes; the
harness itself re-verified every per-case input hash against the manifest before
use (`hash_binding = manifest` for **all 60** rows). An independent re-check of
all 60 × 4 declared input hashes against the corpus bytes found **0
mismatches**.

---

## 2. The four frozen metrics

| metric | value | numerator / denominator | notes |
|---|---|---|---|
| `repair_rate` | **1.0** | 60 / 60 | `verified / total`; `unsupported` and `error` stay in the denominator (conservative, frozen) |
| `unsupported_rate` | **0.0** | 0 / 60 | single-listed; **never** a failure; never merged into `rejected` |
| `precision` | **1.0** | 60 / 60 | measured independently of `pipeline.verify` against the frozen `contract.json` + `cases/cases.json` ground truth; `measurable = true`, `reason = None` |
| `cost_per_case` | **3.486** | per eligible case, mean over 60 cases | `tokens + guest_exec_seconds + round_trips` |

`cost_per_case` decomposition (all measured, none estimated):

- `tokens = 0` — the offline deterministic-template path
  makes zero provider calls (`provider_calls = 0`); a live-LLM path is not part
  of protocol v1 and would have to report its own measured tokens.
- `guest_exec_seconds` — in-guest measured execution time summed over the
  original + candidate runs: total `149.186` s, mean
  `2.486` s/case (min 2.432, max 2.939 s
  per case).
- `round_trips = 60` (1.0/case): exactly one
  candidate build fed back to verification per case; `verification_calls = 60`
  is reported separately and is not part of round trips.
- `3.486 = (0 + 149.186 + 60) / 60`.

Diagnostic only, **never substituted** for the frozen value:
`repair_rate_supported = 1.0`
(60/60).

---

## 3. Verdict distribution and rejected classification

| verdict word | count |
|---|---|
| `verified_against_stated_criteria` | 60 |
| `rejected` | 0 |
| `unverified` | 0 |
| `unsupported` | 0 |
| `error` | 0 |
| `no_verdict` (compile-stage reject, no VerdictV1) | 0 |

Rejected classification (only cases whose outcome is `rejected`; there were
none, so every category is 0 by construction — the table is shown for
completeness, it is not a claim that rejections were classified):

| category | meaning | count |
|---|---|---|
| `cases` | required `V2-valid-behaviour` / `V3-invalid-response` failed | 0 |
| `certificate` | required `V0`/`V1`/`V4` failed (no V2/V3 failure) | 0 |
| `compile` | no candidate produced (analysis/plan/apply failed before a verdict) | 0 |

Single-listed, never a failure: `unsupported = 0`,
`unverified = 0`,
`error = 0`, `corpus_errors = 0`.
No `verdict: null` row exists, so no `verdict_sha256` was missing or invented.

---

## 4. Per-class breakdown (10/10 in every class)

| class | CWE | repair primitive | plan path | cases | verified | mean guest s/case |
|---|---|---|---|---|---|---|
| stack-buffer-overflow | CWE-121 | length_guard | FixPlanV2 (deterministic template) | 10 | 10 | 2.493 |
| heap-buffer-overflow | CWE-122 | length_guard | FixPlanV2 (deterministic template) | 10 | 10 | 2.469 |
| null-pointer-dereference | CWE-476 | null_guard | FixPlanV2 (deterministic template) | 10 | 10 | 2.536 |
| use-after-free | CWE-416 | bypass_call | FixPlanV2 (deterministic template) | 10 | 10 | 2.484 |
| uncontrolled-format-string | CWE-134 | format_literalize | FixPlanV2 (deterministic template) | 10 | 10 | 2.47 |
| buffer-over-read | CWE-125 | dsl_site_guard | FixPlanV3 (human-authored guard template) | 10 | 10 | 2.468 |

Plan providers: `{"deterministic-template": 50, "human-authored-template": 10}`;
plan families: `{"demo-template-v1": 50, "over-read-guard-template-v1": 10}`.
The ten `human-authored-template` rows are the buffer-over-read `dsl_site_guard`
route (human-authored FixPlanV3 guard); the other 50 rows use the
deterministic-template FixPlanV2 primitives. **No model/provider was called for
any case.**

---

## 5. Criteria evidence and ground truth

- Verifier criteria: V0-identity=pass, V1-structure=pass, V2-valid-behaviour=pass, V3-invalid-response=pass, V4-static-certificate=pass, V5-reapply=not_run (identical on all 60 rows).
- Ground truth: source `frozen_case_set`, 7 frozen case rows per case
  (5 valid + 2 invalid; 420 frozen rows total); the original reproduced its
  frozen behaviour and the candidate conformed in **all 60** cases
  (`measurable = 60/60`, `conforms = 60/60`).
- Ground-truth disagreements (protocol defect signal):
  `verified_but_ground_truth_rejects = []`,
  `not_verified_but_ground_truth_conforms = []`.
- Honest note: on A-line the verifier's V2/V3 checks and the independent
  ground-truth check read the same frozen case file **by design** (protocol
  §2.3); precision therefore measures verifier/ground-truth agreement on frozen
  controlled expectations, not agreement with an external oracle.
- `V5-reapply` is `not_run` on all 60 cases and is **not claimed as passed**
  (the multi-class verify path does not require re-apply evidence).
- V4 is a static per-primitive certificate over declared stub bytes; the dynamic
  repair claim rests on the guest-observed V2/V3 evidence, and a static pass
  alone is never treated as a repair proof.

---

## 6. Per-case results (all 60 eligible rows)

Sorted by `case_id` (the `summary.json` order). `candidate_sha256` binds the
repaired ELF; `verdict_sha256` binds the canonical VerdictV1. Each row also
carries `input_sha256` (the four frozen input files), `edit_manifest_sha256`,
`observations.*_sha256` and its evidence directory in `summary.json`.

| case_id | class | primitive | plan | candidate_sha256 | verdict_sha256 |
|---|---|---|---|---|---|
| a-line-fmt-c127-v02 | uncontrolled-format-string | format_literalize | 2 | 0144da42ab0173762b46a3fa13d805ece3a771f86efdccc913a03e560b6438f1 | 929fceded24635431f7afda40e0cd7b45da914db558ab7eb2a53c9f46d527baa |
| a-line-fmt-c127-v08 | uncontrolled-format-string | format_literalize | 2 | c48d4ad75566ca28964358848ffdcb935439196fe1c7d6c2516b42c0a14979ad | 08558c466f8f76ad42c087795b8d0aa3028103489d5b4ba6d73ce4881b585d59 |
| a-line-fmt-c15-v04 | uncontrolled-format-string | format_literalize | 2 | ca713813179573a59f78412313923de289f70ec2851f1d978ca86b0168595889 | 7bb48a811fb19359ba701c6347fab5a9cae041672933d829195e4c8380ce89d6 |
| a-line-fmt-c191-v07 | uncontrolled-format-string | format_literalize | 2 | 1e5cafca0db16f3999d5323e86cbc4af23783269aa79618fbce3dabcb4960fb6 | aa43e65e46009879e198a550ca78ff0ce543441c21997c0a24e8053b0a63f28d |
| a-line-fmt-c255-v03 | uncontrolled-format-string | format_literalize | 2 | 647727675650c19a370d629f1b44b0bf4cb5519b2b9fae6efe4a5f76545cfe46 | 7c7a3f0e686daa62cc44dc075f5c25ce72f3b7f54fbb1c17f0bd3e88bd1cff30 |
| a-line-fmt-c31-v00 | uncontrolled-format-string | format_literalize | 2 | a6daa409177dba6c90c020427e2f51169a2d76345228fea9f747d56684d40e80 | 4c3f5420f56e3d57046da09f30551555b87596c2b673f6d772e6be2211e158b9 |
| a-line-fmt-c47-v05 | uncontrolled-format-string | format_literalize | 2 | 145cd646702d9194274bafb973b436033629ee8db5b9cd32dea935863cb633fb | 0a15014a191abb894f23c3e8fcbb4054807e4849612939261602e25c1503688d |
| a-line-fmt-c63-v01 | uncontrolled-format-string | format_literalize | 2 | 5b9e2b9242a88bc705e1131b7f9403705e02aa2e5ddb77ea3f2c772d722fa1a3 | 951996079bf7a144a48d60b5a61891f4b0576b8c6f93644166807088ca10e5a9 |
| a-line-fmt-c63-v09 | uncontrolled-format-string | format_literalize | 2 | 4a91750cf8c46785939660c9cf43d324a583ad1dfab0f031f6ad1c9066eb7902 | fc17234d03b35dcb98399d98d41a31ae7d9035ed19eaea90c821bad92f375d86 |
| a-line-fmt-c95-v06 | uncontrolled-format-string | format_literalize | 2 | 337c1024a13d6f1dec2fd32f5048d999ca54c9dfb6df2d75e1d3fd3f2cc1cab0 | 65be7743fe1eb04286d2232ab3e0b75d071f4c95924a4c9b1e14eb7c84a75ae3 |
| a-line-heap-c128-v03 | heap-buffer-overflow | length_guard | 2 | d51476bd59d45d6b3cf95d31898b1597dbc733146c571a63b8c5612b05a399ab | 83875fead73b3b5951eba3ab6a0f3a8f43410c48bf151f5906c5d35507ef3758 |
| a-line-heap-c128-v09 | heap-buffer-overflow | length_guard | 2 | 63f3da1b8e1626dcfb70bd009b4903a31e11033d0ecca9d183868a6345838492 | ebd4854983f6ae4ce5fdef0f0d70b1620ec503452b03cad575c6e455d292a6ee |
| a-line-heap-c16-v00 | heap-buffer-overflow | length_guard | 2 | b8b7a66cd572fda99e70a9b1875b657db130bffd3525694045ff52f060049d3e | 521b1e3391b81e1851e0e3216e4c6c9f464290e7c902efca3c9de63052277f1b |
| a-line-heap-c192-v07 | heap-buffer-overflow | length_guard | 2 | 1c8581cc3e4982fed5f6eb05bc07dadf54b66f934ff6644c1468cd5467df1432 | 71b669019786ca501234054c5d4b8caeca35ea0b4c2d6a09a218362ebf4e7219 |
| a-line-heap-c24-v04 | heap-buffer-overflow | length_guard | 2 | 95173dcdde43c5ae8bee8029d6620bf310e9543edfc53bb9725cc02569c1838d | 9346ac01cb2abd141c70decfe1de4932f3a8f6891f0637da9ab432aed0b17ded |
| a-line-heap-c32-v01 | heap-buffer-overflow | length_guard | 2 | 979bd84486866d8052c9011b1cd796033e0002748cb4ed2cab2fd6e75f9589de | f9f93d5cef57c6a3023552d7ec052de2b37df035bfba1778bbeba38aba410ab2 |
| a-line-heap-c32-v08 | heap-buffer-overflow | length_guard | 2 | 4368c334866db93f267638a938501a30773c77303d3ebd2ccfe17280c423eb79 | f08ca796a50ca168c1fd6fdb81e2e3bafd490238b71810c17a5ef0485ec00a4c |
| a-line-heap-c48-v05 | heap-buffer-overflow | length_guard | 2 | ede0e4d4ee29959e6d10000f1cc6a4ba0ec7303eae7df8225332837bf5de0041 | 367e6a58384ae8f9a1e44d074e1ef02fa949b8d573bd97f988e215abe2e74f8e |
| a-line-heap-c64-v02 | heap-buffer-overflow | length_guard | 2 | efb2ca8e9c932bff00ef6a7a68c9d193b2e6ea95f00dd2d4687f01f3dad53fbd | dce1436e8d8215959d0fdd365cf780f50ad2764adc0cea0f25e70cdd38fe26ef |
| a-line-heap-c96-v06 | heap-buffer-overflow | length_guard | 2 | db243a179a19449eda405edff77eed051f9b619962652496a979f45dd2158ffb | 5c3f502beaf34439a7fee44e33f6cd51978874cab803677803817ed1693add5a |
| a-line-null-c128-v03 | null-pointer-dereference | null_guard | 2 | b700ffe00df97b359dca6dbce9b973c56a1e9bebfd513978ecc2f8f3834cfbb3 | ba56e44dfb8774223d25322196bbe0dfef4763c31eea53517f9630c9c82dbdf0 |
| a-line-null-c128-v09 | null-pointer-dereference | null_guard | 2 | d0934d6ab606a957dcaa921b76eb9826d93d6353d6d9b48be9267bf2190d5f4e | 71af739c73a499d86c2f8797e9f62931edbf846d37ef6ad4db1cfd54192ff395 |
| a-line-null-c16-v00 | null-pointer-dereference | null_guard | 2 | dfdcb904fb9b2b95829bd2c91d9d8559a99cb0c0e4fb95e45e4f2bb8de618729 | 20f74a2183450e718df221190ff22cade0263bd8f645ccb2f96c56971648c12a |
| a-line-null-c192-v07 | null-pointer-dereference | null_guard | 2 | 3cca04210ab5f42d175937249f2070632518021d33880c2006b653bb4cf60d1c | d74db67b6474e41394df4913ec72bd5fb3e204c4b10ef1f781e984681726e08b |
| a-line-null-c24-v04 | null-pointer-dereference | null_guard | 2 | 33b036796a3114ad2de8e8d6ab9861c45f3225248431dcfea9c6a2c6b6cd0e11 | 018543a206e91a28175c3e2d9b63186689e79c4e580a295b2bcd001b9ccf3b8b |
| a-line-null-c32-v01 | null-pointer-dereference | null_guard | 2 | 02285c450c102d799d1682e5069a428f2008216cc954b5ffbcb38b5da2bb85ff | 6249226e566b53bf2faf7d9bd590b9e9979b2ae521e4f2ac74a048532ce254b5 |
| a-line-null-c32-v08 | null-pointer-dereference | null_guard | 2 | ac1ed665cd1275a597b72515dbc44a65fa2ba1adf6205090ea329c9022003ee4 | 8f94e2c52ccbc1ce63af8d3f202b6f4c50b201f123d84cf83797fe84a3ef627f |
| a-line-null-c48-v05 | null-pointer-dereference | null_guard | 2 | f7e9417adffc2c4a809cb34f921ca3d3ad86e2b53e35515a4e33a9dd94846d3c | 1950b308c168ba9ea2307aa12334db93f72919dabde0e3e8daa9597e309c4367 |
| a-line-null-c64-v02 | null-pointer-dereference | null_guard | 2 | edefb529561d8f775cfe0dc365c72a89b4274df143c428f065c4096b97657015 | 4bffbf32cfba9b936605cc2affe4f396c43cd119b734645970ccd6df086aecac |
| a-line-null-c96-v06 | null-pointer-dereference | null_guard | 2 | 28c2ecc2e2d68cfc0fb68d69bbadca6f673c8bc1686ac2700837cb2b76b344af | e4f8e3f1b8009e40ba9ffe50c0c226f303770c0c69691faceafbe22febbc21f0 |
| a-line-overread-c128-v03 | buffer-over-read | dsl_site_guard | 3 | 95c11834b3770229c207a469b23b1560350981d2b9954ab1062a14281e4d3976 | fdbf0f621499f5cb0c345731846dcba58620d6a37b4b097355ca9210e78a0c2b |
| a-line-overread-c128-v09 | buffer-over-read | dsl_site_guard | 3 | f4af16e1b0763041e991a70436ca5b7d060ee6057c9903e45900932d994f3e2e | cb52fa252b123c7598ac3876a58ed1fffa402fb1004c25966acbfd115018f1ea |
| a-line-overread-c16-v00 | buffer-over-read | dsl_site_guard | 3 | ea67bbd2552d6545d8f901e2845da6c84f2f5ed152c136192958f37462ec24dc | 25fb131f2bc09ee4035eb2dcf3ede10c3a5bb1076e9f0e808f8e9a4e3aabdc96 |
| a-line-overread-c192-v07 | buffer-over-read | dsl_site_guard | 3 | 8c932984a6223a509c5a8a9fd7db8923ce1f8a69d3dcfbb4348c7001233759a8 | 8f857fe15969d88cc0dc32a59783d095953d48c8d2eb64f69d1de41d5f2d9e2e |
| a-line-overread-c24-v04 | buffer-over-read | dsl_site_guard | 3 | b46a951ba77966de07cf1409e7982ec0f7f2d02851f7a085f3e81937e7a746c7 | 8cc5486fda0d2359b04a24689704dafdaa7960146bb10c6fc86a5411c8816d58 |
| a-line-overread-c32-v01 | buffer-over-read | dsl_site_guard | 3 | 2affdeec1b42c71631dccb069df7d6a9243955fe3c1eb249a2970c401be27c13 | 57a5ff1c022b88b56eb0bbb33f961d12c74dbaf51b899b8c7250c2d5f569faf1 |
| a-line-overread-c32-v08 | buffer-over-read | dsl_site_guard | 3 | c2c2b6fb4e02c8722c2f70c4829a8a22753bff2db828a14aece5a0b4824835fc | 473bd803da34f147cf829461a9ce2606b57c9a49ec548eee89642b5e9f69c445 |
| a-line-overread-c48-v05 | buffer-over-read | dsl_site_guard | 3 | cb4e1ef59daddefc70476f63edfbb7de3b17a933dd99e0be1cab613330a86ac2 | 0b70cd0be851d301393d71e9e5f485c9134039dbc35d981d05925b3c2539aea4 |
| a-line-overread-c64-v02 | buffer-over-read | dsl_site_guard | 3 | a68532689a854c89ddbe0abc825d7292e33354d56a3c527645afbaca7813d091 | 5d8ee5f9b5fb5f79f5ed237cfda79adf36ae9816aa6ca9d18717efe1cd9047c8 |
| a-line-overread-c96-v06 | buffer-over-read | dsl_site_guard | 3 | d2da6c2c854c9c206fee31236c61464d05443c27bda0d4c00d6284abba2ba9bf | 0c0f78b95c06ff8efd0e40f8ee1900436bd3d1977ec3011e42c36f502417c0bf |
| a-line-stack-c128-v06 | stack-buffer-overflow | length_guard | 2 | 235591cb957bd915ea1ddcefff3b9c4637af4e266e97ce8c9ef3967069f9048e | ee0d48db1e581d56d947f7ea06f48b26bb3a90593a2ccacb6baf5c41f9c98b10 |
| a-line-stack-c16-v00 | stack-buffer-overflow | length_guard | 2 | d3e79f4c526b2ced0f99da502dc885c3a78f5413ad556212937a50e18d029940 | 340a5cc30cd6dfc9441e7cc1739ead2af44ad59b5ef5322602577abc1eee00e4 |
| a-line-stack-c16-v07 | stack-buffer-overflow | length_guard | 2 | 87cf4f1dd267e908c54c6c3830f742aadf546e979bb06501b59edc20d4c5249e | 39b3927d62a9cce4547df9f7cd46e958ad5455d2b14658b7aed96bb2a0012ce1 |
| a-line-stack-c24-v01 | stack-buffer-overflow | length_guard | 2 | 64b8daa15dcd950f768386ca2e5d570943503908607afb6f7b4acf1d4ff17f74 | fd0fab4bf9578db8d74e6efe5af364f2e3a07df498685492673cce2b334d6119 |
| a-line-stack-c32-v02 | stack-buffer-overflow | length_guard | 2 | bffe0bd83b08bd986d2138c3c1a9d7ac12d0ae74a9e2d4d611341f37c7e099bc | 3da4aed8e2bee7b8d945c467ce733cb1253c00a6960bd4bccd9579e4cb24a340 |
| a-line-stack-c32-v08 | stack-buffer-overflow | length_guard | 2 | 1417c13403bbe7db475c606eb9d976315c25a609fdb607d4580271aaae3a04c4 | 7dffb625bd77427e0c0353272a51393a4679e3ef92fda0cb7a68f52808bbed72 |
| a-line-stack-c48-v03 | stack-buffer-overflow | length_guard | 2 | 1316646f153be2e1d5f23aba4b30103a8d43e7858a4073a433ee5cd4594cb38d | 601d441ef37d9fc09b0b7e6b0897c6105f82354a85ab80a4263276d1c4320ed4 |
| a-line-stack-c64-v04 | stack-buffer-overflow | length_guard | 2 | 0d3a998f4c6cb0dfb6727a8b1e2148aaa3971a76371fb856381d99b03c541fb4 | 9900ef9c9adf38833f6a11b072247c5d128f7d4bb9d62dda386ce9ff090eac4e |
| a-line-stack-c64-v09 | stack-buffer-overflow | length_guard | 2 | 7515b3fd85f70d0d5fc00c0bb8b2c7aff33c39c28d0727a1a363459ceb73a165 | 8b4e73b7e22a96d288e6382f3311143b00491930ffed635761a2e02ea4da8974 |
| a-line-stack-c96-v05 | stack-buffer-overflow | length_guard | 2 | 9eb2b66d6392f7e05b5de8669e1123bf302d79f3d70cc475015d3c66878135a7 | 74fe9a996b92ade4f541fe2be44fa833713595401240f0278f92a858470d8704 |
| a-line-uaf-c128-v03 | use-after-free | bypass_call | 2 | fcc86dfd200c1ca57e133a1ffd069ead9e4afacf9030c7a24e0b10fb1ee5d670 | ed99d62cee3245ea0158e2681624955ac7f30099226c378e418a5cfab9148ab1 |
| a-line-uaf-c128-v09 | use-after-free | bypass_call | 2 | bad1a149533079848b9193f24d3441d12ea5b037ae2b11686168e2fd14f9f863 | 1ff908cef7d1ddeb3af9881d65fab1fc7dbd564b47d547109cd686af57bc29c6 |
| a-line-uaf-c16-v00 | use-after-free | bypass_call | 2 | bdb265663c76806b98bfb636c3ba0dc89607eecf54aa3b2b58abf2c938cbb436 | 069715279a9c011b9206943c7d7379f21152081c29d2c4e274cf13f3bf0ec18d |
| a-line-uaf-c192-v07 | use-after-free | bypass_call | 2 | 3f0c8d29100e045ffd1177c06b810c6c1c60f1464cb3767b0bdc9762702e96e4 | d3861013f4f07b2a74521a5c6d93486ae581fb8809fee236bd34c386bc11dac2 |
| a-line-uaf-c24-v04 | use-after-free | bypass_call | 2 | 429e3ff85ee4b2540e687650e9740df04d3bcc5f9a8ba42377bf9cf94c33e3ad | de756ac513bbec3009912022f5a5ac88060cecf7caf8d897a175f20c56bff4dc |
| a-line-uaf-c32-v01 | use-after-free | bypass_call | 2 | ff6f026292259b132ee8ec809fdf2a27419765c2dd9cfaa1f869562480341ac7 | 8d1267bdab08638b33ec761615e4decefb4f590712bc2d1a7e837fcd2b32ff7d |
| a-line-uaf-c32-v08 | use-after-free | bypass_call | 2 | ca1c71d491d08109b0cfddd7401940fb49c649bebf16998534b05d37f87f4e99 | 55107a19afa274097b1b5f80304713c622c022d942a87655eb14d247706a13b7 |
| a-line-uaf-c48-v05 | use-after-free | bypass_call | 2 | 45e70257b7ef267a1089fd0779f014fb505c7af0f725e53c377b9c24d04d24f7 | f70d818dd036c4546975b053382e5266ab65d5f9c38521a693c1efd6f6feb02a |
| a-line-uaf-c64-v02 | use-after-free | bypass_call | 2 | 438c4b7ca9ab6421534b40ffcaa746ca7fd3ee982ea7012cab50761a568f94b1 | 95a300facf543dc73f6132b8a6732e929c2fe3aac139a20aff1b2c06b3e15501 |
| a-line-uaf-c96-v06 | use-after-free | bypass_call | 2 | bc79bd099086bcefd1503ae267274ec08b1ead8038cafdabe689b83eeba18934 | 7673b378d998666d35b80d4632c6475e111c284aa55885f731e3bdcc7d53b040 |

---

## 7. Reproducibility checks performed

1. **Frozen inputs.** The harness re-verified the four declared SHA-256 values of
   every case before using it; an independent re-hash of all 60 × 4 files found 0
   mismatches. The tag commit tree carries the 60 case dirs / 496 files.
2. **Verdict determinism (same `--out`).** Re-running the 2-case slice twice into
   one out directory produced byte-identical `candidate_sha256`,
   `verdict_sha256`, `edit_manifest_sha256`, `input_sha256`, `criteria` and
   `outcome`.
3. **Verdict determinism (independent executions).** Three independent guest
   executions (the full 60-case run, a cross-`--out` rerun, and the 2-case smoke
   run) produced identical `candidate_sha256` and `verdict_sha256` for the shared
   cases. The only per-run field difference observed in the edit manifest is
   `original.path`, the staged fixture path, which embeds the `--out` directory:
   `edit_manifest_sha256` is therefore path-bound and is a per-run evidence
   binding, not a cross-run reproducible value. `verdict_sha256` does not depend
   on it.
4. **Volatile fields.** Guest observation file hashes, `*_duration_ms`,
   `guest_wall_seconds` and `run.host_wall_seconds` are execution-specific
   measurements; they are recorded as evidence and excluded from
   `verdict_sha256` (protocol §5). This is why they are not claimed
   byte-reproducible.
5. **Not re-run:** the full 60-case sweep was executed **once** end-to-end
   (host wall 184.449 s); the determinism evidence above
   is the same-`--out` and cross-`--out` 2-case reruns plus the harness/protocol
   guarantee. A second full sweep was not needed for the frozen metrics and was
   not performed.

---

## 8. Relation to the 2026-12-14 acceptance controlled evidence (the "12/14" evidence)

The 12/14 acceptance evidence (`docs/evaluation/2026-12-14-evaluation.md`,
`docs/plan/16-requirement-evidence-chain.md`) claims a **six-class,
evidence-bound controlled-fixture prototype**: six classes with dynamic guest
evidence, live model-authored guards guest-verified on two classes (3/3
schema-valid live FixPlanV3 runs), 6/6 guard-level formal certificates, 840 host
tests, and an explicit honest boundary (no Huawei files/scenarios, no 1900+
scale, no whole-program formal equivalence).

What this A-line sweep adds to it:

- The same six controlled classes, measured under a **frozen metric protocol**
  with a **60-case denominator** (10 variants/class, 420 frozen case rows) and
  per-case hash binding — i.e. a corpus-scale, deterministic, reproducible
  presentation of the deterministic verification + offline-template repair
  chain that the 12/14 evidence demonstrated on a handful of registered
  fixtures.
- It verifies the whole chain end-to-end at corpus scale: analysis → deterministic
  plan → micro-patch (`candidate_sha256`) → guest original/candidate observations
  → V0–V4 multi-class verifier → `verdict_sha256`, with independent ground-truth
  re-measurement.

What it does **not** add or claim:

- **Not a live-AI measurement.** This sweep uses the offline deterministic/human
  template path only (`provider_calls = 0`, `tokens = 0`). It neither confirms nor
  contradicts the 12/14 live-AI evidence; the live-AI claim still rests on the
  12/14 runs, not on these numbers.
- **Not real-CVE/B-line evidence.** A-line is a controlled corpus; B-line
  (Juliet / real CVE) remains unmeasured by protocol v1. No cross-corpus claim is
  made.
- **The 1.0 rates are design-bounded.** The corpus was generated for the five
  declared repair primitives with a frozen contract and frozen case
  expectations; the offline templates are authored against that contract. The
  sweep therefore shows that the deterministic pipeline satisfies *its own
  frozen controlled specification* 60/60 — not that an arbitrary vulnerable
  binary would be repaired.
- The 12/14 evidence includes live-AI authorship and formal guard SMT
  statements that are outside this sweep's frozen metric scope; the two
  evidence sets should be cited together, each for its own claim.

---

## 9. Limitations (protocol §5 + observed)

- Scope: controlled A-line only. No conclusion about B-line (Juliet / real CVE),
  live-LLM repair, arbitrary binaries, or whole-program correctness follows.
- `verified_against_stated_criteria` is scoped to each fixture's frozen contract
  and case set; it is not a proof of whole-program correctness or security.
- Repair candidates are deterministic offline templates, not model output:
  `provider_calls = 0`, `tokens = 0`; cost is guest execution + one round trip,
  not an LLM cost.
- V4 is a static per-primitive certificate; a static pass alone is never a
  dynamic repair proof. `V5-reapply` is `not_run` for all 60 cases and is not
  claimed.
- Precision is measured only where the frozen case expectations validate the
  original; on A-line the verifier and the ground-truth check share the frozen
  case file by design (protocol §2.3), and no disagreement was observed.
- `unsupported` cases are single-listed and never counted as failures (none in
  this run); they stay in the strict repair-rate denominator by protocol.
- The guest is **emulated** x86-64 on aarch64 (`qemu-x86_64` 8.2.2), the same
  evidence-strength caveat the 12/14 evaluation records; no native x86-64 guest
  was used for this sweep.
- Guest observations are environment-bound; measured durations and wall clock
  are diagnostics and are not byte-reproducible.

---

## 10. Reproduce

See [runbook.md](runbook.md) for the full pre-flight, tag/hash verification,
smoke run, full sweep, determinism check, failure handling and provenance
notes. Canonical command:

```bash
V=/Users/huageorge/Desktop/AI驱动的二进制漏洞自动修复与正确性验证/binary-repair-gui/.venv/bin/python
cd /Users/huageorge/Desktop/AI驱动的二进制漏洞自动修复与正确性验证/Bench_2026-12-12
"$V" scripts/benchmark_sweep.py --corpus benchmark/a-line --manifest benchmark/a-line/manifest.json --out benchmark/report/a-line --now 2026-12-12T00:00:00Z
```

---

## 11. Blockers and observations

No run blocker: 60/60 eligible cases produced an outcome, `corpus_errors = 0`,
`error = 0`, `unverified = 0`, `unsupported = 0`. Three honesty-relevant
observations (documentation only; no metric was changed):

1. **Protocol-report hash inconsistency (outside this task's write scope).**
   `benchmark/protocol/REPORT-harness.md` §1 records the harness as
   `fd4da9ab0c351e622ebfbd248e73803bb469680a7c7fa8ca54e0c47d7e499121`, but the
   harness actually frozen at the tag commit and used for this run is
   `9fa3b9385222c20b7508793460cb09c884a375b3286f06ace08d641f4016ff57`
   (recorded in `summary.json` → `run.harness.sha256`, and matching the tag
   tree). This report's numbers are bound to `9fa3b93…`; the
   `REPORT-harness.md` line should be corrected by the owning task, not here
   (`benchmark/protocol/` is read-only for this task).
2. **Tag target nuance.** The frozen tag is annotated: `git rev-parse
   a-line-corpus-2026-12-12` returns the tag object `5fc390a…`; it dereferences
   to commit `99f1cc9…` (the content-freeze commit `2e8f043…` is its parent).
   The frozen harness/manifest/protocol bytes are byte-identical at both
   commits and in the working tree, so the freeze is not in doubt; use
   `git rev-parse 'a-line-corpus-2026-12-12^{}'` when quoting the commit.
   (An earlier task note said the tag pointed at `2e8f043`; the corrected,
   verified fact is recorded in runbook §1.)
3. **Out-directory visibility (observed in the smoke run).** `--out` must be
   under a path shared with the Lima guest; a host `/tmp` out dir yields a
   guest-stage `error` per case (recorded as `error`, never as a repair).
   Documented in runbook §3/§6.

---

## 12. Report hashes

| artefact | SHA-256 |
|---|---|
| `benchmark/report/a-line/summary.json` | `2be676d9aaf28101f8c592b4fdbf3c279366dafe6645ac84d31ea8e52ce752ee` |
| `benchmark/report/a-line/summary.md` | `2309b5881a6af5a71d069733f4041a711e30b532d0a18819df20a1b6766bd3f1` |

`benchmark/report/SHA256SUMS` lists the report files including this document.


---

## 12. 对外口径（队长校准版，2026-12-12）

**A-line 60/60 是校准数（calibration），不是战报（battle report）。** 原因已写在
benchmark/protocol/metrics.md 与 README：语料是 self-built controlled corpus，
候选来自确定性离线模板（provider_calls = 0, tokens = 0）；precision/repair 的
ground truth 是同一套 frozen contract+cases。它证明的是"引擎在自己生成的 60 例上
没有翻车 + 协议与成本基线可复跑"，**不构成通用性证据**。

对外只说这一句：

> A 线校准：受控 60 例全通过（60/60 verified）、协议冻结、成本基线 3.5 秒/例
> （离线模板，tokens=0）；通用性数字待 B 线产出（Juliet 30 例已编译就绪 + 真实
> CVE 候选池 14 个直接 ELF 目标）；live-AI 成本尚未在 B 线测量（历史 G5-LIVE-AI
> 首跑约 9.5k tokens/例，不可混入 A-line 成本）。

三个数字的边界：repair_rate 1.0 是该受控语料的设计上限；cost_per_case 3.486 不含
LLM token；precision 1.0 是"受控 ground truth 下认证候选与 ground truth 一致"，
不等于真实世界精度。B-line 与 live 成本出数后，本句随之更新（新报告，不改旧数字）。

## 13. 与 PR #119 指标口径的对照（最终版，0ec2833 对齐后）

队长已在 0ec2833 把两份协议对齐：benchmark/protocol/metrics.md（protocol v1，
本报告所用）为 A-line 指标权威；M1 的 docs/plan/19-benchmark-metrics.md 降为
设计说明，其 harness 字段降级为 certification_rate（= verified/(verified+rejected)，
诊断用）。本报告的 ground-truth precision 保持唯一权威（A-line 专属）。

按最终命名补两个本次已记录的信息（无需重跑）：
- unmeasured_rate = 0.0（unverified 0 + error 0 + no_verdict 0）；
- certification_rate = 1.0（60/(60+0)，harness 诊断口径）。
对照明细见 benchmark/protocol/reconciliation-pr119.md。
