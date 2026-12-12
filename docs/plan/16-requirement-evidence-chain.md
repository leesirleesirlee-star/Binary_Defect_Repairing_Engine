# Requirement → evidence chain (2026-12-12)

**Status:** acceptance-facing logic chain. **Owner:** Lead. **Audience:** the
acceptance reviewers and the team lead.
**Sources of truth:** the original project-11 requirement poster and its table
row (background / technical difficulties / expected outcomes), M1's experiment
report *Multi-agent defect localization and repair* (docs/plan/12,
revision 2) and its companion docs/plan/13, plus the merged evidence chain in
this repository.

**2026-12-14 acceptance scope:** the acceptance is local-only. The Huawei assets
and business scenarios, the real-CVE benchmark, 1900+ scale, CI-workflow changes
(CWE-125 matrix / real Valgrind), whole-program formal equivalence and the
decompile/recompile route are **removed from the 12/14 scope** and are not
claimed. The 12/14 evidence is the local seven-class bundle in
`docs/plan/evidence/local-2026-12-12/`; the plan/deletion ledger is
`docs/plan/19-local-acceptance-2026-12-12.md`. The gap register in section 6
keeps the historical gaps but marks which ones are out of scope for 12/14.

## 0. The chain in one paragraph

The requirement asks for **AI-driven binary vulnerability repair with correctness
verification** on source-less third-party binaries: analysis, repair-logic
synthesis, micro binary patching under hard constraints, formal verification, and
validation on Huawei-designated binaries and business scenarios. M1's experiment
series asked the decisive research question — *what actually makes AI binary
repair work?* — and found three things: frame the model to name the **patchable
call site**, give it a **class-level repair move**, and constrain the output to a
**form the binary engine can compile**. Those three findings became the shipped
architecture: deterministic call-site localisation, a closed class→primitive
registry, a guard DSL plus deterministic encoder, a 5-byte redirect into a
reserved RX cave, and a deterministic verifier whose criteria (V0–V5) are bound to
a frozen contract and corpus. Seven fixture classes now carry dynamic evidence, two
of them with live model-authored guards; a new bounded SMT sidecar proves each
guard's accept path implies its safety predicate. The remaining requirement
elements — 1900+ real components, Huawei-designated files and business scenarios,
whole-program formal equivalence, and the deleted source/recompile route — are
recorded as explicit gaps/scope decisions, never dressed up as done.

## 1. What the requirement actually asks (both images, verbatim elements)

### 1.1 Requirement poster

| Element | Requirement text / visual | Our interpretation |
|---|---|---|
| Goal | 无需等待原厂升级，实现小时级微创修复; 目标修复周期缩短至小时级 | repair a binary without vendor source/upgrade; hour-level cycle |
| Scale | ICT 与终端领域 1900+ 第三方二进制 | many source-less third-party binaries; not one toy program |
| Traditional pain | 逐版本编译验证; 无源码无人修复; 修复周期数周 | source route needs each version; binaries lack maintenance/SLA/AI repair |
| Flow step 1 | 漏洞分析：定位漏洞位置、分析影响范围 | localise the defect and the affected surface |
| Flow step 2 | 修复逻辑生成：AI 逆向分析、生成修复逻辑（if len>MAX return ERR; copy(dst,src)） | model proposes the repair logic |
| Flow step 3 | 约束求解：指令约束、ABI、控制流、语义等价约束 | encode the repair under hard binary constraints |
| Flow step 4 | 微型二进制补丁：仅修改必要字节 | minimal byte-level patch |
| Flow step 5 | 形式化验证：证明漏洞已堵封、保持原有功能正常 | formal correctness verification |
| Flow step 6 | 业务验证：功能测试、回归、性能、稳定性、部署成功 | real business-scenario validation |
| Bottom box 1 | AI 逆向分析 → 局部 C 源码 → 机器指令修复 | route 2 (partial C) and route 1 (machine code) |
| Bottom box 2 | 指令编码 / ABI / 重定位 / 控制流约束 → 约束求解器 → 微型二进制补丁 | constraint solving and minimal patch |
| Bottom box 3 | 修复后二进制 → 形式化验证（漏洞不可达、控制流正确、内存安全、语义等价）→ 业务验证 | formal + business validation |
| Deliverables | 二进制自动修复原型 + 补丁生成流程 + 形式化校验方案 + 华为指定文件及业务场景验证 | prototype, flow, formal scheme, Huawei validation |

### 1.2 Requirement table row

| Category | Requirement text (condensed) | Implication |
|---|---|---|
| Background | generative AI + automated hacking accelerate discovery/exploitation; "weeks" repair cycle inadequate; source software needs per-version compile/validate; source-less third-party binaries lack maintenance/SLA/AI repair; ICT/terminal has 1900+ third-party binaries, some in maintenance, many versions; vulnerability exposure vs repair speed mismatch | the problem is real and at scale |
| Technical difficulty 1 | machine-instruction-level minimal modification must satisfy instruction encoding length, ABI, register use, address relocation, control flow, memory layout; constraints interact; candidate patch space may grow exponentially; need efficient constraint modelling and combinatorial search | hard constraints + search |
| Technical difficulty 2 | directly expressing complex repair logic in machine instructions is hard; the decompile→source→recompile route can fail from inaccurate decompilation, compiler differences, and missing original build environment; cannot reliably produce binary-compatible patches | route 2 is not a safe default |
| Technical difficulty 3 | program equivalence is undecidable; only within an explicit formal contract/security property can the system prove that the patch seals the target vulnerability without breaking normal functionality; balance rigour, automation, hour-level efficiency | formal verification must be scoped |
| Expected outcome | a suite/prototype; full flow 漏洞分析—修复逻辑生成—微型二进制补丁生成—二进制修改—自动校验; minimal bytes; compatible with original binary; support two technical routes (direct machine-code patch; AI reverse partial C→patch→recompile→backfill); choose route by vulnerability type/program structure; formal-method automatic correctness verification (logical deduction + functional comparison) proving the patch seals the vulnerability and preserves other normal functionality; finally validate on Huawei-designated binaries and real Huawei business scenarios; deliver prototype, patch-generation & verification scheme, verification records, evaluation report | the full deliverable list |

## 2. How M1's experiment/report connects to the requirement

M1's report (docs/plan/12, rev. 2) is the bridge between "what the requirement
assumes" and "what actually works":

| M1 finding (report sections) | Requirement element it answers | Shipped consequence |
|---|---|---|
| Framing: ask "which CALL does the engine patch, with which primitive" (R1→R2, 3/8→7/9 pooled) | 漏洞分析 + 修复逻辑生成 | #100 crash→call-site localiser; #101 calling-convention role derivation; the engine asks for a patchable site, not a vague root cause |
| Class-level repair-move mapping, not more agents or raw dynamic evidence (R6-C3 0/2 vs C4 2/2; R7 1/2) | 修复逻辑生成 + 约束求解 | closed class→primitive registry; length/null/bypass/format/dsl-site primitives; unsupported outside the mapping |
| Repair-form engine compatibility: unconstrained LLM gives source-level fixes (0/2 engine-compatible) while the mapping yields compilable guards (2/2, R10) | 微型二进制补丁 + 约束求解 | guard DSL + deterministic encoder + V4 static certificate; the engine refuses non-compilable plans |
| Deterministic router ≥ LLM self-classification (R8) | 自动化 + 小时级 | class identity comes from the frozen contract, not from an LLM guess |
| Test oracle = contract + corpus, not "tests pass" (R6–R11; literature [6][18]) | 形式化验证 + 业务验证 | V0–V5 deterministic verifier; guest differential; honest not_run/unverified |
| Closed-set boundary; scale, sanitizer integration, calibration are open | 1900+ real binaries; formal equivalence | coverage matrix and roadmap, explicit non-claims |

M1's report rev. 2 also states the honest caveats: small-n, exploratory, raw
prompts/model metadata not yet committed, the architecture is not fully shipped
(sanitizer/router/blind sampling are design-only). Those caveats are part of the
chain, not an embarrassment: they keep the acceptance claims falsifiable.

## 3. What is actually implemented (merged main)

| Requirement stage | Implementation (merged) | Evidence |
|---|---|---|
| Binary analysis | deterministic disassembly (pipeline/analyze), crash capture via qemu gdbstub (guest/capture_crash.py), call-site localiser (#100), role derivation (#101) | tests/analysis; G5-AUTO-LOCALISE; localise_demo (4 exact + UAF use-site) |
| Repair-logic synthesis | live model-authored FixPlanV3 (#103) and deterministic human templates; prompts/fix-plan.v3 | G5-LIVE-AI (3/3 schema-valid); G5-AUTO-LIVE (live end-to-end); G5-LIVE-OVER-READ (second class) |
| Constraint solving / encoding | guard DSL + deterministic encoder (pipeline/repair/dsl.py, asm64.py); audited primitives; 5-byte redirect + RX cave; edit manifest | ADR 0007; tests/repair; V4 static certificate; patch constraints in contract |
| Micro binary patch | apply_plan / apply_guard_plan; candidate + edit manifest; fixture unchanged | G1–G4 signed; seven fixture candidates; auto-template/live V5 runs |
| Automatic correctness verification | V0–V5 verifier (identity/structure/valid behaviour/invalid response/static certificate/reapply), guest oracle, verdict vocabulary, honest not_run; new bounded SMT formal sidecar (formal_guard.py) | verification-argument; V0–V5 tests; guest verdicts; formal certificates 7/7 |
| Business validation | not covered: no Huawei-designated binaries or business scenarios in hand | gap register below |
| 1900+ real components | not covered: fixtures are seven controlled teaching/synthetic cases | coverage matrix, L0 boundary |

## 4. Requirement compliance matrix (truthful status)

| Requirement element | Status | Evidence / gap |
|---|---|---|
| AI vulnerability analysis (#1) | **partial/mostly done** | call-site localiser exact 4/5 captured cases, UAF use-site documented; depends on a crash capture; not evaluated on 1900+ real binaries |
| AI repair-logic generation (#2) | **done for seven classes** | live model-authored FixPlanV3 for CWE-476/125; templates for the other classes; M1 form-constraint evidence |
| Hard-constraint solving (#3) | **done for the closed guard family** | instruction encoding/ABI/relocation/control-flow constraints enforced by encoder + V4 + edit manifest; generic exponential search is not implemented (M1 design idea, not shipped) |
| Minimal binary patch (#4) | **done** | 5-byte redirect + cave stub; no new segment/import; seven fixtures; V0/V1 byte-level checks |
| Formal verification (#5) | **partial** | V0–V5 deterministic contract/corpus verification + new guard-level SMT certificates 7/7; whole-program equivalence not attempted (undecidable, scoped out) |
| Business validation (#6) | **not done** | no Huawei-designated files/scenarios; external dependency, cannot be fabricated |
| 1900+ third-party binaries | **not done** | L0 only; real-CVE benchmark is future work |
| Two technical routes | **route 1 delivered; route 2 removed by team decision** | per the team lead's instruction, source recovery/recompile route is out of scope (no Huawei source, decompile/recompile compatibility risk); docs record it as a deliberate deviation from the original two-route text |
| Route choice by vulnerability type/structure | **partial** | closed class→primitive registry implements the policy for seven classes; no general selector for arbitrary binaries |
| Deliverables: prototype | **done** | repo/console/CLI/scripts; merged main |
| Deliverables: patch-generation flow | **done** | analysis→plan→apply→verify; run_auto; edit manifest |
| Deliverables: formal verification scheme | **partial** | V0–V5 + guard-level SMT sidecar; no whole-program formal proof |
| Deliverables: verification records | **done** | G1–G5 records, live/auto/localise/over-read/formal evidence |
| Deliverables: evaluation report | **done** | docs/evaluation/2026-12-14-evaluation.md + this chain |

## 5. Evidence index (the chain's anchors)

| Anchor | Path | What it proves |
|---|---|---|
| Frozen fixture/contract/oracle | fixtures/*, fixtures/registry.json | the problem instance and oracle are fixed before the model |
| Signed gates | docs/plan/evidence/G1-RECORD.md … G4-RECORD.md | the single-class MVP chain was signed |
| Multi-class evidence | docs/plan/evidence/G5-RECORD.md + docs/plan/evidence/local-2026-12-12/ | seven classes; local Lima guest (six re-run) + signed G3 replay + revision history |
| Live AI evidence | G5-LIVE-AI.md, G5-AUTO-LIVE.md, G5-LIVE-OVER-READ.md | model-authored guards, schema validity, guest verdicts |
| Localisation evidence | G5-AUTO-LOCALISE.md | crash→call-site, exact vs use-site |
| Over-read evidence | G5-OVER-READ.md | CWE-125 fixture and guest verdict |
| Formal sidecar | docs/verification/formal-guard.md, docs/plan/evidence/formal-2026-12-12/ | guard-level SMT proofs, 7/7 |
| Evaluation snapshot | docs/evaluation/suite-2026-12-12.json/.md | computed metrics |
| M1 experiment + companion | docs/plan/12-multiagent-localization.md, docs/plan/13-generality-positioning.md | why the architecture is what it is; scope |
| Verifier semantics | docs/verification-argument.md | V0–V5, verdict vocabulary, boundaries |
| Class boundary | docs/plan/14-coverage-matrix.md | what is supported/conditional/unsupported |
| Differentiator evidence | docs/plan/15-differentiators-evidence.md | four claims + caveats |
| Acceptance script | docs/acceptance/2026-12-14-demo.md | how to reproduce the demo |

## 6. Gap register and next actions

| Gap | Why it exists | Acceptance impact | Next action |
|---|---|---|---|
| Huawei-designated binaries + real business scenarios | files/scenarios are external and were not provided | **removed from 12/14 scope; not claimed** (external dependency) | not part of 12/14; request files/scenarios only if a future acceptance needs them |
| 1900+ real components | no real-CVE benchmark; seven teaching fixtures | **removed from 12/14 scope; not claimed** | future work only |
| Whole-program formal equivalence | undecidable; current formal proof is guard-level | **removed from 12/14 scope; only the bounded guard-level SMT certificate is claimed** | future research; keep F1 as the practical formal layer |
| Route 2 (decompile→C→recompile) | deleted by explicit team decision; no Huawei source route | deviation from the poster's text | document the decision and do not claim route 2; keep route 1 as the delivered path |
| Sanitizer integration / error-kind router / blind sampling | parser+router+blind sampling shipped (#110); real Valgrind in CI remains external | **not part of 12/14 scope** (no Valgrind claim) | future work |
| CWE-415 / CWE-190 / CWE-908 | no crashing fixture / arithmetic rewrite beyond primitive / no clean binary fix | CWE-415 included only if the local fixture is verified; CWE-190/908 are out of 12/14 scope | 415 only if local evidence exists; 190/908 not claimed |
| Emulated guest | Lima aarch64 + qemu-x86_64 binfmt | accepted as the 12/14 local evidence environment; not a native-CI claim | state the environment honestly in the evidence summary |
| CWE-125 not in CI guest matrix | workflow-file edit needs workflow-scope token (external permission) | **removed from 12/14 scope**; local Lima evidence used instead | no CI change in 12/14 scope |

## 7. The logic chain, stated as a testable claim

If the requirement's core claim is "AI can repair a source-less binary under hard
constraints and *verify* the repair," then the chain is:

1. M1's experiments show the model must be framed to the patchable call, given a
   class-level repair move, and constrained to an engine-compilable form.
2. The engine encodes exactly that: deterministic localisation/roles, closed
   class→primitive mapping, guard DSL/encoder, minimal redirect/cave patch.
3. The verifier decides against a frozen contract/corpus (V0–V5) and refuses to
   convert missing evidence into success.
4. Seven classes now demonstrate the chain end-to-end, two with live model-authored
   guards; a bounded SMT sidecar proves the guard's safety implication. On
   2026-12-12 the six schema-2 fixtures (including the local CWE-415 fixture)
   were re-run locally in the Lima guest and
   verified; stack-overflow-01 replays the signed G3 record
   (`docs/plan/evidence/local-2026-12-12/`).
5. Everything outside that envelope — 1900+ real components, Huawei files and
   business scenarios, whole-program equivalence, route 2 — is **removed from the
   12/14 scope** and listed as a gap or a deliberate scope decision, not silently
   claimed.

That is the perfect chain we can defend: **each link has an artifact, and every
missing link is named.**
