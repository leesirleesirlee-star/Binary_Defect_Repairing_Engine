# Generality positioning: what is actually novel, and what is not

**Status:** positioning note for the 2026-12-14 acceptance and future writing.
**Owner:** Lead, 2026-12-12. **Do not cite as a formal related-work table yet.**
**Rule:** never say "nobody has done this"; always keep the qualifier
"according to our search as of 2026-12-12", and run a systematic scan before
any public "first" claim.

## 1. Public landscape (as of 2026-12-12)

| Work | Route | Source needed | Patch form | Verification / evidence | Availability |
|---|---|---|---|---|---|
| **Scribe** (EuroS&P 2026) | decompile -> edit C -> binary-aware recompile | no source, but needs a decompiler/recompiler toolchain | recompiled binary | paper reports 13/14 real CVEs repaired without source | public paper |
| **BRAVADO** | LLM-guided binary patching (route 1) | no source | binary patch | defense programme; details not public | closed |
| **Do LLMs Still Need the Compiler? Direct Editing of Executables** (arXiv 2611.35246, 2026-11) | LLM directly edits executable bits | no source, no compiler | raw machine-code edits | capability study, not a repair system | public preprint |
| **This project (route 1)** | symbolic guard DSL -> deterministic encoder -> 5-byte call-site redirect / bypass | no source, **no compiler, no decompiler** | 5-byte site guard + reserved RX cave | V0-V5 evidence chain, signed G3 records, deterministic verifier, guest verdicts | public repo, controlled fixtures/local scope |

Links:
- Scribe: <https://ieeexplore.ieee.org/document/11624345>
- BRAVADO: <https://www.sbir.gov/awards/217783>
- Direct-bits paper: <https://browse-export.arxiv.org/abs/2611.35246>

## 2. The decoding-bottleneck result is useful evidence for our architecture

The direct-bits paper reports that letting an LLM emit raw machine-code edits is
hard: only the strongest model reached 98%, other models topped out at 38%, and
10 of 11 failures were off by a single bit. That is a **decoding bottleneck**,
not a reasoning bottleneck.

Our engine never lets the model touch raw bytes. The model writes a small
symbolic guard (for example "test {destination}, {destination}"), and the
deterministic encoder in this repo owns the byte-level encoding, ABI registers,
rel32 displacement, stub layout and reserved cave. This is a real, checkable
differentiator:

> the direct-bits line identifies a decoding bottleneck; our symbolic DSL +
> deterministic encoder deliberately routes around it.

It is stronger than claiming "nobody does binary repair".

## 3. Accurate external wording (use verbatim)

> "In the public literature we found, source-less binary repair follows either
> decompile-and-recompile (Scribe) or closed defence work (BRAVADO); we have not
> found a complete public system that combines AI-authored machine-code patches,
> a deterministic verifier and a signed evidence chain, and recent capability
> work shows a decoding bottleneck when an LLM emits raw bits directly. Our
> design avoids that bottleneck by keeping the model on a symbolic DSL and the
> encoder in the engine. This is a narrow positioning claim, not a claim that
> no related work exists."

Do not shorten this into "we are first" or "the field is empty".

## 4. What this project does NOT claim

- Not arbitrary-binary repair. The automatic prototype supports ELF64 ET_EXEC
  with symbols/PLT, a usable RX cave (or a bypass), a router-known class and a
  case oracle; other shapes are refused.
- Not a real-CVE benchmark (Huawei assets / real CVE corpus were explicitly
  removed from the 12/14 scope).
- Not whole-program formal equivalence; the formal guard result is bounded and
  guard-level only (7/7 proved in this repo's scope).
- Not a reproduction of Scribe or BRAVADO; the comparison is architectural.

## 5. Why the self-improvement design fits this positioning

The held-out-gated loop (see `20-self-improvement.md`) is not a separate
"RSI" claim. Its only purpose is to make library growth falsifiable:

- the held-out suite is the environment ground truth and is never shown to the
  proposal loop;
- an attention point or routing row enters only after a no-regression /
  no-rate-drop gate;
- a later failure retires the active skill (governance, not append-only drift).

This is the "environment is the ground truth" part of Voyager-style skill
libraries, applied to binary repair. It does not train the model on its own
outputs and does not use a learned reward model.

## 6. Related-work scan checklist (before any formal "first" wording)

1. Query date and databases (IEEE Xplore, ACM DL, arXiv, USENIX/NDSS/CCS/S&P,
   EuroS&P, ICSE/FSE/ASE, NDSS BAR, workshops).
2. Search terms: "binary patching LLM", "source-free binary repair",
   "executable editing LLM", "decompilation recompilation patch",
   "automated vulnerability repair binary", "binary-only patch synthesis".
3. Inclusion/exclusion table: source availability, patch granularity,
   verification method, evidence artifacts, public/closed.
4. Re-run this positioning table with the new results; keep the qualifier even
   if nothing new is found.
