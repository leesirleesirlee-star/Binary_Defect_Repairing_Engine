# Independent verification red line (permanent design rule)

Status: binding for every module and feature from 2026-12-14 onward.
Applies to all self-evolving/repair/authoring mechanisms (S1.1 onward).

## The rule

**An engine may guarantee that its own output is correct, but the independent
verifier must be able to prove that a modification complies with the frozen
contract without trusting the engine, the model, or the manifest's claims.**

Rephrased as the review that produced it: *the independent verifier must derive
what edits are allowed from the frozen contract and the original binary itself;
proving that a candidate matches a manifest written by the engine or model is
never sufficient.*

## Required properties of every verifier

1. **Derive allowed edits from frozen inputs.** The allowed region/name/offset
   whitelist comes from the frozen contract + original binary/fixture/oracle,
   never from lists declared by the candidate's own manifest.
   - site redirect: exactly the frozen defect site, a legal branch to the
     declared stub entry;
   - injected code/data: only inside the authorized injected segment (with the
     authorized kind, count, bounds, RX/no-W+X, alignment, PHDR delta) or inside
     an original executable, non-writable zero cave;
   - program headers: only the single authorized entry; otherwise unchanged;
   - no-injection candidates must keep binary size and all headers unchanged.
2. **Manifest is a claim, not authority.** Independently replay the declared
   edits onto the original image and require byte-exact equality with the
   candidate, then require those edits to be inside the independently derived
   whitelist. Both conditions are mandatory.
3. **Identity bindings are checked independently.** original SHA vs fixture and
   contract; contract SHA; fixture SHA; artifact SHA; full displaced instruction
   bytes vs the binary; candidate SHA.
4. **Every path is checked, including fallbacks.** Zero-cave, injection and any
   future alternative must each pass the same per-case resource caps
   (stub/data bytes), permission checks and region checks. No branch may skip a
   contract condition.
5. **Structural facts come from actual bytes.** Parse the candidate ELF:
   segment p_align, flags, p_offset/p_vaddr/p_filesz/p_memsz, segment count,
   entry point, original PT_LOAD preservation, zero cave location in an original
   executable non-writable PT_LOAD. Never trust manifest fields for these.
6. **Fail closed.** Missing, unparseable, skipped or legacy-unbound facts are
   non-compliant. Legacy manifest formats may only be accepted when explicitly
   allowlisted and the verifier's own evidence records the bound contract and
   fixture hashes.
7. **Negative tests are part of the check.** For every rule there must be a test
   that attacks it (unlisted edit, moved patch site, overlapping/out-of-bounds
   edits, over-cap stub/data on both paths, cave in writable/non-exec memory,
   missing bindings, contract binary-SHA mismatch, W+X, forged provenance, empty
   or malicious artifacts). A test that cannot fail is a defect.
8. **Separate behaviour from compliance.** The guest + frozen oracle verdict
   certifies runtime behaviour; the compliance record certifies structural
   contract compliance. Never present one as the other.

## Origin and enforcement

- Introduced after PR #248 review (contract/injection mismatch) and PR #249
  review rounds 2-3 (manifest-defined edit regions; zero-cave bypass of caps and
  executable-memory check).
- Enforced in `benchmark/b-line/tools/contract_compliance.py`,
  `tests/test_s11_contract_revision.py` and the frozen contracts' injection
  policy; 39 unit tests cover the rules and their attacks.
- Any future module that introduces a new artifact kind or edit channel must
  add: an independent derivation in the verifier, fail-closed negative tests,
  and a compliance record bound by hashes before it can claim compliance.
