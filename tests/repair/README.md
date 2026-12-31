# Repair tests

Owner: M5. Test the cave finder, the patch writer, the edit manifest and the
idempotent re-apply. No test applies a fix to the fixture before G2.

`test_legacy_s1_engine.py` and `test_legacy_s1_cli.py` cover the package-owned
legacy S1.1 engine adapter against recorded pre-extraction golden outputs under
`golden/legacy_s1/` and historical evidence; they never execute an ELF, never
read fixture `build/` source and never rewrite goldens.

P1-1 (#300): `test_capability_gate.py` covers the repair-side capability gate:
self-declared profiles capped at EXPERIMENTAL and denied with backend/atom
binding, strict complete-request and dependency-snapshot requirements
(`{}`, partial requests, empty lists, omitted snapshots), non-supported/forged
profile denial, scope mismatch, actual-UTC expiry/dependency drift, request
validation and failure exceptions. No test claims an allowed SUPPORTED repair;
that requires a future independently verified profile.
P1-3 (#319): `test_rewriter_backend_poc.py` covers the E9 trampoline rewrite PoC on
the frozen fixture call site (redirect/trampoline bytes, rel32 targets, byte
edits confined to site+PHDR, RX injection, edit record, invariants, determinism,
no path leakage) and fail-closed refusals.
