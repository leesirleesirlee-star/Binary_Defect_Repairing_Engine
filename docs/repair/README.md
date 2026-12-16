# Repair notes

Owner: M5 (`repair` module). Gate: G3.

Contents: the cave finder design, the guard stub, the patch writer, the edit
manifest, rejected alternatives and the legacy S1.1 engine adapter.

- [LEGACY_S1_ENGINE.md](LEGACY_S1_ENGINE.md) - package-owned legacy S1.1
  Strategy Artifact engine adapter (issue #276): preserved public API,
  ContractV2/fixture-manifest/injection/site_override semantics, historical
  CLI, structured facade CLI, error codes, differential golden provenance and
  what is intentionally not backward-compatible.

Rules: no fix is applied to the fixture before G2; only the approved plan and
the allowed edits; the candidate goes to M3 for verification.
