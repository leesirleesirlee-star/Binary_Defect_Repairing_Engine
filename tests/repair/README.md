# Repair tests

Owner: M5. Test the cave finder, the patch writer, the edit manifest and the
idempotent re-apply. No test applies a fix to the fixture before G2.

`test_legacy_s1_engine.py` and `test_legacy_s1_cli.py` cover the package-owned
legacy S1.1 engine adapter against recorded pre-extraction golden outputs under
`golden/legacy_s1/` and historical evidence; they never execute an ELF, never
read fixture `build/` source and never rewrite goldens.
