# B-line Juliet cases (frozen)

Built deterministically by _build/build_cases.py from guest evidence
(Lima guest only; the host never executes an ELF).

- supported records: 16 (stdin: 11, env: 5)
- unsupported records (hardcoded variants, structural reason): 25

Per record: vuln.elf, contract.json, cases/cases.json, fixture-manifest.json,
site/target/roles.json, site/_bad.disassembly.txt, oracle/original.observation.json,
oracle/calibration.json, notes.md. Unsupported records carry unsupported.json
instead of contract.json/cases.

cases/cases.json follows CaseSetV1 plus one B-line extension: an optional per-case
env object (Lead-approved; repo guest/run_cases.py does not read it, the B-line
driver must apply env overrides in the guest).

Hashes of every file are recorded in manifest.json; calibration runs each case
twice and requires identical exit/signal/stdout/stderr.
