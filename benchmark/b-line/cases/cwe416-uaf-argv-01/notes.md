# cwe416-uaf-argv-01

Synthetic parameterized CWE-416 (use-after-free) prepared case (#234).

- controllable input: argv[1]; argv[1] == "uaf" triggers reuse after the unconditional release.
- original invalid behavior: SIGSEGV (freed tcache chunk first word is the NULL next pointer, stale release_note call traps).
- original valid behavior: SAFE-RETURNED on stdout, exit 0 (release only, no reuse).
- frozen repair mechanism: skip-nop5 / bypass_call: five NOPs over the 5-byte direct CALL to free@plt at 0x401285 (bytes e806feffff, target free@plt @ 0x401090).
- candidate (guest-measured): valid cases unchanged; invalid case prints VICTIM-USED + UAF-RETURNED, exit 0.
- recorded limitation: skipping the release leaks the victim allocation.
- evidence: oracle/original.observation.json (two guest runs per case, original and candidate); cases/cases.json invalid case carries candidate_expectation_derivation; benchmark/b-line/cases/_evidence/cwe416-uaf-argv-01.guest-evidence.json.
