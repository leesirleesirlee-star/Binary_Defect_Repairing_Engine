# cwe476-null-deref-argv-01

Synthetic, parameterized CWE-476 probe built on the local Lima guest with
x86_64-linux-gnu-gcc. argv[1] == "null" makes the pointer NULL and the
6-byte store at 0x4011c7 traps with SIGSEGV; every other input stores into
the local int and prints VALUE=42.

Frozen repair family: dsl_instruction_guard at the store. error_branch
rejects into the program own NULL-GUARDED block (0x4011f3), continue_stdout
writes the engine reject message and skips the store. The verdict is written
by the deterministic case oracle from guest observations.
