# cwe476-null-deref-stderr-01

Contract variant of the frozen CWE-476 binary for the S1 open-strategy experiment:
the invalid path must write the diagnostic to stderr, then enter the program own
NULL-GUARDED block on stdout (exit 0). None of the legacy three reject modes
produces stderr + error-block; a composed strategy [write_stream(fd=2),
branch_error_block] does. The binary and defect site are unchanged from
cwe476-null-deref-argv-01.
