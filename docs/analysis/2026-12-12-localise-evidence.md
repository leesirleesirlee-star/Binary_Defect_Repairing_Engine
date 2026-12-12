# A1 localisation evidence — crash to defect call site

- **Date:** 2026-12-12 (Asia/Shanghai)
- **Seat:** M4 (`analysis`)
- **Method:** failing cases run under `gdb` on the `binrepair-lab` Ubuntu 24.04
  guest (kernel `6.8.0-149-generic`, glibc `2.39`); no fixture executed on the host.
- **Command (per class):**
  `gdb -q -batch -ex run -ex bt --args ./vuln.elf <failing-argv>`

## Fixture hashes

| fixture | vuln.elf sha256 |
|---|---|
| null-deref-01 | `8510fef9e7db85579e0e0c7786f304f48447225c214d448db0ee96a071407f83` |
| heap-overflow-01 | `811b8b1f4a48fc50d8741d3dea667246346a1b848c6188a2f183d7af4ca23807` |
| use-after-free-01 | `c16673a9f01eff2b37557b300b174db06c72eb3f4919d172b59461f56c0e4277` |
| format-string-01 | `fb75489c691fcc74510890c3ba13e0946703c66de5fad09caaa39501a1424f37` |

## Observed crashes and mapped call sites

| class | signal | crash PC | first binary frame (call site) | faulting instruction |
|---|---|---|---|---|
| null-deref-01 | SIGSEGV | `0x7ffff7d8b90f` (libc) | `0x40141d` | `call strcpy@plt` @ `0x401418` (dest NULL) |
| heap-overflow-01 | SIGSEGV | `0x7ffff7d8ba49` (libc) | `0x401456` | `call strcpy@plt` @ `0x401451` (overrun) |
| use-after-free-01 | SIGSEGV | `0x7ffff7d8badd` (libc) | `0x40145f` | `call puts@plt` @ `0x40145a` (freed ptr) |
| format-string-01 | SIGSEGV | `0x7ffff7d8badd` (libc) | `0x40141c` | `call fprintf@plt` @ `0x401417` (fmt=argv[1]) |

The `handle` routine for every class lives in the executable gap at `0x401400`
(not declared in the section table), reached from `main`'s `call 0x401400`.
`localise_crash` returns the first backtrace frame that lands inside an
executable `PT_LOAD` segment of the binary, skipping the libc frames.
