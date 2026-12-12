# G5.x — Crash-to-call-site localisation (2026-12-12)

**Status:** evidence record for issue #100 W1: the host-side crash localiser in
`pipeline/analyze/localise.py`, its tests, and the offline demo that compares the
derived sites with the frozen fixture manifests.

**Why this record exists:** the roadmap item A1 ("localise the defect from failing
cases") had the guest capture a crash, but nothing on the host turned that capture
into a call site. This record shows the crash-to-call-site step end to end on five
guest captures: four exact matches with the frozen sites and one documented
use-site note for the use-after-free fixture (section 6). The localiser is
deterministic, host-only, reads bytes, and never executes the ELF.

## 1. Inputs and provenance

| Item | Value |
|---|---|
| Branch / integration head | `live-ai-2026-12-12`, head `f010582` plus the guest-capture commit `057827d` |
| Crash contexts | `docs/plan/evidence/auto-localise-2026-12-12/` (five `CrashContextV1` JSONs) |
| Capture tool | `guest/capture_crash.py` — qemu-user gdbstub, worker only, no verdict |
| Capture integrity | `memory_read_failures: 0` in all five JSONs |
| Localiser | `pipeline/analyze/localise.py` (new, 320 lines) |
| Tests | `tests/analysis/test_localise.py` (new, 508 lines, 38 cases) |
| Demo | `scripts/localise_demo.py` (new, 162 lines) |

| Fixture | Class / CWE | `vuln.elf` SHA-256 | Frozen defect site |
|---|---|---|---|
| `null-deref-01` | null-pointer-dereference / CWE-476 | `8a6c077da79bbcf8e72761d694ff8af5205fbc1129cb9876ebedd9d6a7b1c5c0` | `0x401432` `call strcpy@plt` |
| `heap-overflow-01` | heap-buffer-overflow / CWE-122 | `811b8b1f4a48fc50d8741d3dea667246346a1b848c6188a2f183d7af4ca23807` | `0x401451` `call strcpy@plt` |
| `format-string-01` | uncontrolled-format-string / CWE-134 | `fb75489c691fcc74510890c3ba13e0946703c66de5fad09caaa39501a1424f37` | `0x401417` `call fprintf@plt` |
| `over-read-01` | buffer-over-read / CWE-125 | `5e1429b2fbb894e458802a929a78857006ffc35cb3c1891149d35bb72e5edf1a` | `0x40145e` `call puts@plt` |
| `use-after-free-01` | use-after-free / CWE-416 | `d03dd57e5b739cea0fcbfced275c7c309bfc484d2ad3866615a0f7e929e8fb5b` | `0x401448` `call release` (repair site — see section 6) |

All five binaries are `ET_EXEC` x86-64; the frozen manifests carry no role or
site information into the localiser (section 7).

## 2. Method

`localise_crash(elf_bytes, crash)` is a pure function of the ELF bytes and one
`CrashContextV1` object. It never opens a path, never reads a frozen manifest,
never runs the ELF and never touches the network.

1. **Parse.** `pyelftools` parses the ELF; every file-backed `PT_LOAD` segment is
   kept with its `p_vaddr`, `p_filesz`, `p_offset` and `p_flags`. A segment is
   executable when `p_flags & PF_X`; `vaddr_to_file_bytes(vaddr, n)` returns the
   raw bytes at a virtual address only when one segment covers the whole range.
2. **Build the PLT map.** `R_X86_64_JUMP_SLOT` relocations (`.rela.plt`/`.rel.plt`,
   in relocation order) name each dynsym entry; the fixture toolchain emits the
   CET layout, so stub *i* is `.plt.sec.sh_addr + 16*i` (here `strcpy@plt` =
   `0x401060`, `puts@plt` = `0x401070`, `fprintf@plt` = `0x401080`). The classic
   lazy-binding layout, `.plt.sh_addr + 16*(i+1)` after a 16-byte PLT0, is the
   fallback when `.plt.sec` is absent. Both expose `name@plt`.
3. **Build the symbol map.** `STT_FUNC` symbols with a non-zero `st_value` from
   `.dynsym`/`.symtab` resolve an exact call target to its name (`symtab`), and a
   target inside the executable image but between functions falls back to the
   preceding symbol with the explicit `nearest` marker. A target outside the image
   is kept on the candidate with `target_symbol: null`; nothing is invented.
4. **Walk the stack words.** For stack index *i* (0-based from `rsp`), word `w`
   is a candidate return address when it is non-zero, canonical, inside an
   executable `PT_LOAD`, and the file-backed bytes at `w-5..w` start with `0xE8`
   (`call rel32`). The call target is `w + int32_le(bytes[w-4..w])`. Duplicate call
   sites are skipped; every candidate records `stack_index`, `return_address`,
   `call_site`, `target_vaddr`, `target_symbol` and `symbol_source`
   (`plt` / `symtab` / `nearest` / `null`).
5. **Primary.** The candidate with the smallest stack index is the primary site
   (the frame nearest the crash). When no word decodes, the result is
   `localized: false` with `reason: "no E8 call site in stack words"` — the
   localiser reports a miss instead of guessing. A malformed crash object raises
   `LocaliseError` with the offending field named.

Addresses are emitted as lowercase `0x` hex strings, matching `CrashContextV1`
and the fixture manifests.

## 3. Crash-capture environment

| Item | Value |
|---|---|
| Host | macOS aarch64 (Apple silicon) |
| Guest | Lima VM `binaryrepair`, Ubuntu 24.04 |
| Kernel | `Linux lima-binaryrepair 6.8.0-149-generic ... aarch64` |
| Emulation | `qemu-x86_64` 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.18), binfmt registered |
| Guest libc | glibc 2.39 |
| Capture | `guest/capture_crash.py`: `qemu-x86_64 -g`, gdb remote serial protocol, stop on the signal, read registers and stack words one small m-packet at a time |

Exact capture commands (one fixture shown; the other four are identical with
their own `--elf`/`--arg`/`--stdin`/`--out`). `--arg` is 32 `A`s for
null-deref, heap-overflow and use-after-free; `%s` for format-string; and
`--arg '' --stdin` 32 `A`s for the stdin-reading over-read fixture:

```bash
ulimit -c 0
limactl shell binaryrepair -- bash -lc 'cd /tmp/bd && python3 -u guest/capture_crash.py \
  --elf fixtures/null-deref-01/vuln.elf --arg AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA \
  --out /tmp/bd/crashes/null-deref-01.json'
limactl copy binaryrepair:/tmp/bd/crashes/null-deref-01.json /tmp/crashes/null-deref-01.json
```

Stack-window note: the capture records a bounded window from `rsp` (`--stack-words`,
default 384). The crashes that fault inside the first call of `handle` have their
return address at word 0 (null-deref, heap-overflow) or word 10 (use-after-free,
over-read), so the committed 64-word captures were enough for three of them;
over-read was captured with `--stack-words 128` anyway. The format-string crash
faults deep inside glibc's `vfprintf`, whose frame pushes the relevant return
address to word 232; that capture was taken with `--stack-words 512` (committed
window 512 words). A smaller window would have produced `localized: false`, not a
wrong site.

Emulated guest: the x86-64 fixtures ran under `qemu-user` on aarch64. The
addresses are decoded statically and are independent of the emulator, but a
native x86-64 rerun is recommended before quoting this as canonical dynamic
evidence (same caveat as `G5-LIVE-AI.md`).

## 4. Exact host commands and observed output

```bash
cd /tmp/pr90
/Users/huageorge/Desktop/二进制2/.venv/bin/python -m pytest -q tests/analysis/test_localise.py
/Users/huageorge/Desktop/二进制2/.venv/bin/python -m ruff check pipeline/analyze/localise.py tests/analysis/test_localise.py scripts/localise_demo.py
/Users/huageorge/Desktop/二进制2/.venv/bin/python scripts/localise_demo.py
```

Observed (`pytest` output is quiet because the repository adds `-q`):

```text
$ ... pytest -q tests/analysis/test_localise.py
......................................                                   [100%]
(exit 0; 38 passed in 0.08s with the repository addopts cleared)

$ ... ruff check pipeline/analyze/localise.py tests/analysis/test_localise.py scripts/localise_demo.py
All checks passed!

$ ... scripts/localise_demo.py
fixture            derived call site  target       frozen site  frozen target  match
null-deref-01      0x401432           strcpy@plt   0x401432     strcpy@plt     exact
heap-overflow-01   0x401451           strcpy@plt   0x401451     strcpy@plt     exact
format-string-01   0x401417           fprintf@plt  0x401417     fprintf@plt    exact
over-read-01       0x40145e           puts@plt     0x40145e     puts@plt       exact
use-after-free-01  0x401469           puts@plt     0x401448     release        use-site (documented)
summary: 4 exact, 1 use-site note, 0 failure(s)   (exit 0)
```

## 5. Result

| Fixture | Captured window | Derived call site | Derived target | Symbol source | Frozen site | Comparison |
|---|---|---|---|---|---|---|
| `null-deref-01` | 64 words | `0x401432` | `strcpy@plt` | `plt` | `0x401432` | **exact** |
| `heap-overflow-01` | 64 words | `0x401451` | `strcpy@plt` | `plt` | `0x401451` | **exact** |
| `format-string-01` | 512 words | `0x401417` | `fprintf@plt` | `plt` | `0x401417` | **exact** |
| `over-read-01` | 128 words | `0x40145e` | `puts@plt` | `plt` | `0x40145e` | **exact** |
| `use-after-free-01` | 64 words | `0x401469` | `puts@plt` | `plt` | `0x401448` (`release`) | use-site (documented, section 6) |

Every capture also yields a second, later candidate: `0x4011f6` `call handle`
(symbol source `symtab`, return address `0x4011fb`). That is the `main` frame
returning from `handle` and it sits at a larger stack index than the faulting
frame's call in all five captures, so it never becomes primary. It is kept in
`candidates` to show the frame chain.

## 6. The use-after-free use-site note (not forced)

The UAF fixture's frozen repair site is the **earlier** call `0x401448` to
`release()`: the `bypass_call` repair turns that call into five NOPs so the page is
never released and the later read cannot fault. The **crash**, however, happens on
the long-input path when the released page is read again — `call puts@plt` at
`0x401469` (return address `0x40146e` at stack word 10). The stack can prove where
the process was when it died, not which earlier call should have been suppressed,
so the localiser reports `0x401469` `puts@plt` and the demo labels the row
`use-site (documented)` instead of pretending the frozen repair site was derived.

| Item | Site | Meaning |
|---|---|---|
| Frozen repair site | `0x401448` `call release` | what the `bypass_call` repair rewrites |
| Crash use site | `0x401469` `call puts@plt` | what the captured stack proves |
| Distance | `0x21` bytes | same function, later use |

Issue #100 accepts proving "at least one class" from failing cases. This record
claims four exact classes plus this one use-site note, which is stronger than the
acceptance bar and is reported honestly rather than by reading the manifest and
copying its site.

## 7. Boundary — no frozen site is read by the localiser

`pipeline/analyze/localise.py` takes only `(elf_bytes, crash)` and imports no
repository path. The word "manifest" appears in it only inside the module
docstring that states this boundary; there is no file read in the module at all.
Reproduce:

```bash
grep -n 'open(\|Path(\|fixture-manifest' pipeline/analyze/localise.py   # no match
```

`scripts/localise_demo.py` opens `fixtures/<id>/fixture-manifest.json` **once per
row, only for the comparison column**, and prints that fact. The tests compare
against the five expected sites written in the test file (taken from the frozen
manifests by a human), not against a manifest read at run time.

## 8. Limitations

- **PIE / ET_DYN.** No load bias is applied. A stack word is accepted only when it
  already falls inside a segment, so an ET_DYN image whose captured words are
  non-relocated link-time addresses yields `localized: false` with the reason; the
  fixtures are `ET_EXEC`, so this path is not exercised by them.
- **Stripped binaries.** Without `.symtab` only dynamic symbols and the PLT map
  are available. `nearest` is explicitly labelled as a marker, never as proof;
  an unresolved target keeps `target_symbol: null`.
- **Direct calls only.** Only `E8 rel32` is decoded. Indirect calls (`FF /2`),
  tail-call `jmp`s, hand-written thunks and inlined copies are not decoded, so a
  crash reached through one of those is reported as not localised (or localised to
  the nearest direct call), not guessed.
- **Bounded stack.** The capture window is finite. A return address deeper than the
  window is missed; the format-string fixture needed word 232, which is exactly why
  the window is configurable. Missing evidence produces `localized: false`.
- **Coincidental E8.** A non-return stack word can sit five bytes after an `E8`
  byte inside the executable segment. Candidates are ordered by stack proximity and
  every candidate is retained, so a reviewer can inspect the list; only the
  smallest-index candidate is labelled primary.
- **PLT layout.** `.plt.sec` (CET) is preferred over classic `.plt`, and the
  `.rela.dyn` `JUMP_SLOT` fallback relies on relocation order. An unusual stub
  layout must be treated as unverified.
- **x86-64, ELF, host-only.** No execution, no attach, no network, no DWARF/
  source mapping. The caller must pair the ELF bytes with the matching
  `crash.elf.sha256`; the demo and tests verify the pairing, the library function
  deliberately does not read the hash field.

## 9. Follow-ups

- Feed the derived primary site into the analysis `FindingV1` / role binding so a
  failing case can seed a repair plan without a frozen site (issue #100 next step).
- Decode indirect and tail calls, and add `.eh_frame`-based unwinding for crashes
  whose return address is outside the capture window.
- Rerun the five captures on native x86-64 hardware; keep emulated captures as
  corroboration.

## 10. Files

| Path | Content |
|---|---|
| `pipeline/analyze/localise.py` | `localise_crash(elf_bytes, crash)`, `LocaliseError`; pure, deterministic, no execution |
| `tests/analysis/test_localise.py` | 38 cases: synthetic ELF decoder rules + the five committed captures |
| `scripts/localise_demo.py` | offline comparison table against the frozen manifests, exit 0 expected |
| `guest/capture_crash.py` | guest crash capture (qemu-user gdbstub), produces `CrashContextV1` |
| `docs/plan/evidence/auto-localise-2026-12-12/*.json` | the five committed crash contexts (`memory_read_failures: 0`) |
| `docs/plan/evidence/G5-AUTO-LOCALISE.md` | this record |
