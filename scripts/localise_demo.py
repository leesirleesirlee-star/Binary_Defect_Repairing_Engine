#!/usr/bin/env python3
"""Compare derived crash call sites with the frozen manifests (offline oracle).

For each registered defect fixture the script reads the captured crash context
and the fixture ELF, calls :func:`pipeline.analyze.localise.localise_crash`, and
prints the derived primary call site next to the site frozen in the fixture
manifest. The frozen manifest is opened **only** for this comparison column; the
localiser itself reads the ELF bytes and the crash context and nothing else. No
ELF is executed and no guest is needed.

The use-after-free fixture is the known discrepancy: the frozen repair site is
the earlier call to release() at 0x401448, while the crash itself happens at the
later use site 0x401469 (call puts@plt). The stack can prove the use site, so the
script reports "use-site (documented)" instead of forcing a match.

Exit status: 0 when the three exact matches hold and the UAF discrepancy is the
documented one; 1 otherwise.

Usage::

    python scripts/localise_demo.py
    python scripts/localise_demo.py --crashes-dir docs/plan/evidence/auto-localise-2026-12-12
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pipeline.analyze.localise import LocaliseError, localise_crash  # noqa: E402

FIXTURES = ROOT / "fixtures"
DEFAULT_CRASHES = ROOT / "docs" / "plan" / "evidence" / "auto-localise-2026-12-12"
FALLBACK_CRASHES = Path("/tmp/crashes")

FIXTURE_IDS = (
    "null-deref-01",
    "heap-overflow-01",
    "format-string-01",
    "over-read-01",
    "use-after-free-01",
)

#: Expected exact mismatches that are documented rather than forced.
UAF_FIXTURE = "use-after-free-01"
UAF_DERIVED = ("0x401469", "puts@plt")
UAF_FROZEN = ("0x401448", "release")


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text())


def _crash_context(crashes_dir: Path, fixture_id: str) -> dict:
    for base in (crashes_dir, FALLBACK_CRASHES):
        path = base / f"{fixture_id}.json"
        if path.is_file():
            return _read_json(path)
    raise FileNotFoundError(
        f"no crash context for {fixture_id} in {crashes_dir} or {FALLBACK_CRASHES}"
    )


def _frozen_site(fixture_dir: Path) -> tuple[str, str]:
    # Opened only for the comparison column; never passed to the localiser.
    defect_site = _read_json(fixture_dir / "fixture-manifest.json")["defect_site"]
    return str(defect_site["address"]), str(defect_site["target"])


def _classify(
    fixture_id: str,
    derived: tuple[str, str | None],
    frozen: tuple[str, str],
) -> str:
    if derived == frozen:
        return "exact"
    if fixture_id == UAF_FIXTURE and derived == UAF_DERIVED and frozen == UAF_FROZEN:
        return "use-site (documented)"
    return "mismatch"


def _print_table(rows: list[tuple[str, ...]]) -> None:
    header = ("fixture", "derived call site", "target", "frozen site", "frozen target", "match")
    widths = [max(len(row[column]) for row in (header, *rows)) for column in range(len(header))]
    for row in (header, *rows):
        line = "  ".join(value.ljust(widths[column]) for column, value in enumerate(row))
        print(line.rstrip())
    print("  ".join("-" * width for width in widths))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--crashes-dir", type=Path, default=DEFAULT_CRASHES)
    args = parser.parse_args(argv)

    rows: list[tuple[str, ...]] = []
    exact = 0
    use_site = 0
    failures: list[str] = []
    for fixture_id in FIXTURE_IDS:
        fixture_dir = FIXTURES / fixture_id
        try:
            crash = _crash_context(args.crashes_dir, fixture_id)
            elf_bytes = (fixture_dir / "vuln.elf").read_bytes()
            frozen = _frozen_site(fixture_dir)
        except (OSError, KeyError, json.JSONDecodeError) as exc:
            rows.append((fixture_id, "-", "-", "-", "-", f"unreadable: {exc}"))
            failures.append(f"{fixture_id}: {exc}")
            continue
        if hashlib.sha256(elf_bytes).hexdigest() != crash["elf"]["sha256"]:
            rows.append((fixture_id, "-", "-", frozen[0], frozen[1], "ELF hash mismatch"))
            failures.append(f"{fixture_id}: crash context does not match vuln.elf")
            continue
        try:
            result = localise_crash(elf_bytes, crash)
        except LocaliseError as exc:
            rows.append((fixture_id, "-", "-", frozen[0], frozen[1], f"localise error: {exc}"))
            failures.append(f"{fixture_id}: {exc}")
            continue
        if not result["localized"]:
            rows.append((fixture_id, "-", "-", frozen[0], frozen[1], "not localised"))
            failures.append(f"{fixture_id}: {result['reason']}")
            continue
        derived = (str(result["primary_call_site"]), str(result["primary_target_symbol"]))
        match = _classify(fixture_id, derived, frozen)
        if match == "exact":
            exact += 1
        elif match.startswith("use-site"):
            use_site += 1
        else:
            failures.append(
                f"{fixture_id}: derived {derived[0]} {derived[1]} != frozen {frozen[0]} {frozen[1]}"
            )
        rows.append((fixture_id, derived[0], str(derived[1]), frozen[0], frozen[1], match))

    _print_table(rows)
    print()
    print(
        f"{UAF_FIXTURE} note: the frozen repair site {UAF_FROZEN[0]} is the earlier call to "
        f"{UAF_FROZEN[1]}(); the captured crash happens at the later use site "
        f"{UAF_DERIVED[0]} (call {UAF_DERIVED[1]}). The stack proves the use site, not the "
        "release site; the discrepancy is documented, not forced."
    )
    print(
        "oracle: fixtures/*/fixture-manifest.json was read only for the comparison column; "
        "the localiser saw only the crash JSON and the ELF bytes."
    )
    print(f"summary: {exact} exact, {use_site} use-site note, {len(failures)} failure(s)")
    for failure in failures:
        print(f"  FAIL {failure}")
    passed = exact == 4 and use_site == 1 and not failures
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
