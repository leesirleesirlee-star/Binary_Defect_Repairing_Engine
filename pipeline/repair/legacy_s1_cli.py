"""Structured facade CLI for the package-owned legacy S1.1 engine (M5, module:repair).

This CLI is the subprocess boundary for an infra-owned compatibility facade
that must invoke the legacy engine without importing it in-process (for
example the historical `rebuild=True` diagnostic comparison). It is separate
from `legacy_s1_engine.main()`, which preserves the historical CLI flags and
stdout shape of the old strategy-engine tool.

Usage:

    python -m pipeline.repair.legacy_s1_cli \
        --artifact ARTIFACT.json --case-dir CASE_DIR --out OUT_DIR \
        [--parameters JSON] \
        [--site-override JSON | --site-override-file PATH]

On success it writes `candidate.elf`, `strategy-manifest.json` and
`strategy-artifact.json` into `OUT_DIR` (via the engine) and prints one JSON
envelope with `ok: true` and the exact `apply_strategy` result under
`result`. On failure it prints one JSON envelope with `ok: false`, a stable
`error_code` and the historical error text under `error`.

Exit codes:
  0  applied successfully
  1  engine rejected the request (StrategyError; `error_code` is the
     StrategyError.code value, for example `invalid_artifact`)
  2  bad CLI request or unreadable input (usage, JSON, IO, non-object
     parameters, unwrapped ValueError/TypeError input errors)
  3  unexpected internal error

This CLI never imports the verify module, never executes the target and never
writes a verdict.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.repair.legacy_s1_engine import StrategyError, apply_strategy  # noqa: E402

CLI_SCHEMA_VERSION = 1
CLI_KIND = "legacy-s1-cli-result"
EXIT_OK = 0
EXIT_STRATEGY_ERROR = 1
EXIT_REQUEST_ERROR = 2
EXIT_INTERNAL_ERROR = 3
CLI_ERROR_CODES = (
    "usage_error",
    "invalid_json",
    "invalid_request",
    "io_error",
    "invalid_input",
    "internal_error",
)

__all__ = [
    "CLI_ERROR_CODES",
    "CLI_KIND",
    "CLI_SCHEMA_VERSION",
    "EXIT_INTERNAL_ERROR",
    "EXIT_OK",
    "EXIT_REQUEST_ERROR",
    "EXIT_STRATEGY_ERROR",
    "main",
]


class _UsageError(Exception):
    """Raised instead of argparse's stderr+exit so the CLI can emit JSON."""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise _UsageError(message)


def _envelope(
    *, ok: bool, error_code: str | None, error: str | None, result: dict[str, Any] | None
) -> dict[str, Any]:
    return {
        "schema_version": CLI_SCHEMA_VERSION,
        "kind": CLI_KIND,
        "ok": ok,
        "error_code": error_code,
        "error": error,
        "result": result,
    }


def _emit(payload: dict[str, Any], exit_code: int) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True))
    return exit_code


def _fail(error_code: str, message: str, exit_code: int) -> int:
    return _emit(
        _envelope(ok=False, error_code=error_code, error=message, result=None),
        exit_code,
    )


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(
        description="apply one legacy Strategy Artifact to a frozen fixture case (structured CLI)"
    )
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--case-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--parameters", default="{}")
    override = parser.add_mutually_exclusive_group()
    override.add_argument(
        "--site-override",
        default=None,
        help="inline JSON object with address, bytes and operand_map for a localised site",
    )
    override.add_argument(
        "--site-override-file",
        type=Path,
        default=None,
        help="path to a JSON file with address, bytes and operand_map for a localised site",
    )
    try:
        args = parser.parse_args(argv)
    except _UsageError as exc:
        return _fail("usage_error", str(exc), EXIT_REQUEST_ERROR)

    try:
        artifact = json.loads(args.artifact.read_text(encoding="utf-8"))
        parameters = json.loads(args.parameters)
        if args.site_override is not None:
            site_override = json.loads(args.site_override)
        elif args.site_override_file is not None:
            site_override = json.loads(args.site_override_file.read_text(encoding="utf-8"))
        else:
            site_override = None
    except json.JSONDecodeError as exc:
        return _fail("invalid_json", str(exc), EXIT_REQUEST_ERROR)
    except OSError as exc:
        return _fail("io_error", str(exc), EXIT_REQUEST_ERROR)

    if parameters is not None and not isinstance(parameters, dict):
        return _fail(
            "invalid_request",
            "--parameters must decode to a JSON object",
            EXIT_REQUEST_ERROR,
        )
    try:
        result = apply_strategy(
            artifact,
            case_dir=args.case_dir,
            out_dir=args.out,
            parameters=parameters,
            site_override=site_override,
        )
    except StrategyError as exc:
        code = getattr(exc, "code", None) or "strategy_error"
        return _fail(code, str(exc), EXIT_STRATEGY_ERROR)
    except json.JSONDecodeError as exc:
        return _fail("invalid_json", str(exc), EXIT_REQUEST_ERROR)
    except OSError as exc:
        return _fail("io_error", str(exc), EXIT_REQUEST_ERROR)
    except (ValueError, TypeError) as exc:
        return _fail("invalid_input", str(exc), EXIT_REQUEST_ERROR)
    except Exception as exc:  # noqa: BLE001 - structured fail-closed boundary
        return _fail("internal_error", f"{type(exc).__name__}: {exc}", EXIT_INTERNAL_ERROR)

    return _emit(
        _envelope(ok=True, error_code=None, error=None, result=result),
        EXIT_OK,
    )


if __name__ == "__main__":
    raise SystemExit(main())
