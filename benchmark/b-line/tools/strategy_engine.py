"""Compatibility shim for the historical S1.1 open-strategy engine tool.

Implementation owner: M5 (`module:repair`, issue #276). The behaviour-preserving
legacy S1.1 engine now lives in `pipeline.repair.legacy_s1_engine`; this file
only re-exports that package API so historical callers keep working:

  * normal imports from `benchmark/b-line/tools` (`import strategy_engine`,
    `from strategy_engine import ...`);
  * importlib-by-file-path loaders (`scripts/gui_live_repair.py`,
    `benchmark/b-line/tools/run_open_strategy.py`, tests);
  * the historical CLI (`python benchmark/b-line/tools/strategy_engine.py`)
    with the same flags, stdout shape and uncaught `StrategyError` semantics.

This is the legacy ContractV2 fixture/replay surface only. It is not an alias
for the generic S1 engine (`pipeline.repair.s1_engine`) and the M3 verifier
never imports it. See `docs/plan/38-legacy-facade-wrappers.md` and Plan 36.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.repair import legacy_s1_engine as _legacy_s1_engine  # noqa: E402
from pipeline.repair.legacy_s1_engine import (  # noqa: E402
    ATOMS,
    CODE_LIMIT,
    CONTRACT_SCHEMA_PATH,
    DATA_LIMIT,
    ERROR_CODES,
    FORBIDDEN_KEYS,
    MAX_ATOMS,
    ROOT,
    STRATEGY_SCHEMA_PATH,
    STRATEGY_SCHEMA_VERSION,
    TERMINAL_ATOMS,
    StrategyError,
    apply_strategy,
    compile_strategy_stub,
    enforce_stub_bounds,
    main,
    validate_artifact,
    validate_contract,
)

__all__ = [
    "ATOMS",
    "CODE_LIMIT",
    "CONTRACT_SCHEMA_PATH",
    "DATA_LIMIT",
    "ERROR_CODES",
    "FORBIDDEN_KEYS",
    "MAX_ATOMS",
    "ROOT",
    "STRATEGY_SCHEMA_PATH",
    "STRATEGY_SCHEMA_VERSION",
    "StrategyError",
    "TERMINAL_ATOMS",
    "apply_strategy",
    "compile_strategy_stub",
    "enforce_stub_bounds",
    "main",
    "validate_artifact",
    "validate_contract",
]


def __getattr__(name: str) -> object:
    """Forward historical module attributes not listed in `__all__` to M5."""
    return getattr(_legacy_s1_engine, name)


if __name__ == "__main__":
    raise SystemExit(main())
