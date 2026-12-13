"""LEGACY-V1 compatibility shim (issue #163).

The frozen libc-callee signature table moved to pipeline.legacy_v1.roles.
This module only re-exports it so the frozen v1 scripts and tests keep
working. The autonomous path derives roles from instruction semantics at the
defect site instead of a function-name table.
"""

from __future__ import annotations

from pipeline.legacy_v1.roles import RoleError, derive_roles  # noqa: F401

__all__ = ["RoleError", "derive_roles"]
