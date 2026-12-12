"""Tests for the autonomous role derivation (issue #101)."""

from __future__ import annotations

import pytest

from pipeline.analyze.roles import RoleError, derive_roles


def test_strcpy_roles_from_sysv_abi() -> None:
    assert derive_roles("strcpy@plt") == {"destination": "rdi", "source": "rsi"}


def test_strncpy_adds_the_size_role() -> None:
    assert derive_roles("strncpy") == {"destination": "rdi", "source": "rsi", "size": "rdx"}


def test_memset_size_sits_at_argument_three() -> None:
    assert derive_roles("memset") == {"destination": "rdi", "size": "rdx"}


def test_memcpy_and_memmove_share_the_copy_signature() -> None:
    expected = {"destination": "rdi", "source": "rsi", "size": "rdx"}
    assert derive_roles("memcpy") == expected
    assert derive_roles("memmove") == expected


def test_unknown_callee_is_unsupported_not_guessed() -> None:
    with pytest.raises(RoleError):
        derive_roles("some_unknown_func")
