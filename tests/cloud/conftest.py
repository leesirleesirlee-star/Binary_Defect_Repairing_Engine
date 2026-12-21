"""Collect cloud-native acceptance only on GitHub Actions.

These tests execute fixture ELFs and therefore carry ``pytest.mark.guest``.
``ci.yml`` runs ``-m "not guest"``; the separate ``cloud-acceptance.yml``
workflow runs them on the disposable Ubuntu runner and uploads the evidence.
The local Mac acceptance stays offline and unchanged.
"""

from __future__ import annotations

import os

collect_ignore: list[str] = []
if os.environ.get("GITHUB_ACTIONS") != "true":
    collect_ignore.extend(
        [
            "test_native_acceptance.py",
            "test_real_valgrind_auto_repair.py",
            "test_instruction_guard_cloud.py",
            "test_literalize_cloud.py",
        ]
    )
