"""Collect the cloud-native acceptance only on GitHub Actions.

The local Mac acceptance must stay offline and unchanged; the cloud file is
executed by the existing ci.yml test job on ubuntu-latest.
"""

from __future__ import annotations

import os

collect_ignore: list[str] = []
if os.environ.get("GITHUB_ACTIONS") != "true":
    collect_ignore.extend(
        [
            "test_native_acceptance.py",
            "test_real_valgrind_auto_repair.py",
        ]
    )
