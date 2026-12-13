"""Autonomous repair console: read-only honesty helpers (issue #144).

The console is a presentation surface. This module exposes the frozen six-word
verdict vocabulary, the five-stage pipeline projection (8 runner step ids -> 5
stages) and a pure function that projects a plan_update step list onto the five
stages without inventing a status. It never imports a pipeline module and never
computes a verdict, a pass rate or a success label.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from fastapi import APIRouter

#: Frozen six-word VerdictV1 vocabulary; mirrors scripts/run_task.py and is
#: the only vocabulary the console may render as a verdict.
SIX_WORD_VERDICTS: tuple[str, ...] = (
    "verified_against_stated_criteria",
    "rejected",
    "unverified",
    "unsupported",
    "error",
    "not_run",
)

#: The five-stage presentation over the eight frozen runner step ids
#: (docs/interfaces/gui-events-v1.md section 4). decision folds into the
#: "AI author -> patch" hand-off and export folds into the download, so they are
#: deliberately not mapped to a stage.
FIVE_STAGES: tuple[dict[str, Any], ...] = (
    {
        "id": "input_freeze",
        "label_zh": "输入与契约冻结",
        "label_en": "input + contract freeze",
        "steps": ("collect", "freeze"),
        "where": "host",
    },
    {
        "id": "router",
        "label_zh": "分类路由",
        "label_en": "router",
        "steps": ("analyze",),
        "where": "host",
    },
    {
        "id": "ai_author",
        "label_zh": "AI 生成守卫",
        "label_en": "AI author",
        "steps": ("audit",),
        "where": "host",
    },
    {
        "id": "patch",
        "label_zh": "补丁",
        "label_en": "patch",
        "steps": ("repair",),
        "where": "host",
    },
    {
        "id": "verify",
        "label_zh": "验证",
        "label_en": "verify",
        "steps": ("verify",),
        "where": "guest",
    },
)

_STEP_TO_STAGE: dict[str, str] = {
    step: stage["id"] for stage in FIVE_STAGES for step in stage["steps"]
}

#: The always-present scope statement shown on every verdict card (Chinese UI copy).
VERDICT_SCOPE_ZH = (
    "verified_against_stated_criteria 仅对裁决中指定的冻结契约与用例成立；"
    "它不构成整程序正确性或安全性的证明。"
)

#: The critic's risk note is advisory and untrusted; this label is always shown
#: next to it and the note never affects the verdict.
RISK_NOTE_UNTRUSTED_LABEL_ZH = "未受信参考（不影响裁决）"

router = APIRouter(prefix="/api/console")


def stage_status(steps: Sequence[Mapping[str, Any]]) -> dict[str, str]:
    """Project a plan_update step list onto the five stages, honestly.

    A stage is in_progress if any mapped step is in_progress, failed if any
    mapped step failed, completed if every mapped step completed (or
    completed/skipped), skipped if every mapped step is skipped, otherwise
    pending. Steps that map to no stage (decision, export) are folded into the
    surrounding stages and ignored here.
    """
    statuses: dict[str, list[str]] = {stage["id"]: [] for stage in FIVE_STAGES}
    for step in steps:
        if not isinstance(step, Mapping):
            continue
        step_id = str(step.get("step_id") or "")
        status = str(step.get("status") or "pending")
        stage_id = _STEP_TO_STAGE.get(step_id)
        if stage_id is not None:
            statuses[stage_id].append(status)
    result: dict[str, str] = {}
    for stage_id, values in statuses.items():
        if not values:
            result[stage_id] = "pending"
        elif "failed" in values:
            result[stage_id] = "failed"
        elif "in_progress" in values:
            result[stage_id] = "in_progress"
        elif all(value == "completed" for value in values):
            result[stage_id] = "completed"
        elif all(value == "skipped" for value in values):
            result[stage_id] = "skipped"
        elif all(value in ("completed", "skipped") for value in values):
            result[stage_id] = "completed"
        else:
            result[stage_id] = "pending"
    return result


@router.get("/meta")
def console_meta() -> dict[str, Any]:
    """Frozen display constants for the console; never a verdict."""
    return {
        "six_word_verdicts": list(SIX_WORD_VERDICTS),
        "stages": [
            {"id": stage["id"], "label_zh": stage["label_zh"],
             "label_en": stage["label_en"], "where": stage["where"],
             "steps": list(stage["steps"])}
            for stage in FIVE_STAGES
        ],
        "verdict_scope_zh": VERDICT_SCOPE_ZH,
        "risk_note_untrusted_label_zh": RISK_NOTE_UNTRUSTED_LABEL_ZH,
    }
