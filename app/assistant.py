"""AI-hosted chat assistant with an honest deterministic fallback (T3).

Two AIs, one wall: the audit model is the G2 evidence; this chat assistant only
reads the persisted task metadata and the validated journal records.  It never
writes a FixPlanV1, an audit report or a verdict, never sees source, the hidden
corpus, keys or raw provider diagnostics, and its text is never evidence.

The provider seam is ``client``: a callable taking chat messages and returning a
small JSON envelope (``{"reply": str, "actions": [...]}``).  M1's infrastructure
injects the real client in the host process; this module never holds a key.
Without a client, a key or a successful call the assistant falls back to the
scripted deterministic reply and says so through ``mode``.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from app import classes

MODE_LLM = "llm"
MODE_DETERMINISTIC = "deterministic"
MODE_LLM_NOT_WIRED = "llm (not wired)"

# The only six verdict words VerdictV1 may persist; the assistant quotes them
# verbatim and never derives one from observations.
VERDICT_WORDS = (
    "verified_against_stated_criteria",
    "rejected",
    "unverified",
    "unsupported",
    "error",
    "not_run",
)

ACTION_KINDS = frozenset(
    {"attach", "start", "continue", "rerun", "change_scope", "download", "evidence", "retry"}
)
MAX_REPLY_CHARS = 4000
MAX_ACTIONS = 6
MAX_MESSAGE_CHARS = 4000

Client = Callable[[Sequence[Mapping[str, str]]], Any]

SYSTEM_PROMPT = (
    "You are the chat assistant of a binary-repair console. Host the conversation: ask for the "
    "binary, the normal inputs and the crash input, narrate progress from the provided journal "
    "context, and offer the allowed action chips. Never invent a verdict: only quote a verdict "
    "word that is present in the context. Never mention model names, token counts or costs unless "
    "they are present in the context. Your reply is chat text; it is never evidence and never an "
    "audit input. Answer in the requested locale. Return JSON only: "
    '{"reply": string, "actions": [{"id": string, "label_code": string, "kind": string}]}'
    "The only allowed action kinds are: attach, start, continue, rerun, change_scope, download, "
    "evidence, retry."
)

_TEXTS: dict[str, dict[str, str]] = {
    "zh-Hans": {
        "intake": "你好。把有问题的程序和崩溃现象发给我，我会整理用例、冻结契约并开始修复。",
        "frozen": "已整理 {total} 个用例并冻结契约（hash {prefix}）。",
        "frozen_plain": "用例已整理，契约已冻结。",
        "progress": "正在执行 {step}（{done}/{total}）…",
        "audit": "审计完成：三次得分 {scores}，建议采用第 {best} 个方案。",
        "audit_plain": "审计完成，但没有可用的评分。",
        "decision": "请选择继续、重跑或修改范围。",
        "verifying": "补丁已生成，正在验证…",
        "success": "验证完成：{word}",
        "no_verdict": "尚无结论（{code}）；详情：{link}",
        "no_verdict_plain": "尚无结论；详情：{link}",
        "failed": "运行结束：{code}；详情：{link}",
    },
    "en": {
        "intake": "Hello. Send me the program and the crash it produces; I will collect the cases, "
        "freeze the contract and start the repair.",
        "frozen": "Collected {total} cases and froze the contract (hash {prefix}).",
        "frozen_plain": "The cases are collected and the contract is frozen.",
        "progress": "Running {step} ({done}/{total})…",
        "audit": "Audit finished: scores {scores}; the suggestion is run {best}.",
        "audit_plain": "The audit finished without a usable score.",
        "decision": "Choose continue, rerun or change scope.",
        "verifying": "The patch is written and verification is running…",
        "success": "Verification finished: {word}",
        "no_verdict": "No verdict yet ({code}); details: {link}",
        "no_verdict_plain": "No verdict yet; details: {link}",
        "failed": "Run ended: {code}; details: {link}",
    },
}

_STEP_LABELS = {
    "zh-Hans": {
        "collect": "收集输入",
        "freeze": "冻结契约",
        "analyze": "生成分析视图",
        "audit": "审计方案",
        "decision": "等待选择",
        "repair": "写入补丁",
        "verify": "验证补丁",
        "export": "导出证据",
    },
    "en": {
        "collect": "collecting inputs",
        "freeze": "freezing the contract",
        "analyze": "building the analysis view",
        "audit": "auditing the plans",
        "decision": "waiting for the decision",
        "repair": "writing the patch",
        "verify": "verifying the patch",
        "export": "exporting the evidence",
    },
}

_ACTION_LABELS = {
    "zh-Hans": {
        "attach": "添加二进制文件",
        "start": "开始",
        "continue": "继续",
        "rerun": "重跑",
        "change_scope": "修改范围",
        "download": "下载",
        "evidence": "证据",
        "retry": "重试",
    },
    "en": {
        "attach": "Attach binary",
        "start": "Start",
        "continue": "Continue",
        "rerun": "Rerun",
        "change_scope": "Change scope",
        "download": "Download",
        "evidence": "Evidence",
        "retry": "Retry",
    },
}


def _locale(locale: str | None) -> str:
    return locale if locale in _TEXTS else "en"


def _text(locale: str | None, key: str, **values: Any) -> str:
    return _TEXTS[_locale(locale)][key].format(**values)


def _action(locale: str | None, kind: str) -> dict[str, str]:
    return {
        "id": kind,
        "label_code": kind,
        "kind": kind,
        "label": _ACTION_LABELS[_locale(locale)][kind],
    }


def _records(records: Sequence[Mapping[str, Any]] | None) -> list[Mapping[str, Any]]:
    if not records:
        return []
    return [record for record in records if isinstance(record, Mapping)]


def _latest(records: Sequence[Mapping[str, Any]], event_type: str) -> Mapping[str, Any] | None:
    for record in reversed(_records(records)):
        if record.get("type") == event_type:
            payload = record.get("payload")
            return payload if isinstance(payload, Mapping) else {}
    return None


def _latest_payload(
    records: Sequence[Mapping[str, Any]], event_types: Sequence[str]
) -> Mapping[str, Any] | None:
    for record in reversed(_records(records)):
        if record.get("type") in event_types:
            payload = record.get("payload")
            if isinstance(payload, Mapping):
                return payload
    return None


def _verdict_word(task: Mapping[str, Any], records: Sequence[Mapping[str, Any]]) -> str | None:
    """Return only a persisted VerdictV1 word; never infer one from observations."""
    persisted = task.get("verdict")
    if isinstance(persisted, Mapping):
        word = persisted.get("verdict")
        if isinstance(word, str) and word in VERDICT_WORDS:
            return word
    if isinstance(persisted, str) and persisted in VERDICT_WORDS:
        return persisted
    evaluation = _latest(records, "verification")
    if isinstance(evaluation, Mapping):
        payload = evaluation.get("verdict")
        if isinstance(payload, str) and payload in VERDICT_WORDS:
            return payload
    return None


def _corpus(
    task: Mapping[str, Any], records: Sequence[Mapping[str, Any]]
) -> Mapping[str, Any] | None:
    payload = _latest(records, "corpus_update")
    if payload is not None:
        return payload
    corpus = task.get("corpus")
    return corpus if isinstance(corpus, Mapping) else None


def _plan(records: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    payload = _latest(records, "plan_update")
    steps = payload.get("steps") if isinstance(payload, Mapping) else None
    if not isinstance(steps, list):
        return []
    return [step for step in steps if isinstance(step, Mapping)]


def _error_code(task: Mapping[str, Any], records: Sequence[Mapping[str, Any]]) -> str | None:
    payload = _latest(records, "error")
    if isinstance(payload, Mapping) and isinstance(payload.get("code"), str):
        return payload["code"]
    code = task.get("reason_code")
    return code if isinstance(code, str) and code else None


def _artifacts(
    task: Mapping[str, Any], artifacts: Sequence[Mapping[str, Any]] | None
) -> list[Mapping[str, Any]]:
    if artifacts is not None:
        return [item for item in artifacts if isinstance(item, Mapping)]
    stored = task.get("artifacts")
    if isinstance(stored, list):
        return [item for item in stored if isinstance(item, Mapping)]
    return []


def _phase(task: Mapping[str, Any], records: Sequence[Mapping[str, Any]]) -> str:
    """Ordered state machine for the deterministic fallback."""
    if _latest(records, "error") is not None and _verdict_word(task, records) is None:
        return "error"
    if _verdict_word(task, records) is not None:
        return "ended"
    if _latest(records, "run_end") is not None:
        return "ended"
    if _latest(records, "awaiting_user") is not None:
        return "decision"
    steps = _plan(records)
    if steps:
        statuses = {step.get("step_id"): step.get("status") for step in steps}
        if statuses.get("verify") == "in_progress" or statuses.get("repair") == "in_progress":
            return "verifying"
        if statuses.get("verify") == "completed":
            return "ended"
        if statuses.get("audit") == "in_progress" or statuses.get("analyze") == "in_progress":
            return "progress"
        return "progress"
    if _corpus(task, records) is not None:
        return "frozen"
    return "intake"


def _progress_step(records: Sequence[Mapping[str, Any]], locale: str | None) -> str:
    labels = _STEP_LABELS[_locale(locale)]
    for step in _plan(records):
        if step.get("status") == "in_progress":
            step_id = step.get("step_id")
            return labels.get(step_id, str(step_id or "…"))
    return labels["analyze"]


def _step_counts(records: Sequence[Mapping[str, Any]]) -> tuple[int, int]:
    steps = _plan(records)
    if not steps:
        return (0, 0)
    return (
        sum(1 for step in steps if step.get("status") == "completed"),
        len(steps),
    )


def _score_list(records: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    payload = _latest(records, "audit_runs")
    runs = payload.get("runs") if isinstance(payload, Mapping) else None
    if isinstance(runs, list):
        return [run for run in runs if isinstance(run, Mapping)]
    return []


def _class_values(task: Mapping[str, Any]) -> dict[str, Any]:
    """Persisted class identity of the task, for the context and the fallback."""
    defect_class = task.get("defect_class")
    if not isinstance(defect_class, str) or not defect_class:
        return {}
    values: dict[str, Any] = {"defect_class": defect_class}
    try:
        info = classes.class_info(defect_class)
    except classes.UnknownClassError:
        return values
    values["cwe"] = info["cwe"]
    values["primitive"] = info["primitive"]
    values["class_name_zh"] = info["name_zh"]
    values["class_name_en"] = info["name_en"]
    return values


def _context(task: Mapping[str, Any], records: Sequence[Mapping[str, Any]],
             artifacts: Sequence[Mapping[str, Any]] | None) -> dict[str, Any]:
    """Compact, display-only context handed to the client seam.

    Only persisted values are exposed: no source, no hidden corpus, no keys and
    no raw provider diagnostics.
    """
    corpus = _corpus(task, records)
    verdict = _verdict_word(task, records)
    steps = [
        {"step_id": step.get("step_id"), "status": step.get("status")}
        for step in _plan(records)
    ]
    runs = _score_list(records)
    context: dict[str, Any] = {
        "task_id": task.get("id"),
        "phase": _phase(task, records),
        "verdict": verdict,
        "steps": steps,
        "error_code": _error_code(task, records),
        "artifacts": [str(item.get("path") or item.get("display_path"))
                      for item in _artifacts(task, artifacts)
                      if item.get("path") or item.get("display_path")],
    }
    context.update(_class_values(task))
    values = _corpus_reply_values(corpus) if corpus is not None else None
    if values is not None:
        context["corpus"] = values
    scores = [
        {"run_index": run.get("run_index"), "score": run.get("score")}
        for run in runs
        if run.get("score") is not None
    ]
    if scores:
        context["audit_scores"] = scores
    return context


def _corpus_reply_values(corpus: Mapping[str, Any]) -> dict[str, Any] | None:
    """Total/hash prefix for the chat line; absent values are simply not echoed."""
    values: dict[str, Any] = {}
    total = corpus.get("total")
    if isinstance(total, int) and total >= 0:
        values["total"] = total
    digest = corpus.get("cases_sha256")
    if isinstance(digest, str) and len(digest) >= 8:
        values["prefix"] = digest[:8]
    return values or None


def _evidence_link(task: Mapping[str, Any]) -> str:
    task_id = task.get("id")
    return f"/ui/#task/{task_id}" if isinstance(task_id, str) and task_id else "/ui/"


def _fallback(task: Mapping[str, Any], records: Sequence[Mapping[str, Any]], *,
              locale: str | None, artifacts: Sequence[Mapping[str, Any]] | None,
              fallback_code: str | None = None) -> dict[str, Any]:
    phase = _phase(task, records)
    link = _evidence_link(task)
    if phase == "intake":
        return {"reply": _text(locale, "intake"), "actions": [_action(locale, "attach")]}
    if phase == "frozen":
        values = _corpus_reply_values(_corpus(task, records) or {})
        if values and "total" in values and "prefix" in values:
            reply = _text(locale, "frozen", total=values["total"], prefix=values["prefix"])
        else:
            reply = _text(locale, "frozen_plain")
        note = classes.assistant_note(task.get("defect_class"), _locale(locale))
        if note:
            reply = reply + " " + note
        return {"reply": reply, "actions": [_action(locale, "start")]}
    if phase == "decision":
        runs = _score_list(records)
        scores = [
            run.get("score") for run in runs
            if isinstance(run.get("score"), int) and run.get("run_index") is not None
        ]
        if scores:
            def _score(run: Mapping[str, Any]) -> int:
                value = run.get("score")
                return value if isinstance(value, int) else -1

            best = max(runs, key=_score)
            best_index = best.get("run_index") or 1
            reply = _text(locale, "audit", scores=" / ".join(str(score) for score in scores),
                          best=best_index)
        else:
            reply = _text(locale, "audit_plain")
        return {
            "reply": reply,
            "actions": [_action(locale, "continue"), _action(locale, "rerun")],
        }
    if phase == "verifying":
        return {"reply": _text(locale, "verifying"), "actions": []}
    if phase == "ended":
        word = _verdict_word(task, records)
        chips: list[dict[str, str]] = []
        if _artifacts(task, artifacts):
            chips.append(_action(locale, "download"))
        chips.append(_action(locale, "evidence"))
        if word is not None:
            return {"reply": _text(locale, "success", word=word), "actions": chips}
        code = _error_code(task, records)
        reply = (_text(locale, "no_verdict", code=code, link=link) if code
                 else _text(locale, "no_verdict_plain", link=link))
        return {"reply": reply, "actions": [_action(locale, "retry")] + chips}
    if phase == "error":
        code = _error_code(task, records) or "unknown"
        return {
            "reply": _text(locale, "failed", code=code, link=link),
            "actions": [_action(locale, "retry"), _action(locale, "evidence")],
        }
    done, total = _step_counts(records)
    reply = _text(locale, "progress", step=_progress_step(records, locale), done=done, total=total)
    return {"reply": reply, "actions": []}


def _contains_unpersisted_verdict(reply: str, context: Mapping[str, Any]) -> bool:
    allowed = context.get("verdict")
    return any(word in reply and word != allowed for word in VERDICT_WORDS)


def validate_envelope(value: Any) -> dict[str, Any] | None:
    """Validate the small model envelope; anything unexpected is rejected."""
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            return None
    if not isinstance(value, Mapping):
        return None
    reply = value.get("reply")
    if not isinstance(reply, str) or not reply.strip() or len(reply) > MAX_REPLY_CHARS:
        return None
    raw_actions = value.get("actions", [])
    if not isinstance(raw_actions, list) or len(raw_actions) > MAX_ACTIONS:
        return None
    actions: list[dict[str, str]] = []
    for item in raw_actions:
        if not isinstance(item, Mapping):
            return None
        kind = item.get("kind")
        label_code = item.get("label_code")
        action_id = item.get("id")
        if kind not in ACTION_KINDS:
            return None
        if not isinstance(label_code, str) or not label_code.strip():
            return None
        if not isinstance(action_id, str) or not action_id.strip():
            return None
        actions.append({"id": action_id[:64], "label_code": label_code[:64], "kind": kind})
    return {"reply": reply.strip(), "actions": actions}


def build_messages(
    context: Mapping[str, Any], message: str, locale: str | None
) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": json.dumps(
                {
                    "locale": _locale(locale),
                    "context": context,
                    "message": message[:MAX_MESSAGE_CHARS],
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
        },
    ]


def respond(
    task: Mapping[str, Any] | None,
    records: Sequence[Mapping[str, Any]] | None,
    message: str,
    *,
    locale: str | None = "zh-Hans",
    client: Client | None = None,
    key_present: bool = False,
    artifacts: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return ``{"reply", "actions", "mode"}`` for one chat turn.

    The client seam is only called with the compact context above.  Invalid or
    failed model output falls back to the scripted reply; the fallback never
    echoes provider text and its mode badge tells the truth.
    """
    task = task if isinstance(task, Mapping) else {}
    records = records or []
    message = str(message or "")[:MAX_MESSAGE_CHARS]
    artifacts = _artifacts(task, artifacts)
    context = _context(task, records, artifacts)
    if client is not None:
        try:
            envelope = validate_envelope(client(build_messages(context, message, locale)))
        except Exception:
            envelope = None
        if envelope is not None and not _contains_unpersisted_verdict(envelope["reply"], context):
            envelope["mode"] = MODE_LLM
            return envelope
        fallback = _fallback(task, records, locale=locale, artifacts=artifacts,
                             fallback_code="assistant_fallback")
        fallback["mode"] = MODE_DETERMINISTIC
        fallback["fallback_code"] = "assistant_fallback"
        return fallback
    fallback = _fallback(task, records, locale=locale, artifacts=artifacts)
    fallback["mode"] = MODE_LLM_NOT_WIRED if key_present else MODE_DETERMINISTIC
    if key_present:
        fallback["fallback_code"] = "assistant_llm_not_wired"
    return fallback
