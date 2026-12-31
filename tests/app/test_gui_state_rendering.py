"""Wave 6C-8: latest-only workspace view loading and keyed transcript updates."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
UI = ROOT / "app" / "static" / "ui"


def _node_checks() -> dict:
    script = ROOT / "tests" / "app" / "gui_state_rendering_checks.mjs"
    result = subprocess.run(
        ["node", str(script), str(ROOT)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return json.loads(result.stdout)


def test_latest_only_gate_and_keyed_plan_are_correct() -> None:
    out = _node_checks()
    assert out["gate"] == {
        "aAborted": True,
        "bAborted": True,
        "cAborted": True,
        "aCurrent": False,
        "bCurrent": False,
        "cCurrent": False,
        "requestIds": ["A", "B", "C"],
    }
    assert out["store"]["unique"] is True
    assert out["store"]["id1"].startswith("msg-1-")
    assert out["store"]["sigChanged"] is True
    assert out["store"]["plan"] == {
        "order": ["b", "c", "d"],
        "removed": ["a"],
        "created": ["d"],
        "reused": ["b", "c"],
    }


def test_workspace_loader_drops_stale_results_and_errors() -> None:
    source = (UI / "workspaces" / "workspaces.mjs").read_text(encoding="utf-8")
    for marker in (
        "import {createLatestOnlyGate} from './view-request-gate.mjs",
        "const viewGate = createLatestOnlyGate();",
        "const requestedJobId = state.taskId;",
        "const ticket = viewGate.start(requestedJobId);",
        "const options = ticket.signal ? {signal: ticket.signal} : {};",
        "await api('/api/workspaces/jobs/' + encodeURIComponent(requestedJobId), options);",
        "if (!viewGate.isCurrent(ticket) || state.taskId !== requestedJobId) return;",
        "viewGate.invalidate();",
        "clearTimeout(pollTimer);",
        "next = await api",
        "state.view = next;",
        "state.error = null;",
    ):
        assert marker in source, marker
    # The full projection must be part of the headless change signature; a
    # hand-picked subset previously missed changes in other stages.
    marker = "const signature = JSON.stringify({"
    assert marker in source
    block = source[source.index(marker):source.index("if (signature === headlessSignature)")]
    fields = (
        "taskId: state.taskId", "busy: state.busy", "error: state.error",
        "tasks: state.tasks", "view: state.view",
    )
    for field in fields:
        assert field in block, field
    for forbidden in ("claim.reason_codes", "execution.reason_code", "(patch.candidate || {})"):
        assert forbidden not in block, forbidden
    # Reset/open/mount must invalidate any in-flight request.
    functions = (
        "export async function resetWorkspace()",
        "export async function openWorkspaceJob(jobId)",
    )
    for fn in functions:
        body = source[source.index(fn):source.index(fn) + 320]
        assert "viewGate.invalidate();" in body, fn
    mount_start = source.index("export async function mountWorkspace")
    mount = source[mount_start:mount_start + 600]
    assert "viewGate.invalidate();" in mount
    assert source.count("viewGate.invalidate();") >= 4


def test_transcript_uses_stable_ids_and_reuses_nodes() -> None:
    source = (UI / "chat" / "chat-general.mjs").read_text(encoding="utf-8")
    for marker in (
        "import {createMessageIdFactory, messageRenderSignature, planTranscriptRows} "
        "from './transcript-store.mjs?v=20261221a';",
        "const nextMessageId = createMessageIdFactory('msg');",
        "const transcriptNodes = new Map();",
        "function pushMessage(item)",
        "const message = {id: nextMessageId(), ...item};",
        "function buildMessageRow(item)",
        "'data-message-id': item.id",
        "function buildTypingRow()",
        "const entries = chat.map(item => ({",
        "planTranscriptRows([...transcriptNodes.keys()], entries, entry => entry.key);",
        "for (const key of plan.removed)",
        "if (!record || record.signature !== entry.signature)",
        "transcript.insertBefore(node, cursor);",
        "chatScroll.scrollTop = follow ? chatScroll.scrollHeight : previousTop;",
        "if (workspace?.taskId !== jobId) return;",
    ):
        assert marker in source, marker
    assert "transcript.replaceChildren(...rows)" not in source
    assert "row.remove()" not in source
    # All chat pushes must go through the stable-id factory.
    assert "chat.push({" not in source
    assert source.count("pushMessage({") >= 4


def test_workspace_harness_inlines_the_gate_without_rewriting_app_code() -> None:
    harness = (ROOT / "tests" / "app" / "workspaces_dom_harness.mjs").read_text(encoding="utf-8")
    assert "view-request-gate.mjs" in harness
    assert "createLatestOnlyGate" in harness
    assert "__auditWorkspaces = {state, render}" in harness
