"""P0 red-team probe generator (#120): role-separated exam-setter.

Acceptance coverage:
- boundaries come from a deterministic parser, never the LLM;
- one probe per distinct hole (dedup), at most max_probes per round;
- discriminating-power filter drops probes the original does not fail;
- the contract must declare the input domain and probes carry it;
- probes and the round record are hash-bound with a recorded date;
- the writer is an independent injected callback and the verifier stays
  the only judge (role separation).
"""

from __future__ import annotations

import ast
import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from pipeline.verify import redteam as redteam_module
from pipeline.verify.case_oracle import verify_cases_only
from pipeline.verify.redteam import (
    DEFAULT_MAX_PROBES_PER_ROUND,
    PROBE_CHECKLIST,
    ProbeContext,
    ProviderProbeWriter,
    RedteamError,
    extract_guard_boundaries,
    filter_discriminating,
    offline_placeholder_writer,
    probe_rows,
    propose_probes,
    run_redteam_round,
    verify_record_binding,
)

CONTRACT = {
    "schema_version": 2,
    "fixture_id": "redteam-01",
    "defect_class": "integer-overflow",
    "cwe": "CWE-190",
    "target_function": "handle",
    "stated_criteria": {
        "parameters": {
            "capacity_bytes": 32,
            "max_valid_input_bytes": 31,
            "invalid_threshold_bytes": 32,
            "allocation_bytes": 4096,
        },
        "valid_domain": "decimal n with n >= 0 and 4n <= 4096",
        "valid_behavior": "exit 0",
        "forbidden_behavior": "crash or write past the allocation",
        "invalid_response": "reject with a message on fd 2",
    },
}

GUARD_SOURCE = (
    "test eax, eax\n"
    "js .reject\n"
    "cmp eax, 0x40000000\n"
    "ja .reject\n"
    "jmp .valid\n"
)

GUARD_SOURCE_PARAM = (
    "cmp eax, {capacity_bytes}\n"
    "ja .reject\n"
    "jmp .valid\n"
)

TWO_HOLES = (
    "cmp eax, {capacity_bytes}\n"
    "cmp eax, {max_valid_input_bytes}\n"
    "ja .reject\n"
    "jmp .valid\n"
)

MANY_BOUNDS = "\n".join(f"cmp eax, {value}" for value in range(12)) + "\nja .reject\njmp .valid\n"


def _stub_writer(context: ProbeContext) -> list[dict[str, Any]]:
    probes = []
    for hole in context.holes:
        value = hole.get("constant")
        probes.append(
            {
                "hole_key": hole["hole_key"],
                "argv": [str(value) if value is not None else "0"],
                "rationale": f"probe {hole['hole_key']}",
            }
        )
    return probes


def _argv_sha256(argv: list[str]) -> str:
    return hashlib.sha256(
        json.dumps(argv, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _observation(
    probe_id: str,
    argv: list[str],
    *,
    exit_code: int | None = 0,
    signal: str | None = None,
    stdout: bytes = b"",
) -> dict[str, Any]:
    return {
        "id": probe_id,
        "argv_sha256": _argv_sha256(argv),
        "exit_code": exit_code,
        "signal": signal,
        "stdout_b64": base64.b64encode(stdout).decode("ascii"),
        "stderr_b64": base64.b64encode(b"").decode("ascii"),
        "timed_out": False,
        "duration_ms": 1,
    }


# --- deterministic boundary parser ------------------------------------------


def test_default_budget_and_checklist_are_documented() -> None:
    assert DEFAULT_MAX_PROBES_PER_ROUND == 8
    assert PROBE_CHECKLIST
    assert "boundary" in PROBE_CHECKLIST[0]


def test_boundaries_come_from_the_deterministic_parser() -> None:
    source = (
        "cmp eax, 0x40000000\n"
        "ja .reject\n"
        "cmp eax, {capacity_bytes}\n"
        "ja .reject\n"
        "jmp .valid\n"
    )
    parameters = {"capacity_bytes": 32}
    holes = extract_guard_boundaries(source, parameters)
    assert [hole["hole_key"] for hole in holes] == [
        "cmp:const:1073741824",
        "cmp:param:capacity_bytes",
    ]
    assert holes[0]["constant"] == 0x40000000
    assert holes[1]["constant"] == 32
    assert holes[1]["parameter"] == "capacity_bytes"
    assert extract_guard_boundaries(source, parameters) == holes


def test_parser_ignores_labels_memory_reads_and_role_placeholders() -> None:
    source = (
        ".scan:\n"
        "cmp byte ptr [{destination}+rax], 0\n"
        "je .valid\n"
        "test eax, eax\n"
        "cmp eax, 32\n"
        "jb .scan\n"
    )
    holes = extract_guard_boundaries(source, {})
    assert [hole["hole_key"] for hole in holes] == ["cmp:const:32"]


def test_parser_dedups_repeated_boundaries() -> None:
    holes = extract_guard_boundaries("cmp eax, 32\ncmp eax, 32\ncmp eax, 0x20\n", {})
    assert [hole["hole_key"] for hole in holes] == ["cmp:const:32"]


def test_parser_rejects_unknown_parameters() -> None:
    with pytest.raises(RedteamError, match="unknown contract parameter"):
        extract_guard_boundaries("cmp eax, {nope}\n", {})
    with pytest.raises(RedteamError, match="guard_source"):
        extract_guard_boundaries("", {})


# --- writer context, dedup, budget -------------------------------------------


def test_writer_receives_parsed_boundaries_and_declared_domain() -> None:
    captured: dict[str, ProbeContext] = {}

    def writer(context: ProbeContext) -> list[dict[str, Any]]:
        captured["context"] = context
        return []

    record = propose_probes(
        CONTRACT, GUARD_SOURCE, writer=writer, generated_on="2026-12-13"
    )
    context = captured["context"]
    assert context.valid_domain == CONTRACT["stated_criteria"]["valid_domain"]
    assert context.holes == record["holes"]
    assert context.checklist == PROBE_CHECKLIST
    assert record["probes"] == []
    assert record["input_domain"] == context.valid_domain


def test_one_probe_per_distinct_hole_dedup() -> None:
    def writer(context: ProbeContext) -> list[dict[str, Any]]:
        first = context.holes[0]["hole_key"]
        second = context.holes[1]["hole_key"]
        return [
            {"hole_key": first, "argv": ["1073741824"], "rationale": "first"},
            {"hole_key": first, "argv": ["999"], "rationale": "duplicate hole"},
            {"hole_key": second, "argv": ["31"], "rationale": "second"},
        ]

    record = propose_probes(
        CONTRACT, TWO_HOLES, writer=writer, generated_on="2026-12-13"
    )
    assert [probe["probe_of_hole"] for probe in record["probes"]] == [
        "cmp:param:capacity_bytes",
        "cmp:param:max_valid_input_bytes",
    ]
    assert record["deduplicated_holes"] == ["cmp:param:capacity_bytes"]
    assert record["probes"][0]["argv"] == ["1073741824"]


def test_budget_per_round_is_configurable() -> None:
    full = propose_probes(
        CONTRACT, MANY_BOUNDS, writer=_stub_writer, generated_on="2026-12-13"
    )
    assert len(full["probes"]) == DEFAULT_MAX_PROBES_PER_ROUND == 8
    assert len(full["skipped_due_to_budget"]) == 4
    capped = propose_probes(
        CONTRACT,
        MANY_BOUNDS,
        writer=_stub_writer,
        generated_on="2026-12-13",
        max_probes=5,
    )
    assert len(capped["probes"]) == 5
    assert len(capped["skipped_due_to_budget"]) == 7
    assert all("budget exceeded" in row["reason"] for row in capped["skipped_due_to_budget"])

# --- discriminating-power filter ---------------------------------------------


def test_discriminating_filter_drops_non_failing_originals() -> None:
    record = propose_probes(
        CONTRACT, TWO_HOLES, writer=_stub_writer, generated_on="2026-12-13"
    )
    probes = record["probes"]
    observations = {
        "cases": [
            _observation(probes[0]["id"], probes[0]["argv"], exit_code=1),
            _observation(probes[1]["id"], probes[1]["argv"], exit_code=0),
        ]
    }
    filtered = filter_discriminating(record, observations)
    assert [probe["id"] for probe in filtered["probes"]] == [probes[0]["id"]]
    dropped = filtered["dropped_not_discriminating"]
    assert dropped[0]["id"] == probes[1]["id"]
    assert "did not fail" in dropped[0]["reason"]
    assert filtered["discriminating_filter"] == {"kept": 1, "dropped": 1}
    assert filtered["record_sha256"] != record["record_sha256"]
    verify_record_binding(filtered)
    # the input record is never mutated
    assert [probe["id"] for probe in record["probes"]] == [probe["id"] for probe in probes]


def test_filter_fails_closed_on_missing_or_mismatched_observations() -> None:
    record = propose_probes(
        CONTRACT, TWO_HOLES, writer=_stub_writer, generated_on="2026-12-13"
    )
    with pytest.raises(RedteamError, match="no recorded original observation"):
        filter_discriminating(record, {"cases": []})
    first = record["probes"][0]
    mismatched = {"cases": [_observation(first["id"], ["wrong"], exit_code=1)]}
    with pytest.raises(RedteamError, match="argv hash"):
        filter_discriminating(record, mismatched)


# --- hash binding, date, record ----------------------------------------------


def test_probes_and_record_are_hash_bound_with_a_date() -> None:
    first = propose_probes(
        CONTRACT, TWO_HOLES, writer=_stub_writer, generated_on="2026-12-13", round_no=2
    )
    second = propose_probes(
        CONTRACT, TWO_HOLES, writer=_stub_writer, generated_on="2026-12-13", round_no=2
    )
    assert first == second
    assert first["generated_at"] == "2026-12-13"
    assert all(len(probe["probe_sha256"]) == 64 for probe in first["probes"])
    verify_record_binding(first)
    other_day = propose_probes(
        CONTRACT, TWO_HOLES, writer=_stub_writer, generated_on="2026-12-14", round_no=2
    )
    # probe ids are content digests, independent of the date
    assert [probe["id"] for probe in other_day["probes"]] == [
        probe["id"] for probe in first["probes"]
    ]
    # the date is part of the record binding
    assert other_day["record_sha256"] != first["record_sha256"]
    tampered = json.loads(json.dumps(first))
    tampered["probes"][0]["argv"] = ["tampered"]
    with pytest.raises(RedteamError, match="mismatch"):
        verify_record_binding(tampered)
    with pytest.raises(RedteamError, match="YYYY-MM-DD"):
        propose_probes(
            CONTRACT, TWO_HOLES, writer=_stub_writer, generated_on="13-12-2026"
        )


# --- the contract must declare the input domain ------------------------------


def test_contract_must_declare_the_input_domain() -> None:
    missing = json.loads(json.dumps(CONTRACT))
    del missing["stated_criteria"]["valid_domain"]
    with pytest.raises(RedteamError, match="valid_domain"):
        propose_probes(missing, GUARD_SOURCE_PARAM, writer=_stub_writer)
    empty = json.loads(json.dumps(CONTRACT))
    empty["stated_criteria"]["valid_domain"] = ""
    with pytest.raises(RedteamError, match="valid_domain"):
        propose_probes(empty, GUARD_SOURCE_PARAM, writer=_stub_writer)


def test_probes_carry_the_declared_domain() -> None:
    record = propose_probes(
        CONTRACT, GUARD_SOURCE_PARAM, writer=_stub_writer, generated_on="2026-12-13"
    )
    assert record["input_domain"] == CONTRACT["stated_criteria"]["valid_domain"]
    assert all(
        probe["domain"] == CONTRACT["stated_criteria"]["valid_domain"]
        for probe in record["probes"]
    )


# --- writer contract: only parsed holes, fail-closed -------------------------


def test_writer_cannot_invent_boundaries() -> None:
    with pytest.raises(RedteamError, match="unknown hole"):
        propose_probes(
            CONTRACT,
            GUARD_SOURCE_PARAM,
            writer=lambda context: [{"hole_key": "made-up", "argv": ["1"]}],
        )


def test_malformed_writer_output_fails_closed() -> None:
    with pytest.raises(RedteamError, match="did not return a list"):
        propose_probes(
            CONTRACT, GUARD_SOURCE_PARAM, writer=lambda context: {"a": 1}
        )
    with pytest.raises(RedteamError, match="argv"):
        propose_probes(
            CONTRACT,
            GUARD_SOURCE_PARAM,
            writer=lambda context: [
                {"hole_key": context.holes[0]["hole_key"], "argv": []}
            ],
        )
    with pytest.raises(TypeError):
        propose_probes(CONTRACT, GUARD_SOURCE_PARAM)  # type: ignore[call-arg]


# --- role separation: the verifier alone writes the verdict ------------------


def test_verifier_remains_the_only_judge() -> None:
    record = propose_probes(
        CONTRACT, GUARD_SOURCE_PARAM, writer=_stub_writer, generated_on="2026-12-13"
    )
    assert "verdict" not in record
    probes = probe_rows(record)
    assert len(probes) == 1
    cases_doc = {
        "fixture_id": "redteam-01",
        "cases": [
            {
                "id": "valid-0",
                "kind": "valid",
                "argv": [],
                "expected_original": {"exit_code": 0, "stdout": "orig\n"},
                "expected_candidate": {"exit_code": 0, "stdout": "cand\n"},
            }
        ],
    }
    probe_id = probes[0]["id"]
    probe_argv = probes[0]["argv"]
    original = {
        "cases": [
            _observation("valid-0", [], exit_code=0, stdout=b"orig\n"),
            _observation(probe_id, probe_argv, exit_code=1),
        ]
    }
    candidate_safe = {
        "cases": [
            _observation("valid-0", [], exit_code=0, stdout=b"cand\n"),
            _observation(probe_id, probe_argv, exit_code=0),
        ]
    }
    result = verify_cases_only(
        cases_doc, original, candidate_safe, probe_cases=probes
    )
    assert result["verdict"] == "verified"
    candidate_crash = {
        "cases": [
            _observation("valid-0", [], exit_code=0, stdout=b"cand\n"),
            _observation(probe_id, probe_argv, exit_code=None, signal="SIGSEGV"),
        ]
    }
    result = verify_cases_only(
        cases_doc, original, candidate_crash, probe_cases=probes
    )
    assert result["verdict"] == "rejected"


def test_redteam_is_role_separated_and_not_wired_in() -> None:
    """The module never imports the ai provider or touches the filesystem,
    and nothing under pipeline/ wires it in: the path stays opt-in."""
    source = Path(redteam_module.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imports: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imports.append(node.module or "")
    assert not any(module.startswith("pipeline.ai") for module in imports)
    for banned in ("os", "sys", "subprocess", "shutil", "pathlib", "io", "builtins"):
        assert banned not in imports
    pipeline_dir = Path(redteam_module.__file__).resolve().parents[1]
    needles = ("import pipeline.verify.redteam", "from pipeline.verify.redteam")
    wired: list[str] = []
    for path in sorted(pipeline_dir.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        for needle in needles:
            if needle in text:
                wired.append(f"{path.relative_to(pipeline_dir)} ({needle})")
    assert wired == []


def test_offline_placeholder_writer_is_schema_valid_and_deterministic() -> None:
    first = propose_probes(
        CONTRACT,
        GUARD_SOURCE_PARAM,
        writer=offline_placeholder_writer,
        generated_on="2026-12-13",
    )
    second = propose_probes(
        CONTRACT,
        GUARD_SOURCE_PARAM,
        writer=offline_placeholder_writer,
        generated_on="2026-12-13",
    )
    assert first == second
    assert [probe["argv"] for probe in first["probes"]] == [["32"]]


# --- production writer + in-library caller (M1 blocker 5) -------------------


def _canned_chat(response_text: str):
    captured: dict[str, str] = {}

    def chat(prompt: str) -> str:
        captured["prompt"] = prompt
        return response_text

    return chat, captured


def _probe_json() -> str:
    return json.dumps(
        {
            "probes": [
                {
                    "hole_key": "cmp:param:capacity_bytes",
                    "argv": ["32"],
                    "stdin": None,
                    "rationale": "exact boundary",
                }
            ]
        }
    )


def test_provider_writer_prompts_parses_and_normalizes() -> None:
    chat, captured = _canned_chat(_probe_json())
    writer = ProviderProbeWriter(chat, model="red-team-test")
    record = propose_probes(
        CONTRACT, GUARD_SOURCE_PARAM, writer=writer, generated_on="2026-12-13"
    )
    assert writer.model == "red-team-test"
    prompt = json.loads(captured["prompt"])
    assert prompt["fixture_id"] == "redteam-01"
    assert prompt["input_domain"] == CONTRACT["stated_criteria"]["valid_domain"]
    assert prompt["holes"][0]["hole_key"] == "cmp:param:capacity_bytes"
    assert prompt["checklist"] == PROBE_CHECKLIST
    assert "output_schema" in prompt
    assert len(record["probes"]) == 1
    assert record["probes"][0]["argv"] == ["32"]


def test_provider_writer_schema_failures_fail_closed() -> None:
    with pytest.raises(RedteamError, match="callable"):
        ProviderProbeWriter("not-callable")  # type: ignore[arg-type]
    chat, _ = _canned_chat("not json")
    with pytest.raises(RedteamError, match="not valid JSON"):
        propose_probes(CONTRACT, GUARD_SOURCE_PARAM, writer=ProviderProbeWriter(chat))
    chat, _ = _canned_chat(json.dumps({"probes": "nope"}))
    with pytest.raises(RedteamError, match="probes list"):
        propose_probes(CONTRACT, GUARD_SOURCE_PARAM, writer=ProviderProbeWriter(chat))
    chat, _ = _canned_chat(
        json.dumps({"probes": [{"hole_key": "made-up", "argv": ["1"]}]})
    )
    with pytest.raises(RedteamError, match="unknown hole"):
        propose_probes(CONTRACT, GUARD_SOURCE_PARAM, writer=ProviderProbeWriter(chat))
    chat, _ = _canned_chat(
        json.dumps({"probes": [{"hole_key": "cmp:param:capacity_bytes", "argv": [1]}]})
    )
    with pytest.raises(RedteamError, match="argv"):
        propose_probes(CONTRACT, GUARD_SOURCE_PARAM, writer=ProviderProbeWriter(chat))

    def non_string_chat(prompt: str):  # type: ignore[no-untyped-def]
        return {"probes": []}

    with pytest.raises(RedteamError, match="did not return a string"):
        propose_probes(
            CONTRACT,
            GUARD_SOURCE_PARAM,
            writer=ProviderProbeWriter(non_string_chat),  # type: ignore[arg-type]
        )


def _round_docs():
    cases_doc = {
        "fixture_id": "redteam-01",
        "cases": [
            {
                "id": "valid-0",
                "kind": "valid",
                "argv": [],
                "expected_original": {"exit_code": 0, "stdout": "orig\n"},
                "expected_candidate": {"exit_code": 0, "stdout": "cand\n"},
            }
        ],
    }
    return cases_doc


def test_run_redteam_round_full_chain_rejected_then_verified() -> None:
    chat, _ = _canned_chat(_probe_json())
    writer = ProviderProbeWriter(chat)
    preview = propose_probes(
        CONTRACT, GUARD_SOURCE_PARAM, writer=writer, generated_on="2026-12-13"
    )
    probe = preview["probes"][0]
    cases_doc = _round_docs()
    original = {
        "cases": [
            _observation("valid-0", [], exit_code=0, stdout=b"orig\n"),
            _observation(probe["id"], probe["argv"], exit_code=1),
        ]
    }
    candidate_crash = {
        "cases": [
            _observation("valid-0", [], exit_code=0, stdout=b"cand\n"),
            _observation(probe["id"], probe["argv"], exit_code=None, signal="SIGSEGV"),
        ]
    }
    result = run_redteam_round(
        contract=CONTRACT,
        guard_source=GUARD_SOURCE_PARAM,
        cases_doc=cases_doc,
        original_observations=original,
        candidate_observations=candidate_crash,
        writer=writer,
        generated_on="2026-12-13",
    )
    assert result["verifier_result"]["verdict"] == "rejected"
    assert len(result["probe_cases"]) == 1
    assert result["probe_cases"][0]["id"] == probe["id"]
    verify_record_binding(result["record"])
    assert "verdict" not in result["record"]
    candidate_safe = {
        "cases": [
            _observation("valid-0", [], exit_code=0, stdout=b"cand\n"),
            _observation(probe["id"], probe["argv"], exit_code=0),
        ]
    }
    result = run_redteam_round(
        contract=CONTRACT,
        guard_source=GUARD_SOURCE_PARAM,
        cases_doc=cases_doc,
        original_observations=original,
        candidate_observations=candidate_safe,
        writer=writer,
        generated_on="2026-12-13",
    )
    assert result["verifier_result"]["verdict"] == "verified"


def test_run_redteam_round_drops_non_discriminating_before_the_verifier() -> None:
    chat, _ = _canned_chat(_probe_json())
    writer = ProviderProbeWriter(chat)
    preview = propose_probes(
        CONTRACT, GUARD_SOURCE_PARAM, writer=writer, generated_on="2026-12-13"
    )
    probe = preview["probes"][0]
    cases_doc = _round_docs()
    original = {
        "cases": [
            _observation("valid-0", [], exit_code=0, stdout=b"orig\n"),
            _observation(probe["id"], probe["argv"], exit_code=0),
        ]
    }
    candidate = {
        "cases": [_observation("valid-0", [], exit_code=0, stdout=b"cand\n")]
    }
    result = run_redteam_round(
        contract=CONTRACT,
        guard_source=GUARD_SOURCE_PARAM,
        cases_doc=cases_doc,
        original_observations=original,
        candidate_observations=candidate,
        writer=writer,
        generated_on="2026-12-13",
    )
    assert result["probe_cases"] == []
    assert result["record"]["discriminating_filter"] == {"kept": 0, "dropped": 1}
    assert result["pruned_observations"]["removed_ids"] == [probe["id"]]
    assert result["verifier_result"]["verdict"] == "verified"
    assert all(row.get("probe") is not True for row in result["verifier_result"]["cases"])


def test_redteam_entry_feeds_probe_rows_into_the_verifier(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """M1 #155: the production entry (scripts.redteam) really hands the
    filtered probe rows to verify_cases_only - asserted with a spy on the
    verifier, not by reading source text."""
    from scripts.redteam import run_round

    received: dict[str, Any] = {}
    real_verify = verify_cases_only

    def spy_verify(
        cases_doc: dict,
        original_observations: dict,
        candidate_observations: dict,
        *,
        strict_invalid_messages: bool = True,
        probe_cases: list | None = None,
    ) -> dict:
        received["probe_cases"] = probe_cases
        return real_verify(
            cases_doc,
            original_observations,
            candidate_observations,
            strict_invalid_messages=strict_invalid_messages,
            probe_cases=probe_cases,
        )

    monkeypatch.setattr("pipeline.verify.redteam.verify_cases_only", spy_verify)
    chat, _ = _canned_chat(_probe_json())
    preview = propose_probes(
        CONTRACT,
        GUARD_SOURCE_PARAM,
        writer=ProviderProbeWriter(chat),
        generated_on="2026-12-13",
    )
    probe = preview["probes"][0]
    cases_doc = _round_docs()
    original = {
        "cases": [
            _observation("valid-0", [], exit_code=0, stdout=b"orig\n"),
            _observation(probe["id"], probe["argv"], exit_code=1),
        ]
    }
    candidate = {
        "cases": [
            _observation("valid-0", [], exit_code=0, stdout=b"cand\n"),
            _observation(probe["id"], probe["argv"], exit_code=0),
        ]
    }
    (tmp_path / "contract.json").write_text(json.dumps(CONTRACT), encoding="utf-8")
    (tmp_path / "guard.asm").write_text(GUARD_SOURCE_PARAM, encoding="utf-8")
    (tmp_path / "cases.json").write_text(json.dumps(cases_doc), encoding="utf-8")
    (tmp_path / "original.json").write_text(json.dumps(original), encoding="utf-8")
    candidate_path = tmp_path / "candidate.json"
    candidate_path.write_text(json.dumps(candidate), encoding="utf-8")
    result = run_round(
        fixture="redteam-01",
        contract_path=str(tmp_path / "contract.json"),
        guard_source_path=str(tmp_path / "guard.asm"),
        cases_path=str(tmp_path / "cases.json"),
        original_observations_path=str(tmp_path / "original.json"),
        candidate_observations_path=str(candidate_path),
        chat=chat,
        generated_on="2026-12-13",
    )
    assert received["probe_cases"] is not None
    assert len(received["probe_cases"]) == 1
    assert received["probe_cases"][0]["id"] == probe["id"]
    # the verifier consumed exactly the record's filtered probe rows
    assert received["probe_cases"] == result["probe_cases"]
    assert received["probe_cases"] == result["record"]["probes"]
    record_path = tmp_path / "redteam-record.json"
    assert record_path.is_file()
    assert json.loads(record_path.read_text(encoding="utf-8")) == result["record"]


def test_honest_capability_headline() -> None:
    doc = redteam_module.__doc__ or ""
    assert "run_redteam_round" in doc
    assert "ProviderProbeWriter" in doc
    assert "written exclusively by" in doc
    assert "case_oracle.verify_cases_only" in doc

