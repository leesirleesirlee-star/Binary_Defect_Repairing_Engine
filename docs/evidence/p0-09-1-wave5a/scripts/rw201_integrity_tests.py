# ruff: noqa -- archived evidence script; formatting preserved from local Wave 5A harness
#!/usr/bin/env python3
"""Negative integrity tests for R-W2-01 evidence. Each corruption must be flagged INCOMPLETE, never PASS."""
import copy, importlib.util, json, sys, tempfile
from pathlib import Path

BASE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("rw201_recompute", BASE / "rw201_recompute.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)

def ev(aid, seq, name, t, **details):
    return {"event_id": f"{aid}:{seq:04d}", "attempt_id": aid, "round_id": "n2_r0", "n": 2, "pid": 1, "time_ns": t, "event_schema_version": "rw201-event-v1", "event": name, "details": details}

def baseline():
    events = []
    for idx, aid in enumerate(("n2_r0_a0", "n2_r0_a1")):
        t = 100000 + idx * 10
        events += [
            ev(aid, 1, "invoke_started", t),
            ev(aid, 2, "approval_load_started", t + 1),
            ev(aid, 3, "approval_load_returned", t + 2, result_present=True),
            ev(aid, 4, "approval_validation_started", t + 3),
            ev(aid, 5, "approval_validation_returned", t + 4, valid=True, errors=[]),
            ev(aid, 6, "apply_enter", t + 5, job_id="job"),
            ev(aid, 7, "apply_exit", t + 6, status="applied"),
            ev(aid, 8, "result_returned", t + 7, exit_code=0),
        ]
    results = {"groups": [{"n": 2, "rounds": [{"returncodes": [0, 0], "apply_enter_count": 2, "apply_exit_count": 2, "apply_error_count": 0}]}]}
    return events, results

def run_case(name, mutate):
    events, results = baseline()
    payload = mutate(events, results)
    if isinstance(payload, str):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "apply-events.jsonl"; p.write_text(payload, encoding="utf-8")
            _, probs = mod.load_events(p)
        return name, probs, bool(probs)
    evs, res = payload if isinstance(payload, tuple) else (events, results)
    probs = mod.check_events(evs, res, expect_full_schema=True)
    return name, probs, bool(probs)

def mutate_missing(events, results):
    return [e for e in events if not (e["attempt_id"] == "n2_r0_a1" and e["event"] == "apply_exit")], results
def mutate_duplicate(events, results):
    return events + [copy.deepcopy(events[0])], results
def mutate_reversal(events, results):
    e = copy.deepcopy(events); a1 = [x for x in e if x["attempt_id"] == "n2_r0_a1"]
    a1[0]["time_ns"], a1[-1]["time_ns"] = a1[-1]["time_ns"], a1[0]["time_ns"]
    return e, results
def mutate_missing_aid(events, results):
    e = copy.deepcopy(events); e[0]["attempt_id"] = ""
    return e, results
def mutate_count(events, results):
    r = copy.deepcopy(results); r["groups"][0]["rounds"][0]["returncodes"] = [0, 0, 0]
    return events, r
def mutate_truncated(events, results):
    lines = [json.dumps(e, sort_keys=True) for e in events]
    return "\n".join(lines) + '\n{"event": "apply_enter", "time_ns":'

cases = [("missing_event", mutate_missing), ("duplicate_event_id", mutate_duplicate), ("time_reversal", mutate_reversal),
         ("missing_attempt_id", mutate_missing_aid), ("count_mismatch", mutate_count), ("truncated_log", mutate_truncated)]
out = []
all_detected = True
for name, fn in cases:
    n, probs, ok = run_case(name, fn)
    all_detected = all_detected and ok
    out.append({"case": n, "detected": ok, "problems": probs[:6]})
# valid baseline must have no problems
_ev, _res = baseline(); _bp = mod.check_events(_ev, _res, expect_full_schema=True); baseline_clean = (_bp == [])
out.append({"case": "valid_baseline_must_be_clean", "detected": baseline_clean, "problems": []})
print(json.dumps({"all_negative_detected": all_detected, "baseline_clean": baseline_clean, "cases": out}, indent=2, ensure_ascii=False))
(BASE / "rw201_integrity_tests_results.json").write_text(json.dumps({"all_negative_detected": all_detected, "baseline_clean": baseline_clean, "cases": out}, indent=2, ensure_ascii=False) + "\n")
sys.exit(0 if all_detected and baseline_clean else 1)
