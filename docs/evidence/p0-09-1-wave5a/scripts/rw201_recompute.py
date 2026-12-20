# ruff: noqa -- archived evidence script; formatting preserved from local Wave 5A harness
#!/usr/bin/env python3
"""Wave 5 R-W2-01 recompute + integrity checker.

Reads raw round directories (apply-events.jsonl) and results JSON; never invents counts.
Exit code 0 if evidence integrity passes, 2 if INCOMPLETE_EVIDENCE.
"""
from __future__ import annotations
import argparse, json, sys, hashlib
from pathlib import Path
from collections import defaultdict

REQUIRED_FOR_ATTEMPT = ("invoke_started", "result_returned")

def load_events(path: Path):
    events = []
    problems = []
    if not path.exists():
        return events, ["missing_event_file"]
    raw_lines = path.read_text(encoding="utf-8").splitlines()
    for i, line in enumerate(raw_lines, start=1):
        if not line.strip():
            continue
        try:
            ev = json.loads(line)
        except Exception as exc:
            problems.append(f"truncated_or_malformed_line:{i}:{type(exc).__name__}")
            continue
        if not isinstance(ev, dict):
            problems.append(f"event_not_object:{i}")
            continue
        if isinstance(ev.get("event"), dict):
            nested = ev.get("event") or {}
            ev = dict(ev); ev["event"] = nested.get("event"); ev["details"] = nested
        events.append(ev)
    return events, problems

def check_events(events, results, expect_full_schema=True, expected_n=None):
    problems = []
    by_attempt = defaultdict(list)
    seen_event_ids = set()
    seen_events = set()
    for ev in events:
        eid = ev.get("event_id")
        aid = ev.get("attempt_id")
        evname = ev.get("event")
        if not aid:
            problems.append("missing_attempt_id")
            continue
        if not isinstance(evname, str) or not evname:
            problems.append("missing_event_name")
            continue
        if expect_full_schema and not eid:
            problems.append(f"missing_event_id:{aid}")
        if eid:
            if eid in seen_event_ids:
                problems.append(f"duplicate_event_id:{eid}")
            seen_event_ids.add(eid)
        seen_events.add(evname)
        by_attempt[aid].append(ev)
    # per-attempt sequence checks
    for aid, evs in by_attempt.items():
        times = [e.get("time_ns") for e in evs if isinstance(e.get("time_ns"), int)]
        if len(times) != len(evs):
            problems.append(f"missing_or_nonint_timestamp:{aid}")
        if any(b < a for a, b in zip(times, times[1:])):
            problems.append(f"time_reversal:{aid}")
        names = [e.get("event") for e in evs]
        if expect_full_schema:
            for req in REQUIRED_FOR_ATTEMPT:
                if req not in names:
                    problems.append(f"missing_event:{req}:{aid}")
            if names.count("apply_enter") != names.count("apply_exit") + names.count("apply_error"):
                problems.append(f"unbalanced_apply_events:{aid}")
            if "result_returned" in names and names[-1] != "result_returned":
                problems.append(f"result_returned_not_last:{aid}")
    # counts vs results JSON (if provided)
    if results is not None:
        declared_calls = 0
        declared_enters = 0
        for g in results.get("groups", []):
            for rd in g.get("rounds", []):
                declared_calls += len(rd.get("returncodes", []))
                declared_enters += int(rd.get("apply_enter_count", 0))
        if expect_full_schema:
            if len(by_attempt) != declared_calls:
                problems.append(f"attempt_count_mismatch:observed={len(by_attempt)}:declared={declared_calls}")
            obs_enters = sum(1 for e in events if e.get("event") == "apply_enter")
            if obs_enters != declared_enters:
                problems.append(f"apply_enter_count_mismatch:observed={obs_enters}:declared={declared_enters}")
        if expected_n is not None:
            for aid, evs in by_attempt.items():
                if "apply_enter" not in {e.get("event") for e in evs}:
                    problems.append(f"missing_apply_in_round:{aid}")
    return sorted(set(problems))

def recompute_round(rd_dir: Path, n: int):
    events, problems = load_events(rd_dir / "apply-events.jsonl")
    by_round_attempts = defaultdict(list)
    for ev in events:
        by_round_attempts[ev.get("round_id", "unknown")].append(ev)
    enters = [e for e in events if e.get("event") == "apply_enter"]
    exits = [e for e in events if e.get("event") == "apply_exit"]
    errors = [e for e in events if e.get("event") == "apply_error"]
    results = [e for e in events if e.get("event") == "result_returned"]
    return {
        "round_id": rd_dir.name,
        "n": n,
        "events": len(events),
        "attempts": len({e.get("attempt_id") for e in events if e.get("attempt_id")}),
        "apply_enter": len(enters),
        "apply_exit": len(exits),
        "apply_error": len(errors),
        "result_returned": len(results),
        "event_names": sorted({e.get("event") for e in events}),
        "problems": problems,
    }

def overlap_stats(events):
    # compute per-round maximum concurrent apply intervals and attempt count with overlap
    intervals = defaultdict(list)
    for ev in events:
        if ev.get("event") == "apply_enter":
            intervals[(ev.get("round_id"), ev.get("attempt_id"))].append([ev.get("time_ns"), None])
        elif ev.get("event") == "apply_exit":
            for item in intervals.get((ev.get("round_id"), ev.get("attempt_id")), []):
                if item[1] is None:
                    item[1] = ev.get("time_ns"); break
    by_round = defaultdict(list)
    for (rid, aid), spans in intervals.items():
        for s in spans:
            by_round[rid].append((s[0], s[1] if s[1] is not None else s[0]))
    out = {}
    for rid, spans in by_round.items():
        points = []
        for s, e in spans:
            points.append((s, 1)); points.append((e, -1))
        points.sort()
        cur = mx = 0
        for _, d in points:
            cur += d; mx = max(mx, cur)
        overlapped = set()
        for i in range(len(spans)):
            for j in range(i + 1, len(spans)):
                if spans[i][0] < spans[j][1] and spans[j][0] < spans[i][1]:
                    overlapped.add(i); overlapped.add(j)
        out[rid] = {"max_concurrent_apply": mx, "overlap_attempt_count": len(overlapped)}
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True, help="directory containing rw201_results.json + rw201_logs")
    ap.add_argument("--out", required=True)
    ap.add_argument("--legacy-schema", action="store_true", help="Wave 3/4 legacy event schema (no event_id/invoke/result events)")
    args = ap.parse_args()
    root = Path(args.root); out = Path(args.out)
    res_path = root / "rw201_results.json"
    data = json.loads(res_path.read_text()) if res_path.exists() else None
    all_events = []
    round_rows = []
    for g in (data or {}).get("groups", []):
        for rd in g.get("rounds", []):
            p = Path(rd.get("apply_event_log", ""))
            if not p.exists():
                p = root / "rw201_logs" / Path(str(rd.get("apply_event_log", ""))).parent.name / "apply-events.jsonl"
            evs, _ = load_events(p) if p.exists() else ([], ["missing_event_file"])
            all_events.extend(evs)
            rd_dir = p.parent if p.exists() else root / "missing"
            row = recompute_round(rd_dir, g.get("n"))
            row["declared_returncodes"] = rd.get("returncodes")
            row["declared_apply_enter"] = rd.get("apply_enter_count")
            row["declared_apply_exit"] = rd.get("apply_exit_count")
            row["declared_apply_error"] = rd.get("apply_error_count")
            round_rows.append(row)
    # control
    control_path = root / "rw201_logs" / "control_missing_task" / "apply-events.jsonl"
    control_events, control_problems = load_events(control_path)
    control_summary = {
        "events": len(control_events),
        "apply_enter": sum(1 for e in control_events if e.get("event") == "apply_enter"),
        "apply_exit": sum(1 for e in control_events if e.get("event") == "apply_exit"),
        "result_returned": [e.get("details", {}).get("exit_code") for e in control_events if e.get("event") == "result_returned"],
        "problems": control_problems,
    }
    problems = []
    for row in round_rows:
        for p in row["problems"]:
            problems.append(f"{row['round_id']}:{p}")
        if row["apply_enter"] != row["declared_apply_enter"] or row["apply_exit"] != row["declared_apply_exit"] or row["apply_error"] != row["declared_apply_error"]:
            problems.append(f"{row['round_id']}:count_mismatch_vs_summary")
        if row["apply_enter"] != row["n"] or row["apply_exit"] != row["n"]:
            problems.append(f"{row['round_id']}:apply_count_not_n")
    if not args.legacy_schema and data is not None:
        problems.extend(check_events(all_events, data, expect_full_schema=True))
    elif data is not None:
        # legacy checks: count consistency and attempt_id presence/time sanity; event_id/sequence not available
        by_attempt = defaultdict(list)
        for ev in all_events:
            if not ev.get("attempt_id"): problems.append("missing_attempt_id"); continue
            by_attempt[ev.get("attempt_id")].append(ev)
        for aid, evs in by_attempt.items():
            times = [e.get("time_ns") for e in evs if isinstance(e.get("time_ns"), int)]
            if len(times) != len(evs): problems.append(f"missing_or_nonint_timestamp:{aid}")
            if any(b < a for a, b in zip(times, times[1:])): problems.append(f"time_reversal:{aid}")
        declared_calls = sum(len(rd.get("returncodes", [])) for g in data.get("groups", []) for rd in g.get("rounds", []))
        if len(by_attempt) != declared_calls: problems.append(f"attempt_count_mismatch:observed={len(by_attempt)}:declared={declared_calls}")
        obs_enters = sum(1 for e in all_events if e.get("event") == "apply_enter")
        declared_enters = sum(int(rd.get("apply_enter_count", 0)) for g in data.get("groups", []) for rd in g.get("rounds", []))
        if obs_enters != declared_enters: problems.append(f"apply_enter_count_mismatch:observed={obs_enters}:declared={declared_enters}")
    overlaps = overlap_stats(all_events)
    summary = {
        "evidence_root": str(root),
        "results_sha256": hashlib.sha256(res_path.read_bytes()).hexdigest() if res_path.exists() else None,
        "event_schema": "legacy-wave4" if args.legacy_schema else "rw201-event-v1",
        "status": "INCOMPLETE_EVIDENCE" if problems else "OK",
        "problems": sorted(set(problems)),
        "rounds": len(round_rows),
        "process_calls": sum(len(r.get("declared_returncodes") or []) for r in round_rows),
        "unique_attempt_ids": len({e.get("attempt_id") for e in all_events if e.get("attempt_id")}),
        "unique_event_ids": len({e.get("event_id") for e in all_events if e.get("event_id")}) if not args.legacy_schema else None,
        "apply_enter_total": sum(1 for e in all_events if e.get("event") == "apply_enter"),
        "apply_exit_total": sum(1 for e in all_events if e.get("event") == "apply_exit"),
        "apply_error_total": sum(1 for e in all_events if e.get("event") == "apply_error"),
        "result_returned_total": sum(1 for e in all_events if e.get("event") == "result_returned") if not args.legacy_schema else None,
        "duplicate_apply_round_count": sum(1 for r in round_rows if r["apply_enter"] > 1),
        "concurrent_overlap": overlaps,
        "rounds_with_overlap": sum(1 for v in overlaps.values() if v["overlap_attempt_count"] > 0),
        "max_concurrent_apply_any_round": max((v["max_concurrent_apply"] for v in overlaps.values()), default=0),
        "control": control_summary,
        "rounds_detail": round_rows,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({k: summary[k] for k in ("status", "problems", "rounds", "process_calls", "unique_attempt_ids", "apply_enter_total", "apply_exit_total", "duplicate_apply_round_count", "rounds_with_overlap", "max_concurrent_apply_any_round", "control")}, ensure_ascii=False, indent=2))
    sys.exit(0 if not problems else 2)

if __name__ == "__main__":
    main()
