"""ROUND47 W1 Memory Lifecycle Contract v1.2 — consistency checker (AUXILIARY GATE)

Title: ROUND47 W1 Memory Lifecycle Contract v1.2 — consistency checker (CONTRACT CONSISTENCY CHECK ONLY)
Version/Date SGT+UTC: v1.2 / 2027-01-01 01:50 SGT (2026-12-31 17:50 UTC)
Source main/PR heads: main a902564e6c3d5536437787cb512ba89debed6eac; #503 e0906f538e448c3d606a807c734f196f089e4bb7 base current 0 reviews; #484 remote bef0658a2fd223b93d1aa3c98e73472c37a299ec old review 6574610177, local c87c60978c43d933aaebb7c9d65207906dd181d9 not pushed, decision 8256757738 pending; #495 merged 02df92bc7d57aa9b7381dca0524c213ee2532986 R1-R6 open; #501 BLOCKED_ON_484; #510/#485/#493 old REQUEST_CHANGES; #511/#488/#494 locked; D-03 EXPIRED archived; no Owner/M4 written approval.
Evidence SHA-256: ROUND46_MEMORY_LIFECYCLE_CONTRACT.md 69604b8ade11967e6e4fc7a181411f4bfe16aeee72bcc3448600004e26651cc8; memory_lifecycle_contract_v1.json a2f38211037be51eca63fc8d79d8de66ebaf0e7b26b82121a61a8b523b7a7744; contract_model_selftest.py aa5b36dfc896a8e6b2904e5c0c5744a6c12b7b110ad9cee80631c8d9e44f8a64; ROUND46_R1_R6_ENTRY_REVIEW.md 7a1ce66328e208d53e5c85b7de669042fe9ba590e433a1032be48e8c77abeab0; ROUND46_CLOSEOUT.md d3255035cd53e6e50dc080779c7226af85015072dc588a69ed10b31662891a23; ROUND45_MEMORY_R1_R6_FIX_SPECS.md e719d78018ba08e31da2ab6ea8dba0242a3dac4a795bce00baab53fd7f0bae8e.
Responsible M2: document/model consistency checker only; no repo code/tests/PR/GitHub writes; no D-03 reliance; no Owner/M4 authorization.
Status: CONTRACT CONSISTENCY CHECK ONLY — AUXILIARY GATE, NOT a scored check, NOT production validation, NOT a fix, NOT M1 acceptance.
Blocker: M1/Owner decisions on v1.2 candidate; D-03 EXPIRED; no Owner/M4 written approval.
Next: run after selftest; any mismatch fails this auxiliary gate; does not modify files; not production validation.

CONTRACT CONSISTENCY CHECK ONLY — NOT production validation, NOT a fix, NOT M1 acceptance.
Pure stdlib; reads ROUND47_MEMORY_LIFECYCLE_CONTRACT.md, memory_lifecycle_contract_v1_2.json,
and contract_model_selftest_v1_2.py from its own directory. This is an AUXILIARY GATE,
NOT a scored check and NOT part of the 67 scored selftest checks.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

LABEL = "CONTRACT CONSISTENCY CHECK ONLY — AUXILIARY GATE (NOT a scored check; NOT production validation, NOT a fix, NOT M1 acceptance)"
BASE = Path(__file__).resolve().parent
MD_PATH = BASE / "ROUND47_MEMORY_LIFECYCLE_CONTRACT.md"
JSON_PATH = BASE / "memory_lifecycle_contract_v1_2.json"
SELFTEST_PATH = BASE / "contract_model_selftest_v1_2.py"


def _split_csv(value: str) -> list[str]:
    return [x.strip() for x in value.split(",") if x.strip()]


def _region(md: str, start: str, end: str) -> str:
    i = md.find(start)
    j = md.find(end)
    if i == -1 or j == -1 or j <= i:
        raise AssertionError(f"missing digest markers {start}..{end}")
    return md[i + len(start):j]


def _header(md: str, label: str) -> str:
    m = re.search(r"^- \*\*" + re.escape(label) + r":\*\* (.*)$", md, re.M)
    if not m:
        raise AssertionError(f"missing header field {label}")
    return m.group(1).strip()


def main() -> int:
    print(LABEL)
    failures: list[str] = []
    def check(cond: bool, msg: str) -> None:
        if not cond:
            failures.append(msg)
    md = MD_PATH.read_text(encoding="utf-8")
    d = json.loads(JSON_PATH.read_text(encoding="utf-8"))
    selftest_src = SELFTEST_PATH.read_text(encoding="utf-8")
    clauses = {e["clause"] for e in d["common_definitions"].values()}
    # headers
    first_line = md.splitlines()[0].lstrip("# ").strip()
    check(first_line == d["title"], f"title mismatch: {first_line!r} != {d['title']!r}")
    check(_header(md, "Version/Date SGT+UTC") == d["version_date_sgt_utc"], "version/date header mismatch")
    check(_header(md, "Source main/PR heads") == d["source_main_pr_heads"], "source main/PR heads mismatch")
    ev_line = _header(md, "Evidence SHA-256")
    for key, sha in d["evidence_sha256"].items():
        check(sha in ev_line, f"evidence hash missing for {key}")
    check(_header(md, "Responsible M2") == d["responsible_m2"], "responsible M2 mismatch")
    check(_header(md, "Status") == d["status"], "status header mismatch")
    check(_header(md, "Blocker") == d["blocker"], "blocker header mismatch")
    check(_header(md, "Next") == d["next"], "next header mismatch")
    # clauses digest
    clause_lines = [line[2:].split(" — ")[0] for line in _region(md, "<!-- CLAUSE_DIGEST_START -->", "<!-- CLAUSE_DIGEST_END -->").strip().splitlines() if line.startswith("- ")]
    check(set(clause_lines) == clauses, f"clause digest mismatch: md={sorted(set(clause_lines))} json={sorted(clauses)}")
    check(len(clause_lines) == len(clauses) == 16, f"clause count mismatch {len(clause_lines)}/{len(clauses)}")
    # invariant digest
    inv_md: dict[str, dict[str, list[str]]] = {}
    for line in _region(md, "<!-- INVARIANT_DIGEST_START -->", "<!-- INVARIANT_DIGEST_END -->").strip().splitlines():
        if not line.startswith("- "):
            continue
        parts = [p.strip() for p in line[2:].split("|")]
        iid = parts[0]
        fields = {}
        for p in parts[1:]:
            k, v = p.split("=", 1)
            fields[k.strip()] = _split_csv(v)
        inv_md[iid] = fields
    inv_json = {inv["id"]: inv for inv in d["invariants"]}
    check(set(inv_md) == set(inv_json), f"invariant IDs mismatch: {sorted(set(inv_md) ^ set(inv_json))}")
    for iid, inv in inv_json.items():
        fields = inv_md.get(iid, {})
        check(set(fields.get("clauses", [])) == set(inv["clause"]), f"{iid} clauses mismatch")
        check(set(fields.get("positive", [])) == set(inv["positive_test_ids"]), f"{iid} positive tests mismatch")
        check(set(fields.get("negative", [])) == set(inv["negative_test_ids"]), f"{iid} negative tests mismatch")
        check(set(fields.get("concurrency", [])) == set(inv.get("concurrency_test_ids", [])), f"{iid} concurrency tests mismatch")
        check(bool(inv["positive_test_ids"]) and bool(inv["negative_test_ids"]), f"{iid} lacks positive or negative test")
    # tests digest
    def parse_test_digest(start: str, end: str) -> dict[str, set[str]]:
        out = {}
        for line in _region(md, start, end).strip().splitlines():
            if not line.startswith("- "):
                continue
            tid, rest = line[2:].split(" | clauses=", 1)
            out[tid] = set(_split_csv(rest))
        return out
    groups = {"positive": ("<!-- POS_DIGEST_START -->", "<!-- POS_DIGEST_END -->"), "negative": ("<!-- NEG_DIGEST_START -->", "<!-- NEG_DIGEST_END -->"), "concurrency": ("<!-- CONC_DIGEST_START -->", "<!-- CONC_DIGEST_END -->")}
    test_md: dict[str, set[str]] = {}
    for group, (s, e) in groups.items():
        parsed = parse_test_digest(s, e)
        check(len(parsed) == len(d["test_matrix"][group]), f"{group} count mismatch md={len(parsed)} json={len(d['test_matrix'][group])}")
        for t in d["test_matrix"][group]:
            check(t["id"] in parsed, f"test {t['id']} missing in MD digest")
            check(parsed.get(t["id"], set()) == set(t["clause"]), f"test {t['id']} clauses mismatch")
        test_md.update(parsed)
    all_test_ids = {t["id"] for g in ("positive","negative","concurrency") for t in d["test_matrix"][g]}
    check(set(test_md) == all_test_ids, "test ID set mismatch MD vs JSON")
    check(len(all_test_ids) == 51, f"test count {len(all_test_ids)} != 51")
    # invariants reference existing tests and both polarities
    pos_ids = {t["id"] for t in d["test_matrix"]["positive"]}
    neg_ids = {t["id"] for t in d["test_matrix"]["negative"]}
    for inv in d["invariants"]:
        check(set(inv["positive_test_ids"]) <= pos_ids, f"{inv['id']} positive test IDs invalid")
        check(set(inv["negative_test_ids"]) <= neg_ids, f"{inv['id']} negative test IDs invalid")
        check(set(inv.get("concurrency_test_ids", [])) <= all_test_ids, f"{inv['id']} concurrency test IDs invalid")
    # risk digest
    risk_md: dict[str, dict[str, list[str]]] = {}
    for line in _region(md, "<!-- RISK_DIGEST_START -->", "<!-- RISK_DIGEST_END -->").strip().splitlines():
        if not line.startswith("- "):
            continue
        parts = [p.strip() for p in line[2:].split("|")]
        rid = parts[0]
        fields = {}
        for p in parts[1:]:
            k, v = p.split("=", 1)
            fields[k.strip()] = _split_csv(v)
        risk_md[rid] = fields
    check(set(risk_md) == set(d["risk_mapping"]), "R1-R6 ID mismatch")
    for rid, risk in d["risk_mapping"].items():
        fields = risk_md.get(rid, {})
        check(set(fields.get("clauses", [])) == set(risk["clauses"]), f"{rid} clauses mismatch")
        check(set(fields.get("invariants", [])) == set(risk["invariants"]), f"{rid} invariants mismatch")
        check(set(fields.get("error_codes", [])) == set(risk["error_codes"]), f"{rid} error codes mismatch")
        check(set(fields.get("tests", [])) == set(risk["test_ids"]), f"{rid} tests mismatch")
        check(set(risk["clauses"]) <= clauses, f"{rid} clause not defined")
        check(set(risk["test_ids"]) <= all_test_ids, f"{rid} test not defined")
        check(set(risk["error_codes"]) <= set(d["error_registry"]["codes"]), f"{rid} error code not in registry")
    # registry digest
    reg = d["error_registry"]
    rtext = _region(md, "<!-- REGISTRY_DIGEST_START -->", "<!-- REGISTRY_DIGEST_END -->")
    reg_codes: dict[str, dict[str, Any]] = {}
    legacy_md: dict[str, str] = {}
    counts_md: dict[str, str] = {}
    for line in rtext.strip().splitlines():
        if not line.startswith("- "):
            continue
        body = line[2:]
        if "=" in body and " | " not in body:
            k, v = body.split("=", 1)
            counts_md[k.strip()] = v.strip()
        elif body.startswith("legacy: "):
            leg, tgt = body[len("legacy: "):].split(" -> ", 1)
            legacy_md[leg.strip()] = tgt.strip()
        else:
            parts = [p.strip() for p in body.split("|")]
            code = parts[0]
            entry = {}
            for p in parts[1:]:
                k, v = p.split("=", 1)
                entry[k.strip()] = v.strip()
            reg_codes[code] = entry
    check(int(counts_md.get("count", "-1")) == reg["code_count"] == len(reg["codes"]) == len(reg_codes), "registry count mismatch")
    check(int(counts_md.get("legacy_mappings", "-1")) == len(d["historical_error_mapping"]) == len(legacy_md), "legacy mapping count mismatch")
    check(int(counts_md.get("reserved_count", "-1")) == len(reg["reserved_codes"]), "reserved count mismatch")
    check(counts_md.get("unclassified_count") == "0", "unclassified_count must be 0")
    check(legacy_md == d["historical_error_mapping"], "legacy->contract mapping mismatch MD vs JSON")
    check(set(reg_codes) == set(reg["codes"]), f"registry code set mismatch: {sorted(set(reg_codes) ^ set(reg['codes']))[:10]}")
    reserved = set(reg["reserved_codes"])
    for code, entry in reg["codes"].items():
        md_entry = reg_codes.get(code, {})
        check(md_entry.get("stage") == entry["stage"], f"{code} stage mismatch")
        check(md_entry.get("reason_code") == entry["reason_code"] == code, f"{code} reason_code mismatch")
        check(md_entry.get("reason_family") == entry["reason_family"] == entry["stage"], f"{code} reason_family mismatch")
        check(md_entry.get("stability") == entry["stability"] == "stable_v1_2", f"{code} stability mismatch")
        check(md_entry.get("reserved") == ("true" if entry["defined_only_reserved"] else "false"), f"{code} reserved flag mismatch")
        check((code in reserved) == entry["defined_only_reserved"], f"{code} reserved list/flag mismatch")
        check(entry["stage"] in d["failure_stages"], f"{code} invalid stage")
        check(bool(entry["meaning"]), f"{code} missing meaning")
        if entry["defined_only_reserved"]:
            check(bool(reg["reserved_reasons"].get(code)), f"{code} reserved without reason")
    for legacy, target in d["historical_error_mapping"].items():
        check(target in reg["codes"], f"legacy {legacy} target {target} missing")
        check(isinstance(target, str), f"legacy {legacy} maps to multiple/conflicting targets")
    # defined-but-never-triggered detection
    static_codes = set(re.findall(r'ModelError\("([a-z_][a-z0-9_]*)"', selftest_src))
    expected_codes = {c for codes in d["test_expected_error_codes"].values() for c in codes}
    triggered = static_codes | expected_codes
    untriggered = set(reg["codes"]) - triggered
    check(untriggered == reserved, f"untriggered set differs from reserved: untriggered={sorted(untriggered)} reserved={sorted(reserved)}")
    check(not (untriggered - reserved), "unclassified defined-but-never-triggered codes present")
    check(static_codes <= set(reg["codes"]), "selftest ModelError literal missing from registry")
    check(expected_codes <= set(reg["codes"]), "test_expected_error_codes missing from registry")
    # changes digest
    change_md: dict[str, str] = {}
    for line in _region(md, "<!-- CHANGE_DIGEST_START -->", "<!-- CHANGE_DIGEST_END -->").strip().splitlines():
        if line.startswith("- ") and ": " in line:
            cid, title = line[2:].split(": ", 1)
            change_md[cid.strip()] = title.strip()
    change_json = {c["id"]: c["title"] for c in d["changes_from_v1_1"]}
    check(change_md == change_json, f"v1.2 changes mismatch: md={change_md} json={change_json}")
    check(set(change_md) == {f"C{i}" for i in range(1, 8)}, "v1.2 changes C1-C7 incomplete")
    # counts digest
    ctext = _region(md, "<!-- COUNT_DIGEST_START -->", "<!-- COUNT_DIGEST_END -->")
    counts = {}
    for line in ctext.strip().splitlines():
        if line.startswith("- ") and "=" in line:
            k, v = line[2:].split("=", 1)
            counts[k.strip()] = v.strip()
    check(int(counts.get("scored_checks", "-1")) == d["selftest"]["scored_checks"] == 67, "scored_checks mismatch")
    check(int(counts.get("model_tests", "-1")) == d["selftest"]["model_test_count"] == 51, "model_tests mismatch")
    check(int(counts.get("invariants", "-1")) == d["selftest"]["invariant_count"] == 16, "invariants mismatch")
    check(int(counts.get("positive", "-1")) == d["selftest"]["positive_count"] == 17, "positive count mismatch")
    check(int(counts.get("negative", "-1")) == d["selftest"]["negative_count"] == 26, "negative count mismatch")
    check(int(counts.get("concurrency", "-1")) == d["selftest"]["concurrency_count"] == 8, "concurrency count mismatch")
    check(counts.get("registry_gate") == "auxiliary_not_scored", "registry gate must be auxiliary_not_scored")
    check(counts.get("consistency_check") == "auxiliary_not_scored", "consistency check must be auxiliary_not_scored")
    check(d["selftest"]["scored_checks"] == d["selftest"]["model_test_count"] + d["selftest"]["invariant_count"], "scored checks formula mismatch")
    check(d["selftest"]["production_validation"] is False and d["selftest"]["acceptance"] is False, "selftest nonclaims")
    check(d["consistency_check"]["auxiliary_gate"] is True and d["consistency_check"]["scored_check"] is False, "consistency auxiliary flags")
    check("AUXILIARY" in md.upper() and "NOT production validation" in md, "MD auxiliary/nonclaim labels missing")
    check(d["authority"]["m1_accepted"] is False and d["authority"]["implemented"] is False and d["authority"]["candidate_only"] is True, "authority flags mismatch")
    if failures:
        print(f"CONSISTENCY FAILURES ({len(failures)}):")
        for f in failures:
            print(f"- {f}")
        print("RESULT: CONTRACT CONSISTENCY CHECK ONLY — FAIL (AUXILIARY GATE; NOT a scored check; NOT production validation)")
        return 1
    print(f"Checked: headers/evidence; clauses={len(clauses)}; invariants={len(inv_json)} (each has positive+negative tests); tests={len(all_test_ids)} (17/26/8); registry={len(reg['codes'])} (unique, stage/reason/stability/legacy/reserved); untriggered={len(untriggered)} all reserved; R1-R6 mapping; v1.2 changes C1-C7; counts 67=51+16; auxiliary labels.")
    print("RESULT: CONTRACT CONSISTENCY CHECK ONLY — PASS (AUXILIARY GATE, NOT a scored check, NOT production validation, NOT a fix, NOT M1 acceptance)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
