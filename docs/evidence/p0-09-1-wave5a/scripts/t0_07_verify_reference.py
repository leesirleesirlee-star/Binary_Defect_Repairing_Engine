# ruff: noqa -- archived evidence script; formatting preserved from local Wave 5A harness
#!/usr/bin/env python3
"""Parameterized read-only T0-07 reference verifier (no hard-coded user paths; no file mutation)."""
from __future__ import annotations
import argparse, hashlib, json, sys, warnings
from pathlib import Path
warnings.filterwarnings("ignore")
try:
    import fitz
except Exception as exc:
    fitz = None

def sha(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def pdf_info(p: Path):
    if fitz is None:
        return {"error": "fitz_unavailable"}
    d = fitz.open(str(p))
    rows = []
    for i in range(d.page_count):
        lines = [ln.strip() for ln in d[i].get_text().splitlines() if "双人执行任务台账" in ln and "V3.0" in ln]
        rows.append({"page": i + 1, "has_v301": any("V3.0.1" in x for x in lines), "has_v302": any("V3.0.2" in x for x in lines)})
    out = {"pages": d.page_count, "toc_entries": len(d.get_toc()),
           "pages_with_v301": [r["page"] for r in rows if r["has_v301"]],
           "pages_with_v302": [r["page"] for r in rows if r["has_v302"]]}
    d.close()
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source-dir", required=True, help="directory containing the five V3.0.2 originals + referenced physical files")
    ap.add_argument("--candidate-dir", required=True, help="directory containing FIX_CANDIDATE PDF and provenance")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    src = Path(args.source_dir).resolve(); cand = Path(args.candidate_dir).resolve()
    expected = {
        "BDRE项目总体建设说明书_V3.0.2_2026-12-19.pdf": "bcb0197ae9352d0a44bb216e61801c12bd3f8d874119ee721def27e11208258c",
        "BDRE项目总体建设说明书_V3.0.2_2026-12-19_source.md": "247c9329aaedb81887aedf20fb33c2a4a39dde88ff81aaf065c74eb30d916c6f",
        "BDRE_V3.0.2_双人执行任务台账_2026-12-19.pdf": "c9464ac4da29aefb68c288f3bf573c2ca86cb26f611893f5889b0aafaaee3ed8",
        "BDRE_V3.0.2_双人执行任务台账_2026-12-19_source.md": "5908c33933007b5a7afc2cf63447a258053e2b765728664c857f67e6f5063651",
        "BDRE项目总体建设说明书_V3.0.2_2026-12-19_provenance.json": "73cecb5949ae9a52dd978c4385f615261e6ab4c44392d60670bcc41c4944fd42",
    }
    res = {"source_dir": str(src), "candidate_dir": str(cand), "note": "local read-only check; not independent acceptance", "originals": {}, "provenance": {}, "candidate": {}}
    for name, exp in expected.items():
        p = src / name
        row = {"present": p.exists(), "sha_match": False, "bytes": p.stat().st_size if p.exists() else None}
        if p.exists():
            got = sha(p); row.update({"sha256": got, "sha_match": got == exp})
            if name.endswith(".pdf"):
                row.update(pdf_info(p))
        res["originals"][name] = row
    prov_p = src / "BDRE项目总体建设说明书_V3.0.2_2026-12-19_provenance.json"
    if prov_p.exists():
        prov = json.loads(prov_p.read_text(encoding="utf-8"))
        files = []
        for ref in prov.get("all_references", []):
            for key, sk, bk in (("file", "sha256", "bytes"), ("pdf", "pdf_sha256", "pdf_bytes"), ("source", "source_sha256", "source_bytes")):
                if ref.get(key):
                    files.append((ref[key], ref.get(sk), ref.get(bk)))
        checked = []
        for name, ex, b in files:
            p = src / name
            checked.append({"file": name, "present": p.exists(), "match": p.exists() and sha(p) == ex and (b is None or p.stat().st_size == b)})
        res["provenance"] = {"entries": len(prov.get("all_references", [])), "physical": len(files), "matches": sum(1 for c in checked if c["match"]), "all_match": all(c["match"] for c in checked), "files": checked}
    cand_pdf = cand / "BDRE_V3.0.2_双人执行任务台账_2026-12-19_FIX_CANDIDATE.pdf"
    cand_prov = cand / "BDRE项目总体建设说明书_V3.0.2_2026-12-19_provenance_FIX_CANDIDATE.json"
    if cand_pdf.exists():
        res["candidate"]["pdf"] = {"present": True, "bytes": cand_pdf.stat().st_size, "sha256": sha(cand_pdf), "sha_matches_expected_a28f": sha(cand_pdf) == "a28f47948c23d05978ed2a534a388363c51dcedf1eca1bd2fae01af75644bd5f", **pdf_info(cand_pdf)}
    else:
        res["candidate"]["pdf"] = {"present": False}
    if cand_prov.exists():
        txt = cand_prov.read_text(encoding="utf-8"); cp = json.loads(txt)
        res["candidate"]["provenance"] = {"bytes": cand_prov.stat().st_size, "sha256": sha(cand_prov), "entries": len(cp.get("all_references", [])), "physical": cp.get("referenced_physical_file_count"),
            "old_ledger_hash_occurrences": txt.count("c9464ac4da29aefb68c288f3bf573c2ca86cb26f611893f5889b0aafaaee3ed8"),
            "new_ledger_hash_occurrences": txt.count("a28f47948c23d05978ed2a534a388363c51dcedf1eca1bd2fae01af75644bd5f"),
            "old_provenance_hash_occurrences": txt.count("73cecb5949ae9a52dd978c4385f615261e6ab4c44392d60670bcc41c4944fd42"),
            "old_main_hash_occurrences": txt.count("bcb0197ae9352d0a44bb216e61801c12bd3f8d874119ee721def27e11208258c")}
    else:
        res["candidate"]["provenance"] = {"present": False}
    Path(args.out).write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"originals_sha_match": all(v.get("sha_match") for v in res["originals"].values()), "provenance": {k: res["provenance"].get(k) for k in ("entries", "physical", "matches", "all_match")}, "candidate_pdf": {k: res["candidate"]["pdf"].get(k) for k in ("present", "bytes", "sha256", "sha_matches_expected_a28f", "pages", "toc_entries", "pages_with_v301", "pages_with_v302")}, "candidate_provenance": res["candidate"]["provenance"]}, ensure_ascii=False, indent=2))
    ok = all(v.get("sha_match") for v in res["originals"].values()) and res["provenance"].get("all_match") and res["candidate"]["pdf"].get("sha_matches_expected_a28f")
    sys.exit(0 if ok else 1)

if __name__ == "__main__":
    main()
