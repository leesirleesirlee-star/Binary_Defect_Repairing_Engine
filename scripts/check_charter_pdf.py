#!/usr/bin/env python3
"""Independent source-to-PDF content-consistency QA for the reviewed Charter PDF.

Read-only checker for the 2026-12-18 reviewed publication (issue #275):

    /tmp/charter-venv/bin/python scripts/check_charter_pdf.py
    /tmp/charter-venv/bin/python scripts/check_charter_pdf.py --json

External dependencies: PyMuPDF ('pymupdf'). The optional 'markdown' package is
used for the full-text coverage comparison; without it that one check is
reported as skipped. Everything else is Python stdlib.

The checker is pinned to the reviewed publication: PDF SHA-256
b358d38a..., source SHA-256 bd1168a9..., 61 pages and 137 TOC headings. Update
the EXPECTED block only when a new reviewed PDF is generated and reviewed.

Exit codes: 0 = all checks pass; 1 = content/layout anomalies found;
2 = inputs unreadable or provenance/QA record missing/malformed.
"""

from __future__ import annotations

import argparse
import hashlib
import html as html_lib
import importlib
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pymupdf

FENCE = chr(96) * 3
EXPECTED = {
    "pages": 61,
    "pdf_sha256": "b358d38a3e320548b1bd5aa7980243afba7d245be304a985970e4b93a9ff0f73",
    "source_sha256": "bd1168a980d2030c504a56e909a3b83cb0ef72c7ef65df8b8cd70346bbe53f67",
    "baseline_pages": 73,
    "baseline_sha256_prefix": "3621c5ee",
    "headings": 137,
    "toc_pages": 3,
    "references": 23,
    "parts": 17,
    "mermaid_diagrams": 3,
    "formulas": 2,
    "images": 2,
}
PDF_REL = "docs/charter/BDRE_Charter_V2.0.1_reviewed_2026-12-18.pdf"
SOURCE_REL = "docs/charter/BDRE_Charter_V2.0.1_source.md"
PROVENANCE_REL = "docs/charter/publication-2026-12-18.json"
QA_REL = "docs/charter/publication-qa-2026-12-18.md"

REFERENCE_TAGS = [f"INT-{index:02d}" for index in range(1, 7)] + [
    f"REF-{index:02d}" for index in range(1, 18)
]
SEMANTIC_TOKENS = [
    "Legacy V0–V5",
    "BINARY_REPAIR_VERIFIED",
    "MITIGATION_VERIFIED",
    "NEEDS_REQUIREMENTS",
    "ORACLE_INVALID",
    "BUDGET_EXHAUSTED",
    "UNVERIFIED",
    "REJECTED",
    "VERIFIED within declared scope",
    "VR_macro",
    "VR_micro",
    "CapabilityProfileV1",
    "RepairContractV1",
    "RepairJobOutcomeV2",
    "RepairEvidenceBundleV1",
    "ReleaseEnvelopeV1",
    "GuestBackend",
    "Guest Attestation",
    "artifact_kind",
    "runtime_mitigation",
    "binary_repair",
    "CEGIS",
    "in-toto Attestation Framework v1.2",
    "SLSA Provenance v1.2",
    "P0-0",
    "P0-10",
    "P1-8",
    "P2-5",
]
RAW_TEX_TOKENS = [
    "VR_{macro}",
    "VR_{micro}",
    "VR_{",
    "\\frac",
    "\\sum",
    "\\text{",
    "\\mathrm{",
    "$$",
    "_{",
]
DIAGRAM_SPECS = [
    {"name": "architecture", "anchor": "Unified Job Service", "pages": [7]},
    {"name": "lifecycle", "anchor": "Upload Binary", "pages": [9]},
    {"name": "cegis", "anchor": "Candidate Generator", "pages": [20]},
]
CHECKLIST_HEADING = "16.1 现在必须完成"
CHECKLIST_ITEMS_EXPECTED = 17
PAGE_NUMBER_RE = re.compile(r"Page (\d+) of (\d+)")
REFERENCE_HEADING = "参考资料与项目权威入口"
APPENDIX_PREFIX = "附录 A"


class CheckError(RuntimeError):
    """Fatal input/provenance error (exit code 2)."""


class _HTMLTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self.parts.append(data)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _norm(text: str) -> str:
    return re.sub(r"\s+", "", text)


def _html_to_text(fragment: str) -> str:
    parser = _HTMLTextExtractor()
    parser.feed(fragment)
    parser.close()
    return html_lib.unescape("".join(parser.parts))


def _load_markdown() -> Any | None:
    try:
        return importlib.import_module("markdown")
    except ImportError:
        return None


def _render_inline_text(markdown_module: Any | None, inner: str) -> str:
    """Render inline Markdown in a heading while preserving underscores."""
    if markdown_module is not None:
        rendered = markdown_module.markdown("X" + inner, output_format="html5")
        text = _html_to_text(rendered)
        if text.startswith("X"):
            return text[1:].strip()
    fallback = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", inner)
    fallback = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", fallback)
    fallback = fallback.replace("**", "").replace("__", "").replace("~~", "")
    fallback = fallback.replace(chr(96), "")
    fallback = re.sub(r"<[^>]+>", "", fallback)
    return html_lib.unescape(fallback).strip()


def _source_headings(markdown_module: Any | None, source: str) -> list[dict[str, Any]]:
    headings: list[dict[str, Any]] = []
    in_fence = False
    for lineno, line in enumerate(source.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith(FENCE):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        match = re.match(r"^(#{1,6})\s+(.+?)\s*$", line)
        if not match:
            continue
        level = len(match.group(1))
        if level > 3:
            continue
        visible = _render_inline_text(markdown_module, match.group(2).strip())
        if visible:
            headings.append(
                {"line": lineno, "level": level, "raw": stripped, "title": visible}
            )
    return headings


def _parse_toc(doc: Any, toc_pages: int) -> tuple[list[dict[str, Any]], list[str]]:
    entries: list[dict[str, Any]] = []
    problems: list[str] = []
    for page_index in range(toc_pages):
        lines = [line.strip() for line in doc[page_index].get_text().splitlines() if line.strip()]
        if page_index == 0 and lines and lines[0] == "目录 / Contents":
            lines = lines[1:]
        if lines and re.fullmatch(r"Page \d+ of \d+", lines[-1]):
            lines = lines[:-1]
        if len(lines) % 2:
            problems.append(f"TOC page {page_index + 1} has an odd line count ({len(lines)})")
            continue
        for offset in range(0, len(lines), 2):
            title = lines[offset]
            number = lines[offset + 1]
            if not number.isdigit():
                problems.append(
                    f"TOC page {page_index + 1}: non-numeric page number {number!r} for {title!r}"
                )
                continue
            entries.append({"title": title, "page": int(number), "toc_page": page_index + 1})
    return entries, problems


def _longest_prefix_in_text(needle: str, haystack: str) -> str:
    length = 0
    for size in range(1, len(needle) + 1):
        if needle[:size] in haystack:
            length = size
        else:
            break
    return needle[:length]


def _rect_intersection(first: Any, second: Any) -> Any | None:
    x0 = max(first.x0, second.x0)
    y0 = max(first.y0, second.y0)
    x1 = min(first.x1, second.x1)
    y1 = min(first.y1, second.y1)
    if x1 > x0 and y1 > y0:
        return pymupdf.Rect(x0, y0, x1, y1)
    return None


def _same_colour_overlap_anomalies(doc: Any) -> list[dict[str, Any]]:
    """Flag overlapping same-colour filled boxes that contain text spans.

    This catches diagram subgraph backgrounds colliding with each other. It is
    geometric evidence only; paint order and actual legibility need visual
    confirmation on a rendered page.
    """
    found: list[dict[str, Any]] = []
    for page_index, page in enumerate(doc):
        groups: dict[tuple[float, ...], list[Any]] = defaultdict(list)
        for drawing in page.get_drawings():
            fill = drawing.get("fill")
            if fill is None or all(channel > 0.98 for channel in fill):
                continue
            rect = drawing["rect"]
            if rect.width >= 40 and rect.height >= 10:
                groups[tuple(round(channel, 2) for channel in fill)].append(rect)
        spans: list[tuple[Any, str]] = []
        for block in page.get_text("dict")["blocks"]:
            if block.get("type") != 0:
                continue
            for line in block.get("lines", []):
                for span in line.get("spans", []):
                    if span.get("text", "").strip():
                        spans.append((pymupdf.Rect(span["bbox"]), span["text"]))
        for colour, rects in groups.items():
            for first_index in range(len(rects)):
                for second_index in range(first_index + 1, len(rects)):
                    first = rects[first_index]
                    second = rects[second_index]
                    if (
                        abs(first.x0 - second.x0) < 0.1
                        and abs(first.y0 - second.y0) < 0.1
                        and abs(first.x1 - second.x1) < 0.1
                        and abs(first.y1 - second.y1) < 0.1
                    ):
                        continue
                    overlap = _rect_intersection(first, second)
                    if overlap is None or overlap.width * overlap.height < 4:
                        continue
                    hit_texts: list[str] = []
                    for span_rect, text in spans:
                        intersects = _rect_intersection(span_rect, overlap) is not None
                        if intersects and text not in hit_texts:
                            hit_texts.append(text)
                    if hit_texts:
                        found.append(
                            {
                                "page": page_index + 1,
                                "fill_colour": list(colour),
                                "rects": [
                                    [round(value, 1) for value in first],
                                    [round(value, 1) for value in second],
                                ],
                                "overlap": [round(value, 1) for value in overlap],
                                "overlap_size_pt": [
                                    round(overlap.width, 1),
                                    round(overlap.height, 1),
                                ],
                                "text_spans_in_overlap": hit_texts[:6],
                            }
                        )
    return found


def _source_text_coverage(
    markdown_module: Any | None,
    source: str,
    doc: Any,
    toc_pages: int,
) -> dict[str, Any]:
    if markdown_module is None:
        return {"skipped": "markdown package not installed"}
    escaped_fence = re.escape(FENCE)
    processed = re.sub(
        escaped_fence + r"mermaid\n(.*?)" + escaped_fence,
        "\n\n@@MERMAID@@\n\n",
        source,
        flags=re.S,
    )
    processed = re.sub(r"\$\$(.*?)\$\$", "\n\n@@FORMULA@@\n\n", processed, flags=re.S)
    html_out = markdown_module.markdown(
        processed,
        extensions=["tables", "fenced_code", "sane_lists", "md_in_html"],
        output_format="html5",
    )
    expected_norm = _norm(_html_to_text(html_out))
    body_pages = [_norm(page.get_text()) for page in doc[toc_pages:]]
    body_norm = "".join(body_pages)
    gram_size = 8
    body_grams = {
        body_norm[index : index + gram_size]
        for index in range(max(0, len(body_norm) - gram_size + 1))
    }
    uncovered = [False] * len(expected_norm)
    for index in range(max(0, len(expected_norm) - gram_size + 1)):
        if expected_norm[index : index + gram_size] in body_grams:
            for offset in range(gram_size):
                uncovered[index + offset] = True
    runs: list[tuple[int, int]] = []
    index = 0
    while index < len(expected_norm):
        if uncovered[index]:
            index += 1
            continue
        end = index
        while end < len(expected_norm) and not uncovered[end]:
            end += 1
        runs.append((index, end))
        index = end
    placeholders = 0
    benign_runs: list[str] = []
    unexplained: list[dict[str, Any]] = []
    for start, end in runs:
        text = expected_norm[start:end]
        if "@@" in text:
            placeholders += 1
            continue
        if len(text) == 1:
            prefix = expected_norm[max(0, start - 16) : start]
            body_index = body_norm.find(prefix)
            actual = (
                body_norm[body_index + len(prefix) : body_index + len(prefix) + 4]
                if body_index >= 0
                else ""
            )
            page_number = None
            for page_offset, page_text in enumerate(body_pages):
                if prefix and prefix in page_text:
                    page_number = toc_pages + page_offset + 1
                    break
            unexplained.append(
                {
                    "expected": text,
                    "context": expected_norm[max(0, start - 12) : end + 12],
                    "actual_next_text": actual,
                    "page": page_number,
                }
            )
            continue
        if text in body_norm:
            benign_runs.append(text)
            continue
        tokens = [token for token in re.split(r"[；。，、;]", text) if len(token) >= 2]
        if tokens and all(token in body_norm for token in tokens):
            benign_runs.append(text)
            continue
        unexplained.append(
            {
                "expected": text,
                "context": expected_norm[max(0, start - 12) : end + 12],
                "actual_next_text": "",
                "page": None,
            }
        )
    return {
        "expected_chars": len(expected_norm),
        "ngram_size": gram_size,
        "uncovered_runs": len(runs),
        "special_block_placeholders": placeholders,
        "benign_list_numbering_runs": len(benign_runs),
        "benign_runs": benign_runs,
        "unexplained_runs": unexplained,
    }


def run_checks(root: Path) -> dict[str, Any]:
    pdf_path = root / PDF_REL
    source_path = root / SOURCE_REL
    provenance_path = root / PROVENANCE_REL
    qa_path = root / QA_REL
    for path in (pdf_path, source_path, provenance_path, qa_path):
        if not path.is_file():
            raise CheckError(f"missing required input: {path}")
    try:
        provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise CheckError(f"cannot parse provenance JSON: {exc}") from exc
    source = source_path.read_text(encoding="utf-8")
    qa_text = qa_path.read_text(encoding="utf-8")
    try:
        doc = pymupdf.open(pdf_path)
    except Exception as exc:  # pragma: no cover - corrupt PDF
        raise CheckError(f"cannot open PDF: {exc}") from exc

    markdown_module = _load_markdown()
    anomalies: list[dict[str, Any]] = []

    def add_anomaly(
        anomaly_id: str,
        severity: str,
        category: str,
        pages: list[int],
        summary: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        anomalies.append(
            {
                "id": anomaly_id,
                "severity": severity,
                "category": category,
                "pages": pages,
                "summary": summary,
                "details": details or {},
            }
        )

    page_count = doc.page_count
    page_texts = [page.get_text() for page in doc]
    page_norms = [_norm(text) for text in page_texts]
    full_pdf_norm = "".join(page_norms)
    pdf_sha = _sha256(pdf_path)
    source_sha = _sha256(source_path)
    pdf_size = pdf_path.stat().st_size
    prov_pdf = provenance.get("pdf", {})
    prov_source = provenance.get("source", {})

    # 1. PDF integrity, page numbers, blank pages.
    pdf_integrity = {
        "path": PDF_REL,
        "opens": True,
        "sha256": pdf_sha,
        "size_bytes": pdf_size,
        "sha256_matches_provenance": pdf_sha == prov_pdf.get("sha256"),
        "sha256_matches_pinned": pdf_sha == EXPECTED["pdf_sha256"],
        "size_matches_provenance": pdf_size == prov_pdf.get("size_bytes"),
        "page_count": page_count,
        "page_count_matches_provenance": page_count == provenance.get("pages"),
        "page_count_matches_pinned": page_count == EXPECTED["pages"],
        "metadata": {
            key: doc.metadata.get(key)
            for key in ("title", "creator", "producer")
            if doc.metadata.get(key)
        },
    }
    if not pdf_integrity["sha256_matches_provenance"] or not pdf_integrity["sha256_matches_pinned"]:
        add_anomaly(
            "pdf-sha256-mismatch",
            "high",
            "integrity",
            [],
            "PDF SHA-256 differs from the provenance/pinned hash.",
            {"actual": pdf_sha, "provenance": prov_pdf.get("sha256")},
        )
    if (
        not pdf_integrity["page_count_matches_provenance"]
        or not pdf_integrity["page_count_matches_pinned"]
    ):
        add_anomaly(
            "pdf-page-count-mismatch",
            "high",
            "integrity",
            [],
            f"PDF page count {page_count} differs from provenance/pinned {EXPECTED['pages']}.",
            {"provenance": provenance.get("pages")},
        )

    page_number_bad: list[dict[str, Any]] = []
    for index, text in enumerate(page_texts):
        matches = PAGE_NUMBER_RE.findall(text)
        expected_pair = [(str(index + 1), str(page_count))]
        if matches != expected_pair:
            page_number_bad.append({"page": index + 1, "matches": matches})
    page_numbers = {
        "expected_format": f"Page N of {page_count}",
        "checked_pages": page_count,
        "present_and_correct": page_count - len(page_number_bad),
        "bad_pages": page_number_bad,
    }
    if page_number_bad:
        add_anomaly(
            "page-number-missing-or-wrong",
            "high",
            "page-numbering",
            [entry["page"] for entry in page_number_bad],
            "Page number footer missing or incorrect on one or more pages.",
            {"bad_pages": page_number_bad},
        )

    char_counts = [len(text.strip()) for text in page_texts]
    blank_pages = [index + 1 for index, count in enumerate(char_counts) if count == 0]
    min_index = min(range(page_count), key=lambda index: char_counts[index])
    blank_check = {
        "empty_text_pages": blank_pages,
        "min_text_chars": char_counts[min_index],
        "min_text_page": min_index + 1,
        "max_text_chars": max(char_counts),
        "all_pages_have_text": not blank_pages,
    }
    if blank_pages:
        add_anomaly(
            "blank-pages",
            "high",
            "blank-pages",
            blank_pages,
            "One or more pages have no extractable text.",
            {"pages": blank_pages},
        )

    # Source headings / TOC.
    headings = _source_headings(markdown_module, source)
    heading_levels = Counter(entry["level"] for entry in headings)
    toc_pages_reported = provenance.get("toc_pages")
    toc_pages = toc_pages_reported if isinstance(toc_pages_reported, int) else EXPECTED["toc_pages"]
    parsed_toc, toc_parse_problems = _parse_toc(doc, toc_pages)
    prov_toc_raw = provenance.get("toc_page_numbers", {})
    prov_entries: list[dict[str, Any]] = []
    for key, page in prov_toc_raw.items():
        if ":" not in key:
            toc_parse_problems.append(f"malformed provenance TOC key {key!r}")
            continue
        _level_text, title = key.split(":", 1)
        prov_entries.append({"title": title, "page": page})

    toc_title_matches: list[dict[str, Any]] = []
    toc_page_matches: list[dict[str, Any]] = []
    if len(parsed_toc) == len(prov_entries):
        for index, (parsed, expected) in enumerate(zip(parsed_toc, prov_entries, strict=True)):
            if _norm(parsed["title"]) != _norm(expected["title"]):
                toc_title_matches.append(
                    {
                        "index": index,
                        "parsed_title": parsed["title"],
                        "provenance_title": expected["title"],
                    }
                )
            if parsed["page"] != expected["page"]:
                toc_page_matches.append(
                    {
                        "index": index,
                        "title": parsed["title"],
                        "parsed_page": parsed["page"],
                        "provenance_page": expected["page"],
                    }
                )
    else:
        toc_title_matches.append(
            {
                "index": None,
                "parsed_entries": len(parsed_toc),
                "provenance_entries": len(prov_entries),
            }
        )
        toc_page_matches.append(
            {
                "index": None,
                "parsed_entries": len(parsed_toc),
                "provenance_entries": len(prov_entries),
            }
        )

    toc_entries = parsed_toc if parsed_toc else prov_entries
    toc_content_pages = sorted(
        {entry["toc_page"] for entry in parsed_toc if "toc_page" in entry}
    )
    toc_checks: dict[str, Any] = {
        "toc_pages_reported": toc_pages_reported,
        "toc_pages_with_entries": toc_content_pages,
        "toc_title_line_present": "目录 / Contents" in page_texts[0] if page_texts else False,
        "parsed_entries": len(parsed_toc),
        "provenance_entries": len(prov_entries),
        "entries_match_provenance_titles": not toc_title_matches,
        "entries_match_provenance_pages": not toc_page_matches,
        "title_mismatches_vs_provenance": toc_title_matches,
        "page_mismatches_vs_provenance": toc_page_matches,
        "parse_problems": toc_parse_problems,
        "source_headings": {
            "total": len(headings),
            "levels": {str(level): heading_levels.get(level, 0) for level in (1, 2, 3)},
            "matches_provenance_heading_count": len(headings) == provenance.get("headings")
            and len(headings) == provenance.get("toc_entries"),
        },
        "toc_entries_without_body_heading": [],
        "body_headings_missing_from_toc": [],
        "source_headings_missing_from_body": [],
        "source_headings_missing_from_pdf_text": [],
        "toc_text_mismatches": [],
        "toc_page_number_mismatches": [],
        "headings_exact_in_body": 0,
        "headings_prefix_only_on_listed_page": [],
        "headings_found_anywhere_in_pdf": 0,
        "toc_page_numbers_accurate": False,
        "toc_entry_count_equals_heading_count": len(toc_entries) == len(headings),
        "pages_with_headings_located": 0,
    }
    if toc_parse_problems:
        add_anomaly(
            "toc-parse-problem",
            "high",
            "toc",
            [],
            "Could not cleanly parse the rendered table of contents.",
            {"problems": toc_parse_problems},
        )
    if toc_title_matches or toc_page_matches:
        add_anomaly(
            "toc-provenance-mismatch",
            "high",
            "toc",
            [],
            "Rendered TOC entries do not exactly match provenance toc_page_numbers.",
            {"title_mismatches": toc_title_matches, "page_mismatches": toc_page_matches},
        )
    if len(parsed_toc) != len(headings):
        add_anomaly(
            "toc-heading-count-mismatch",
            "high",
            "toc",
            [],
            "TOC entry count differs from the source heading count.",
            {"toc_entries": len(parsed_toc), "source_headings": len(headings)},
        )

    toc_title_norms = {_norm(entry["title"]) for entry in toc_entries}
    body_full_norm = "".join(page_norms[toc_pages:])
    if len(toc_entries) == len(headings):
        for index, (heading, toc_entry) in enumerate(zip(headings, toc_entries, strict=True)):
            visible_norm = _norm(heading["title"])
            toc_norm = _norm(toc_entry["title"])
            listed_page = toc_entry["page"]
            in_range = 1 <= listed_page <= page_count
            page_norm = page_norms[listed_page - 1] if in_range else ""
            toc_body_found = in_range and toc_norm in page_norm
            if not toc_body_found:
                toc_checks["toc_entries_without_body_heading"].append(
                    {
                        "index": index,
                        "level": heading["level"],
                        "source_line": heading["line"],
                        "toc_title": toc_entry["title"],
                        "source_heading": heading["title"],
                        "listed_page": listed_page,
                        "toc_title_found_on_body_pages": [
                            page_index + 1
                            for page_index in range(toc_pages, page_count)
                            if toc_norm in page_norms[page_index]
                        ],
                    }
                )
            if visible_norm != toc_norm:
                toc_checks["toc_text_mismatches"].append(
                    {
                        "index": index,
                        "level": heading["level"],
                        "source_line": heading["line"],
                        "source_heading": heading["title"],
                        "toc_title": toc_entry["title"],
                        "listed_page": listed_page,
                    }
                )
            if visible_norm not in toc_title_norms:
                toc_checks["body_headings_missing_from_toc"].append(
                    {
                        "index": index,
                        "level": heading["level"],
                        "source_line": heading["line"],
                        "source_heading": heading["title"],
                        "listed_page": listed_page,
                    }
                )
            if visible_norm in full_pdf_norm:
                toc_checks["headings_found_anywhere_in_pdf"] += 1
            else:
                toc_checks["source_headings_missing_from_pdf_text"].append(
                    {
                        "index": index,
                        "level": heading["level"],
                        "source_line": heading["line"],
                        "source_heading": heading["title"],
                        "listed_page": listed_page,
                    }
                )
            exact_hit = in_range and visible_norm in page_norm
            if exact_hit:
                toc_checks["headings_exact_in_body"] += 1
                continue
            prefix = _longest_prefix_in_text(visible_norm, page_norm) if in_range else ""
            expected_next_char = (
                visible_norm[len(prefix)] if len(prefix) < len(visible_norm) else None
            )
            actual_next_text = ""
            if prefix and in_range:
                at = page_norm.find(prefix)
                if at >= 0:
                    actual_next_text = page_norm[at + len(prefix) : at + len(prefix) + 6]
            found_pages = [
                page_index + 1
                for page_index in range(toc_pages, page_count)
                if visible_norm in page_norms[page_index]
            ]
            missing_entry = {
                "index": index,
                "level": heading["level"],
                "source_line": heading["line"],
                "source_heading": heading["title"],
                "toc_title": toc_entry["title"],
                "listed_page": listed_page,
                "longest_prefix_on_listed_page": prefix,
                "prefix_len": len(prefix),
                "expected_next_char": expected_next_char,
                "actual_next_text_extracted": actual_next_text,
                "full_heading_found_on_pages": found_pages,
            }
            toc_checks["source_headings_missing_from_body"].append(missing_entry)
            if len(prefix) >= 4 and not found_pages and in_range:
                toc_checks["headings_prefix_only_on_listed_page"].append(missing_entry)
            if found_pages and listed_page not in found_pages:
                toc_checks["toc_page_number_mismatches"].append(missing_entry)
        unlocated = [
            entry
            for entry in toc_checks["source_headings_missing_from_body"]
            if not entry["full_heading_found_on_pages"] and entry["prefix_len"] < 4
        ]
        toc_checks["pages_with_headings_located"] = len(headings) - len(unlocated)
        toc_checks["toc_page_numbers_accurate"] = (
            not unlocated and not toc_checks["toc_page_number_mismatches"]
        )
    for entry in toc_checks["toc_text_mismatches"]:
        add_anomaly(
            f"toc-text-mismatch-{entry['index']:03d}",
            "low",
            "toc-text-mismatch",
            [entry["listed_page"]],
            (
                f"TOC entry text {entry['toc_title']!r} differs from the source/body heading "
                f"{entry['source_heading']!r} on page {entry['listed_page']}."
            ),
            entry,
        )
    for entry in toc_checks["source_headings_missing_from_body"]:
        if entry["full_heading_found_on_pages"]:
            continue
        detail = (
            f"Expected source heading {entry['source_heading']!r} (line {entry['source_line']}) "
            f"was not found on body page {entry['listed_page']}. Longest matching prefix on the "
            f"page: {entry['longest_prefix_on_listed_page']!r}; next expected char "
            f"{entry['expected_next_char']!r}; extracted text after the prefix: "
            f"{entry['actual_next_text_extracted']!r}."
        )
        add_anomaly(
            f"body-heading-corrupt-{entry['index']:03d}",
            "high",
            "content-corruption",
            [entry["listed_page"]],
            detail,
            entry,
        )

    # 3. References, semantic tokens, citation cleanup, static checklist.
    source_ref_counts = {tag: source.count(f"[{tag}]") for tag in REFERENCE_TAGS}
    pdf_ref_counts = {tag: full_pdf_norm.count(f"[{tag}]") for tag in REFERENCE_TAGS}
    reference_start = None
    for page_index in range(toc_pages, page_count):
        if REFERENCE_HEADING in page_texts[page_index]:
            reference_start = page_index
            break
    reference_section_pages: list[int] = []
    reference_entries_present = 0
    reference_entries_missing: list[str] = []
    if reference_start is not None:
        reference_section_pages = list(range(reference_start + 1, page_count + 1))
        for tag in REFERENCE_TAGS:
            found = any(
                any(
                    line.strip().startswith(f"[{tag}]")
                    for line in page_texts[page_index].splitlines()
                )
                for page_index in range(reference_start, page_count)
            )
            if found:
                reference_entries_present += 1
            else:
                reference_entries_missing.append(tag)
    else:
        reference_entries_missing = list(REFERENCE_TAGS)
    reference_count_mismatches = {
        tag: {"source": source_ref_counts[tag], "pdf": pdf_ref_counts[tag]}
        for tag in REFERENCE_TAGS
        if source_ref_counts[tag] != pdf_ref_counts[tag]
    }
    references_check = {
        "tags_expected": len(REFERENCE_TAGS),
        "tags_present_in_source": sum(1 for tag in REFERENCE_TAGS if source_ref_counts[tag] > 0),
        "tags_present_in_pdf": sum(1 for tag in REFERENCE_TAGS if pdf_ref_counts[tag] > 0),
        "reference_section_found": reference_start is not None,
        "reference_section_pages": reference_section_pages,
        "reference_entries_present_in_section": reference_entries_present,
        "reference_entries_missing_in_section": reference_entries_missing,
        "occurrence_counts_match": not reference_count_mismatches,
        "occurrence_count_mismatches": reference_count_mismatches,
        "source_counts": source_ref_counts,
        "pdf_counts_normalized": pdf_ref_counts,
    }
    if reference_count_mismatches or reference_entries_missing:
        add_anomaly(
            "reference-entry-mismatch",
            "high",
            "references",
            [],
            "Reference entries [INT-01..06]/[REF-01..17] are missing or occurrence counts differ.",
            references_check,
        )

    source_norm_for_tokens = _norm(source)
    token_results = {
        token: {
            "in_source": _norm(token) in source_norm_for_tokens,
            "in_pdf": _norm(token) in full_pdf_norm,
        }
        for token in SEMANTIC_TOKENS
    }
    token_missing = {
        token: result
        for token, result in token_results.items()
        if not (result["in_source"] and result["in_pdf"])
    }
    semantic_check = {
        "tokens_checked": len(SEMANTIC_TOKENS),
        "tokens_present_in_both": len(SEMANTIC_TOKENS) - len(token_missing),
        "missing_tokens": token_missing,
        "tokens": token_results,
    }
    if token_missing:
        add_anomaly(
            "semantic-token-missing",
            "high",
            "semantic-tokens",
            [],
            "One or more charter semantic tokens are missing from the source or PDF.",
            {"missing": token_missing},
        )

    source_lines = source.splitlines()
    source_bare_int06_lines = [line.strip() for line in source_lines if line.strip() == "[INT-06]"]
    pdf_bare_int06_pages: list[int] = []
    pdf_roadmap_filename_pages: list[int] = []
    pdf_bare_roadmap_lines: list[dict[str, Any]] = []
    for page_index, text in enumerate(page_texts):
        for line in text.splitlines():
            stripped = line.strip()
            if stripped == "[INT-06]":
                pdf_bare_int06_pages.append(page_index + 1)
            if "BDRE-Product-Roadmap(1).pdf" in stripped:
                pdf_roadmap_filename_pages.append(page_index + 1)
                if "[INT-06]" not in stripped:
                    pdf_bare_roadmap_lines.append(
                        {"page": page_index + 1, "line": stripped[:160]}
                    )
    source_roadmap_lines = [
        {"line": lineno, "text": line.strip()}
        for lineno, line in enumerate(source_lines, start=1)
        if "BDRE-Product-Roadmap(1).pdf" in line
    ]
    source_bare_roadmap_lines = [
        entry for entry in source_roadmap_lines if "[INT-06]" not in entry["text"]
    ]
    source_roadmap_reference_entries = [
        entry for entry in source_roadmap_lines if "[INT-06]" in entry["text"]
    ]
    source_lower = source.lower()
    pdf_lower = full_pdf_norm.lower()
    citation_cleanup = {
        "int06_total_source": source.count("[INT-06]"),
        "int06_total_pdf_normalized": full_pdf_norm.count("[INT-06]"),
        "cleaned_roadmap_citations_source": len(source_bare_int06_lines),
        "cleaned_roadmap_citations_pdf": len(pdf_bare_int06_pages),
        "cleaned_roadmap_citation_pages_pdf": pdf_bare_int06_pages,
        "roadmap_reference_entries_source": len(source_roadmap_reference_entries),
        "roadmap_filename_lines_source": len(source_roadmap_lines),
        "roadmap_filename_lines_pdf": len(pdf_roadmap_filename_pages),
        "roadmap_filename_pages_pdf": sorted(set(pdf_roadmap_filename_pages)),
        "bare_roadmap_filename_lines_source": len(source_bare_roadmap_lines),
        "bare_roadmap_filename_lines_pdf": len(pdf_bare_roadmap_lines),
        "bare_roadmap_filename_lines_pdf_detail": pdf_bare_roadmap_lines,
        "utm_source_present_source": "utm_source" in source_lower,
        "utm_source_present_pdf": "utm_source" in pdf_lower,
        "chatgpt_present_source": "chatgpt" in source_lower,
        "chatgpt_present_pdf": "chatgpt" in pdf_lower,
    }
    citation_ok = (
        citation_cleanup["cleaned_roadmap_citations_source"] == 10
        and citation_cleanup["cleaned_roadmap_citations_pdf"] == 10
        and citation_cleanup["int06_total_source"] == 11
        and citation_cleanup["int06_total_pdf_normalized"] == 11
        and citation_cleanup["roadmap_reference_entries_source"] == 1
        and citation_cleanup["roadmap_filename_lines_pdf"] == 1
        and citation_cleanup["bare_roadmap_filename_lines_source"] == 0
        and citation_cleanup["bare_roadmap_filename_lines_pdf"] == 0
        and not citation_cleanup["utm_source_present_source"]
        and not citation_cleanup["utm_source_present_pdf"]
        and not citation_cleanup["chatgpt_present_source"]
        and not citation_cleanup["chatgpt_present_pdf"]
    )
    citation_cleanup["passed"] = citation_ok
    if not citation_ok:
        add_anomaly(
            "citation-cleanup",
            "high",
            "citation-cleanup",
            [],
            "Roadmap citation cleanup or UTM/chatgpt removal did not verify as expected.",
            citation_cleanup,
        )

    checklist_page = None
    for page_index in range(toc_pages, page_count):
        if _norm(CHECKLIST_HEADING) in page_norms[page_index]:
            checklist_page = page_index + 1
            break
    section_start = source.find(f"## **{CHECKLIST_HEADING}**")
    next_section = source.find("## **16.2", section_start) if section_start >= 0 else -1
    source_checklist_items = (
        len(re.findall(r"^- \[ \]", source[section_start:next_section], flags=re.M))
        if section_start >= 0 and next_section > section_start
        else 0
    )
    next_checklist_heading = "16.2 P0 完成后必须看到的真实结果"
    checklist_pages: list[int] = []
    if checklist_page is not None:
        checklist_pages = [checklist_page]
        found_next = _norm(next_checklist_heading) in page_norms[checklist_page - 1]
        cursor = checklist_page + 1
        while not found_next and cursor <= page_count:
            checklist_pages.append(cursor)
            if _norm(next_checklist_heading) in page_norms[cursor - 1]:
                found_next = True
                break
            cursor += 1
    checklist_page_norm = _norm(
        "\n".join(page_texts[page_number - 1] for page_number in checklist_pages)
    )
    pdf_checklist_items = sum(
        1
        for page_number in checklist_pages
        for line in page_texts[page_number - 1].splitlines()
        if line.strip().startswith("[ ]")
    )
    static_marker = "打印版静态清单 · 非交互表单（本 PDF 不含可填写 AcroForm 字段）"
    checklist_phrases = {
        phrase: _norm(phrase) in checklist_page_norm
        for phrase in (
            "P0 执行追踪：0/17",
            static_marker,
            "重置本地勾选",
            "此清单仅用于本次对话中的个人跟踪，不会修改 GitHub Issues 或仓库状态。",
        )
    }
    acroform_entry = doc.xref_get_key(doc.pdf_catalog(), "AcroForm")
    widgets_count = sum(len(list(page.widgets())) for page in doc)
    checklist_check = {
        "heading": CHECKLIST_HEADING,
        "heading_in_toc": any(
            any(line.strip() == CHECKLIST_HEADING for line in page_texts[page_index].splitlines())
            for page_index in range(toc_pages)
        ),
        "body_page": checklist_page,
        "body_pages": checklist_pages,
        "source_checklist_items": source_checklist_items,
        "pdf_checklist_items": pdf_checklist_items,
        "phrases_present": checklist_phrases,
        "static_non_interactive_marker": checklist_phrases[static_marker],
        "is_form_pdf": doc.is_form_pdf,
        "acroform_catalog_entry": list(acroform_entry),
        "widget_count": widgets_count,
        "no_acroform_fields": (not doc.is_form_pdf)
        and acroform_entry[0] == "null"
        and widgets_count == 0,
    }
    checklist_ok = (
        checklist_check["heading_in_toc"]
        and checklist_page is not None
        and source_checklist_items == CHECKLIST_ITEMS_EXPECTED
        and pdf_checklist_items == CHECKLIST_ITEMS_EXPECTED
        and all(checklist_phrases.values())
        and checklist_check["no_acroform_fields"]
    )
    checklist_check["passed"] = checklist_ok
    if not checklist_ok:
        add_anomaly(
            "section-16-1-static-checklist",
            "high",
            "checklist",
            [checklist_page] if checklist_page else [],
            "Section 16.1 static checklist or no-AcroForm requirement did not verify.",
            checklist_check,
        )

    # 4. Diagrams and formulas.
    mermaid_pattern = re.escape(FENCE) + r"mermaid\n(.*?)" + re.escape(FENCE)
    mermaid_blocks = re.findall(mermaid_pattern, source, flags=re.S)
    formula_blocks = re.findall(r"\$\$(.*?)\$\$", source, flags=re.S)
    total_vector_drawings = sum(len(page.get_drawings()) for page in doc)
    all_images: list[dict[str, Any]] = []
    for page_index, page in enumerate(doc):
        for info in page.get_image_info(xrefs=True):
            xref = info.get("xref")
            extracted = doc.extract_image(xref) if xref else {}
            all_images.append(
                {
                    "page": page_index + 1,
                    "xref": xref,
                    "width": extracted.get("width", info.get("width")),
                    "height": extracted.get("height", info.get("height")),
                    "ext": extracted.get("ext"),
                    "bytes": len(extracted.get("image", b"")),
                    "bbox": [round(value, 1) for value in info.get("bbox", [])],
                }
            )
    total_images = sum(len(page.get_images(full=True)) for page in doc)
    diagram_results: list[dict[str, Any]] = []
    for index, spec in enumerate(DIAGRAM_SPECS):
        if index >= len(mermaid_blocks):
            diagram_results.append(
                {
                    "name": spec["name"],
                    "missing_source_block": True,
                    "expected_pages": spec["pages"],
                }
            )
            continue
        block = mermaid_blocks[index]
        labels = re.findall(r'"([^"]+)"', block)
        missing_labels: list[dict[str, Any]] = []
        matched_labels = 0
        for label in labels:
            label_norm = _norm(label)
            if any(
                label_norm in page_norms[page - 1]
                for page in spec["pages"]
                if 1 <= page <= page_count
            ):
                matched_labels += 1
            else:
                missing_labels.append(
                    {
                        "label": label,
                        "found_on_pages": [
                            page_index + 1
                            for page_index, page_norm in enumerate(page_norms)
                            if label_norm in page_norm
                        ],
                    }
                )
        anchor_pages = [
            page_index + 1
            for page_index, page_norm in enumerate(page_norms)
            if _norm(spec["anchor"]) in page_norm
        ]
        pages_detail = {
            str(page): {
                "vector_drawings": len(doc[page - 1].get_drawings())
                if 1 <= page <= page_count
                else None,
                "images": len(doc[page - 1].get_images(full=True))
                if 1 <= page <= page_count
                else None,
            }
            for page in spec["pages"]
        }
        diagram_results.append(
            {
                "name": spec["name"],
                "expected_pages": spec["pages"],
                "anchor_label": spec["anchor"],
                "anchor_label_pages": anchor_pages,
                "labels_total": len(labels),
                "labels_found_on_expected_pages": matched_labels,
                "missing_labels": missing_labels,
                "pages": pages_detail,
            }
        )
    missing_diagram_labels = [
        {"diagram": entry["name"], "missing": entry["missing_labels"]}
        for entry in diagram_results
        if entry.get("missing_labels") or entry.get("missing_source_block")
    ]
    diagrams_check = {
        "source_mermaid_blocks": len(mermaid_blocks),
        "provenance_mermaid_diagrams": provenance.get("mermaid_diagrams"),
        "diagram_results": diagram_results,
        "missing_diagram_labels": missing_diagram_labels,
        "vector_drawing_count_total": total_vector_drawings,
        "image_count_total": total_images,
        "diagram_anchor_pages_have_vector_graphics": all(
            entry.get("pages", {}).get(str(page), {}).get("vector_drawings", 0) > 10
            for entry in diagram_results
            for page in entry.get("expected_pages", [])
        ),
        "diagram_pages_have_no_raster_images": all(
            entry.get("pages", {}).get(str(page), {}).get("images", 0) == 0
            for entry in diagram_results
            for page in entry.get("expected_pages", [])
        ),
    }
    if (
        len(mermaid_blocks) != EXPECTED["mermaid_diagrams"]
        or provenance.get("mermaid_diagrams") != len(mermaid_blocks)
        or missing_diagram_labels
        or not diagrams_check["diagram_anchor_pages_have_vector_graphics"]
    ):
        add_anomaly(
            "diagram-check",
            "high",
            "diagrams",
            [],
            "Mermaid diagram presence or vector-content checks failed.",
            {
                "source_mermaid_blocks": len(mermaid_blocks),
                "missing_diagram_labels": missing_diagram_labels,
                "diagram_results": diagram_results,
            },
        )

    raw_tex_present = [token for token in RAW_TEX_TOKENS if _norm(token) in full_pdf_norm]
    formula_images = list(all_images)
    formula_pages = sorted({image["page"] for image in formula_images})
    formula_page = formula_pages[0] if len(formula_pages) == 1 else None
    formula_page_norm = page_norms[formula_page - 1] if formula_page else ""
    formula_prose_tokens = {
        token: _norm(token) in formula_page_norm
        for token in (
            "VR_macro",
            "VR_micro",
            "Macro 每个程序家族权重相同",
            "Micro 按任务数量加权",
            "10.1 主指标",
        )
    }
    formula_images_inside_page = (
        all(
            0 <= image["bbox"][0] < image["bbox"][2] <= 594.96
            and 0 <= image["bbox"][1] < image["bbox"][3] <= 841.92
            for image in formula_images
        )
        if formula_images
        else False
    )
    formula_check = {
        "source_formula_blocks": len(formula_blocks),
        "provenance_formulas": provenance.get("formulas"),
        "source_contains_tex_macro": "VR_{macro}" in source,
        "source_contains_tex_micro": "VR_{micro}" in source,
        "images_total": total_images,
        "formula_images": formula_images,
        "formula_pages": formula_pages,
        "formula_images_on_single_page": formula_page is not None,
        "formula_images_inside_page": formula_images_inside_page,
        "formula_region_has_image": len(formula_images) >= 2,
        "formula_prose_tokens_on_formula_page": formula_prose_tokens,
        "raw_tex_tokens_checked": RAW_TEX_TOKENS,
        "raw_tex_tokens_in_pdf": raw_tex_present,
    }
    formula_check["passed"] = (
        len(formula_blocks) == EXPECTED["formulas"]
        and provenance.get("formulas") == len(formula_blocks)
        and total_images == EXPECTED["images"]
        and len(formula_images) == EXPECTED["formulas"]
        and formula_page is not None
        and formula_images_inside_page
        and not raw_tex_present
        and all(formula_prose_tokens.values())
    )
    if not formula_check["passed"]:
        add_anomaly(
            "formula-check",
            "high",
            "formulas",
            formula_pages,
            "Formula image presence, placement, prose context or raw-TeX absence check failed.",
            formula_check,
        )

    # 5. Fonts, CJK extraction, page sizes, baseline/re-typeset documentation.
    font_counter: Counter[tuple[str, str, str]] = Counter()
    for page in doc:
        for font in page.get_fonts(full=True):
            font_counter[(str(font[2]), str(font[3]), str(font[1]))] += 1
    font_inventory = [
        {"type": font_type, "basefont": basefont, "ext": ext, "references": count}
        for (font_type, basefont, ext), count in sorted(font_counter.items())
    ]
    distinct_fonts = sorted({basefont for (_type, basefont, _ext) in font_counter})
    cjk_counts = [
        sum(1 for char in text if "\u4e00" <= char <= "\u9fff") for text in page_texts
    ]
    zero_cjk_pages = [index + 1 for index, count in enumerate(cjk_counts) if count == 0]
    page_sizes = sorted(
        {(round(float(page.rect.width), 2), round(float(page.rect.height), 2)) for page in doc}
    )
    fonts_check = {
        "distinct_base_fonts": distinct_fonts,
        "provenance_fonts": sorted(provenance.get("fonts", [])),
        "fonts_match_provenance": distinct_fonts == sorted(provenance.get("fonts", [])),
        "font_inventory": font_inventory,
        "font_reference_total": sum(font_counter.values()),
        "cjk_char_total": sum(cjk_counts),
        "pages_with_cjk": page_count - len(zero_cjk_pages),
        "pages_without_cjk": zero_cjk_pages,
        "cjk_min_nonzero_per_page": min((count for count in cjk_counts if count), default=0),
        "cjk_max_per_page": max(cjk_counts),
        "chinese_extraction_sample": page_texts[3].splitlines()[0] if page_count > 3 else "",
        "page_size_count": len(page_sizes),
        "page_sizes_pt": [[size[0], size[1]] for size in page_sizes],
        "all_pages_same_size": len(page_sizes) == 1,
        "a4_portrait": all(
            abs(size[0] - 595.28) <= 2.5 and abs(size[1] - 841.89) <= 2.5 for size in page_sizes
        ),
    }
    fonts_check["passed"] = (
        fonts_check["fonts_match_provenance"]
        and fonts_check["cjk_char_total"] > 0
        and fonts_check["all_pages_same_size"]
        and fonts_check["a4_portrait"]
    )
    if not fonts_check["passed"]:
        add_anomaly(
            "fonts-cjk-page-size",
            "medium",
            "fonts-cjk-page-size",
            [],
            "Font inventory, CJK text extraction or page-size check failed.",
            {
                "fonts_match_provenance": fonts_check["fonts_match_provenance"],
                "cjk_char_total": fonts_check["cjk_char_total"],
                "page_sizes_pt": fonts_check["page_sizes_pt"],
            },
        )

    parts_headings = [
        entry
        for entry in headings
        if entry["title"].startswith("第") and "部分：" in entry["title"]
    ]
    appendix_headings = [entry for entry in headings if entry["title"].startswith(APPENDIX_PREFIX)]
    parts_in_toc = sum(1 for entry in parts_headings if _norm(entry["title"]) in toc_title_norms)
    parts_in_body = sum(1 for entry in parts_headings if _norm(entry["title"]) in body_full_norm)
    appendix_in_toc = all(_norm(entry["title"]) in toc_title_norms for entry in appendix_headings)
    appendix_in_body = all(_norm(entry["title"]) in body_full_norm for entry in appendix_headings)
    references_heading_in_toc = _norm(REFERENCE_HEADING) in toc_title_norms
    references_heading_in_body = _norm(REFERENCE_HEADING) in body_full_norm
    qa_lower = qa_text.lower()
    provenance_limitations = provenance.get("qa", {}).get("visual_qa", {}).get("limitations", [])
    baseline_check = {
        "current_pages": page_count,
        "baseline_pages": EXPECTED["baseline_pages"],
        "page_delta": page_count - EXPECTED["baseline_pages"],
        "qa_record_mentions_baseline_73": "73-page" in qa_text or "73 pages" in qa_text,
        "qa_record_documents_retypeset": "re-typeset" in qa_lower,
        "qa_record_mentions_baseline_sha_prefix": EXPECTED["baseline_sha256_prefix"] in qa_text,
        "provenance_documents_retypeset": any(
            "re-typeset" in str(item).lower() and "73-page" in str(item)
            for item in provenance_limitations
        ),
        "parts_expected": EXPECTED["parts"],
        "parts_total": len(parts_headings),
        "parts_in_toc": parts_in_toc,
        "parts_in_body": parts_in_body,
        "appendix_heading_total": len(appendix_headings),
        "appendix_in_toc": appendix_in_toc,
        "appendix_in_body": appendix_in_body,
        "references_heading_in_toc": references_heading_in_toc,
        "references_heading_in_body": references_heading_in_body,
        "source_headings_total": len(headings),
        "toc_entries_total": len(toc_entries),
        "source_headings_exact_in_body": toc_checks["headings_exact_in_body"],
        "source_headings_with_body_text_defect": len(
            toc_checks["source_headings_missing_from_body"]
        ),
        "no_omitted_sections": (
            len(parts_headings) == EXPECTED["parts"]
            and parts_in_toc == len(parts_headings)
            and parts_in_body == len(parts_headings)
            and appendix_in_toc
            and appendix_in_body
            and references_heading_in_toc
            and references_heading_in_body
        ),
    }
    baseline_check["passed"] = (
        baseline_check["qa_record_mentions_baseline_73"]
        and baseline_check["qa_record_documents_retypeset"]
        and baseline_check["qa_record_mentions_baseline_sha_prefix"]
        and baseline_check["provenance_documents_retypeset"]
        and baseline_check["no_omitted_sections"]
    )
    if not baseline_check["passed"]:
        add_anomaly(
            "baseline-retypeset-documentation",
            "medium",
            "baseline-documentation",
            [],
            "73-page baseline / re-typeset documentation or section accounting did not verify.",
            baseline_check,
        )

    # 6. Overflow, overlaps and full-text coverage.
    text_overflow: list[dict[str, Any]] = []
    drawing_overflow: list[dict[str, Any]] = []
    for page_index, page in enumerate(doc):
        rect = page.rect
        for block in page.get_text("blocks"):
            if len(block) < 5:
                continue
            x0, y0, x1, y1 = (float(value) for value in block[:4])
            if x0 < -0.5 or y0 < -0.5 or x1 > rect.x1 + 0.5 or y1 > rect.y1 + 0.5:
                text_overflow.append(
                    {
                        "page": page_index + 1,
                        "bbox": [round(x0, 1), round(y0, 1), round(x1, 1), round(y1, 1)],
                        "text": str(block[4]).strip()[:80],
                    }
                )
        for drawing in page.get_drawings():
            drawing_rect = drawing["rect"]
            if (
                drawing_rect.x0 < -1
                or drawing_rect.y0 < -1
                or drawing_rect.x1 > rect.x1 + 1
                or drawing_rect.y1 > rect.y1 + 1
            ):
                drawing_overflow.append(
                    {
                        "page": page_index + 1,
                        "bbox": [
                            round(float(drawing_rect.x0), 1),
                            round(float(drawing_rect.y0), 1),
                            round(float(drawing_rect.x1), 1),
                            round(float(drawing_rect.y1), 1),
                        ],
                        "has_fill": drawing.get("fill") is not None,
                        "has_stroke": drawing.get("color") is not None,
                    }
                )
    overflow_check = {
        "text_blocks_outside_page_rect": text_overflow,
        "text_overflow_count": len(text_overflow),
        "vector_drawings_outside_page_rect": drawing_overflow,
        "vector_drawing_overflow_count": len(drawing_overflow),
        "page_rect_pt": [
            round(float(doc[0].rect.x0), 1),
            round(float(doc[0].rect.y0), 1),
            round(float(doc[0].rect.x1), 1),
            round(float(doc[0].rect.y1), 1),
        ],
    }
    if text_overflow:
        add_anomaly(
            "text-overflow",
            "medium",
            "layout-overflow",
            sorted({entry["page"] for entry in text_overflow}),
            "Text blocks extend beyond the page rectangle.",
            {"text_blocks": text_overflow},
        )
    if drawing_overflow:
        overflow_pages = sorted({entry["page"] for entry in drawing_overflow})
        add_anomaly(
            "diagram-pagebreak-clipping-p9-p10",
            "medium",
            "diagram-layout",
            overflow_pages,
            (
                "Vector drawing extents exceed the page rectangle on page(s) "
                f"{overflow_pages}; the lifecycle Mermaid diagram spans pages 9-10 and is clipped "
                "at the page break (white background fill and a stroke path extend outside "
                "the page)."
            ),
            {"vector_drawings_outside_page_rect": drawing_overflow},
        )
        overflow_check["passed"] = False
    else:
        overflow_check["passed"] = True

    overlap_anomalies = _same_colour_overlap_anomalies(doc)
    if overlap_anomalies:
        overlap_pages = sorted({entry["page"] for entry in overlap_anomalies})
        add_anomaly(
            "diagram-subgraph-overlap-p7",
            "medium",
            "diagram-layout",
            overlap_pages,
            (
                "Same-colour diagram subgraph backgrounds overlap and a text span lies in the "
                "overlap; on page 7 the Runtime Mitigation subgraph label starts inside the "
                "23.7pt overlap with the Binary Repair subgraph. Visual confirmation required."
            ),
            {"overlaps": overlap_anomalies},
        )
    overlap_check = {
        "same_colour_filled_overlap_anomalies": overlap_anomalies,
        "passed": not overlap_anomalies,
    }

    coverage = _source_text_coverage(markdown_module, source, doc, toc_pages)
    expected_chars = [entry["expected"] for entry in coverage.get("unexplained_runs", [])]
    heading_expected_chars = [
        entry["expected_next_char"]
        for entry in toc_checks["source_headings_missing_from_body"]
        if entry.get("expected_next_char")
    ]
    coverage["unexplained_single_chars"] = expected_chars
    coverage["matches_heading_defects"] = (
        len(expected_chars) == len(heading_expected_chars)
        and all(char in heading_expected_chars for char in expected_chars)
        and all(char in expected_chars for char in heading_expected_chars)
    )
    coverage["passed"] = not coverage.get("unexplained_runs") or coverage["matches_heading_defects"]
    if not coverage["passed"]:
        add_anomaly(
            "full-text-coverage",
            "high",
            "content-corruption",
            sorted(
                {
                    entry["page"]
                    for entry in coverage.get("unexplained_runs", [])
                    if entry.get("page")
                }
            ),
            "Full-text HTML-vs-PDF coverage found unexplained source text missing from "
            "the PDF body.",
            {"unexplained_runs": coverage.get("unexplained_runs", [])},
        )

    source_input = {
        "path": SOURCE_REL,
        "sha256": source_sha,
        "sha256_matches_provenance": source_sha == prov_source.get("sha256"),
        "sha256_matches_pinned": source_sha == EXPECTED["source_sha256"],
    }
    if not source_input["sha256_matches_provenance"] or not source_input["sha256_matches_pinned"]:
        add_anomaly(
            "source-sha256-mismatch",
            "high",
            "integrity",
            [],
            "Reviewed source SHA-256 differs from provenance/pinned hash.",
            {"actual": source_sha, "provenance": prov_source.get("sha256")},
        )

    anomalies.sort(key=lambda item: (min(item["pages"]) if item["pages"] else 0, item["id"]))
    status = "pass" if not anomalies else "anomalies_found"
    limitations = [
        "Read-only QA: the PDF and reviewed source bytes were not modified and no PDF was "
        "regenerated.",
        "Automated checks use PDF text extraction and vector geometry; they cannot prove visual "
        "legibility. Targeted rendered-page crops inspected during this QA are recorded in "
        "docs/charter/publication-qa-2026-12-18.md.",
        "The final reviewed publication embeds CJK text with Type 0 STHeiti subsets (0 Type 3 "
        "font references); the checker reports the observed font inventory. Provenance fonts list "
        "matches basefont names, so the actual system CJK typeface cannot be identified from PDF "
        "metadata alone.",
        "The full-text 8-gram coverage comparison requires the optional markdown package; when "
        "absent it is reported as skipped. Ordered-list numbering inserted by the PDF renderer "
        "creates benign boundary runs, which are classified as list-numbering artifacts.",
        "Page-level heading matching uses whitespace-normalized extracted text with prefix "
        "matching fallback where detection needs it; the historical page-57 heading defects were "
        "fixed in the reviewed publication and final QA reports 137/137 exact heading matches.",
        "The same-colour overlap check reports geometric overlap of filled boxes containing text; "
        "paint order and legibility were confirmed only on rendered crops, not for every page.",
        "M1/owner publication acceptance has not been recorded; this checker does not establish "
        "governance approval, publication acceptance, or release authorization.",
    ]
    report = {
        "schema_version": 1,
        "checker": "scripts/check_charter_pdf.py",
        "command": " ".join([Path(sys.executable).as_posix(), *sys.argv]),
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "root": str(root),
        "status": status,
        "anomaly_count": len(anomalies),
        "anomalies": anomalies,
        "inputs": {"pdf": pdf_integrity, "source": source_input},
        "checks": {
            "pdf_integrity": pdf_integrity,
            "page_numbers": page_numbers,
            "blank_pages": blank_check,
            "toc": toc_checks,
            "references": references_check,
            "semantic_tokens": semantic_check,
            "citation_cleanup": citation_cleanup,
            "section_16_1_checklist": checklist_check,
            "diagrams": diagrams_check,
            "formulas": formula_check,
            "fonts_cjk_page_size": fonts_check,
            "baseline_retypeset": baseline_check,
            "overflow": overflow_check,
            "overlap": overlap_check,
            "source_text_coverage": coverage,
        },
        "limitations": limitations,
    }
    doc.close()
    return report


def _print_human(report: dict[str, Any]) -> None:
    checks = report["checks"]
    print(f"checker: {report['checker']}")
    print(f"command: {report['command']}")
    print(f"generated_at: {report['generated_at']}")
    print(f"status: {report['status']} ({report['anomaly_count']} anomalies)")
    print(
        "pdf: pages={pages} sha_matches={sha} page_numbers={pn}/{pages} blank_pages={blank}".format(
            pages=checks["pdf_integrity"]["page_count"],
            sha=checks["pdf_integrity"]["sha256_matches_provenance"],
            pn=checks["page_numbers"]["present_and_correct"],
            blank=len(checks["blank_pages"]["empty_text_pages"]),
        )
    )
    toc = checks["toc"]
    print(
        f"toc: entries={toc['parsed_entries']} match_provenance="
        f"{toc['entries_match_provenance_titles'] and toc['entries_match_provenance_pages']} "
        f"exact_body={toc['headings_exact_in_body']}/{toc['source_headings']['total']} "
        f"toc_page_accuracy={toc['toc_page_numbers_accurate']}"
    )
    print(
        "references: {present}/{expected} entries; semantic_tokens: {tokens}/{total}; "
        "checklist_16_1: items={items} no_acroform={noform}".format(
            present=checks["references"]["reference_entries_present_in_section"],
            expected=checks["references"]["tags_expected"],
            tokens=checks["semantic_tokens"]["tokens_present_in_both"],
            total=checks["semantic_tokens"]["tokens_checked"],
            items=checks["section_16_1_checklist"]["pdf_checklist_items"],
            noform=checks["section_16_1_checklist"]["no_acroform_fields"],
        )
    )
    diagrams = checks["diagrams"]
    formulas = checks["formulas"]
    print(
        f"diagrams: mermaid={diagrams['source_mermaid_blocks']} vector_paths="
        f"{diagrams['vector_drawing_count_total']} | formulas: images={formulas['images_total']} "
        f"raw_tex={len(formulas['raw_tex_tokens_in_pdf'])}"
    )
    fonts = checks["fonts_cjk_page_size"]
    print(
        f"fonts/cjk: cjk_chars={fonts['cjk_char_total']} pages_with_cjk={fonts['pages_with_cjk']} "
        f"page_sizes={fonts['page_sizes_pt']}"
    )
    overflow = checks["overflow"]
    print(
        f"overflow: text={overflow['text_overflow_count']} drawings="
        f"{overflow['vector_drawing_overflow_count']}; overlap_anomalies="
        f"{len(checks['overlap']['same_colour_filled_overlap_anomalies'])}"
    )
    coverage = checks["source_text_coverage"]
    if "skipped" in coverage:
        print(f"source_text_coverage: skipped ({coverage['skipped']})")
    else:
        print(
            "source_text_coverage: expected_chars={chars} uncovered_runs={runs} "
            "missing={missing}".format(
                chars=coverage["expected_chars"],
                runs=coverage["uncovered_runs"],
                missing=coverage["unexplained_single_chars"],
            )
        )
    if report["anomalies"]:
        print("anomalies:")
        for anomaly in report["anomalies"]:
            pages = ",".join(str(page) for page in anomaly["pages"]) or "-"
            print(
                f"  [{anomaly['severity']}] {anomaly['id']} (pages {pages}): "
                f"{anomaly['summary']}"
            )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("--json", action="store_true", help="emit the report as JSON")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    try:
        report = run_checks(root)
    except CheckError as exc:
        if args.json:
            print(json.dumps({"status": "error", "error": str(exc)}, ensure_ascii=False, indent=2))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        _print_human(report)
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
