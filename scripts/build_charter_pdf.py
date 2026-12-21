#!/usr/bin/env python3
"""Build the reviewed Charter V2.0.1 PDF from its reviewed Markdown source.

Deterministic pipeline: Markdown -> HTML (with generated TOC, Mermaid SVG
diagrams rendered by mermaid-cli with the ELK layout, LaTeX formulas rendered
by matplotlib mathtext) -> headless Google Chrome print-to-PDF -> page numbers
and PDF metadata via PyMuPDF -> provenance/QA JSON.

CJK text uses the macOS STHeiti Type 0 font stack (Chrome's PingFang SC
fallback emitted Type 3 fonts and corrupted two page-60 headings); TOC titles
preserve intra-word underscores; each Mermaid diagram is fitted to a single
page.

Requires host tools: Google Chrome, mermaid-cli (npx @mermaid-js/mermaid-cli),
Python markdown, matplotlib and PyMuPDF. Tool versions and commands are written
to the provenance record so the publication is reproducible and auditable.
"""

# ruff: noqa: E501

from __future__ import annotations

import argparse
import base64
import hashlib
import html as html_lib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import fitz
import markdown
import matplotlib
from matplotlib import mathtext

FENCE = chr(96) * 3
TOC_PAGE_PLACEHOLDER = "@@TOC_PAGE_%d@@"
BODY_MARKER = "BDREBODYSTARTMARKER"

# Mermaid layout config: ELK avoids overlapping subgraph backgrounds (the
# dagre default overlapped the Binary Repair / Runtime Mitigation clusters),
# and compact spacing keeps the lifecycle diagram on a single page.
MERMAID_CONFIG = {
    "layout": "elk",
    "flowchart": {
        "rankSpacing": 4,
        "nodeSpacing": 6,
        "padding": 2,
        "wrappingWidth": 260,
    },
    "themeVariables": {"fontSize": "18px"},
}
MERMAID_MAX_WIDTH_MM = 178.0
MERMAID_MAX_HEIGHT_MM = 238.0
PX_PER_MM = 96.0 / 25.4


class BuildError(RuntimeError):
    pass


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _strip_inline(text: str) -> str:
    value = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", text)
    value = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", value)
    value = value.replace("**", "").replace("__", "").replace("~~", "")
    value = value.replace(chr(96), "")
    # Strip single-character emphasis markers only when they act as delimiters;
    # intra-word underscores such as artifact_kind are literal text.
    value = re.sub(r"(?<!\w)[*_](?=\S)|(?<=\S)[*_](?!\w)", "", value)
    value = re.sub(r"<[^>]+>", "", value)
    return html_lib.unescape(value).strip()


def _headings(markdown_text: str, max_depth: int = 3) -> list[tuple[int, str]]:
    lines = markdown_text.splitlines()
    out: list[tuple[int, str]] = []
    in_fence = False
    for line in lines:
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
        if level <= max_depth:
            title = _strip_inline(match.group(2))
            if title:
                out.append((level, title))
    return out


def _protect_special_blocks(source: str, work: Path) -> tuple[str, list[dict]]:
    special: list[dict] = []

    def mermaid_sub(match: re.Match) -> str:
        index = len([item for item in special if item["kind"] == "mermaid"])
        body = match.group(1)
        mmd = work / f"mermaid-{index}.mmd"
        mmd.write_text(body, encoding="utf-8")
        special.append({"kind": "mermaid", "index": index, "path": mmd})
        return f"\n\n@@MERMAID_{index}@@\n\n"

    pattern = re.compile(FENCE + r"mermaid\n(.*?)" + FENCE, re.S)
    source = pattern.sub(mermaid_sub, source)

    def formula_sub(match: re.Match) -> str:
        index = len([item for item in special if item["kind"] == "formula"])
        tex = match.group(1).strip()
        special.append({"kind": "formula", "index": index, "tex": tex})
        return f"\n\n@@FORMULA_{index}@@\n\n"

    source = re.sub(r"\$\$(.*?)\$\$", formula_sub, source, flags=re.S)
    return source, special


def _fit_mermaid_svg(svg: str) -> str:
    """Give the SVG explicit dimensions so it fits one page without splitting."""
    match = re.search(r'viewBox="([^"]+)"', svg)
    if not match:
        raise BuildError("mermaid SVG has no viewBox")
    parts = [float(item) for item in re.split(r"[\s,]+", match.group(1).strip()) if item]
    if len(parts) != 4 or parts[2] <= 0 or parts[3] <= 0:
        raise BuildError(f"unexpected mermaid viewBox: {match.group(1)!r}")
    width, height = parts[2], parts[3]
    scale = min(
        MERMAID_MAX_WIDTH_MM * PX_PER_MM / width,
        MERMAID_MAX_HEIGHT_MM * PX_PER_MM / height,
    )
    display_width, display_height = width * scale, height * scale
    root = re.match(r"<svg\b[^>]*>", svg)
    if not root:
        raise BuildError("mermaid SVG root tag not found")
    root_tag = re.sub(r'\s(?:width|height)="[^"]*"', "", root.group(0))
    root_tag = root_tag.replace(
        "<svg",
        f'<svg width="{display_width:.2f}px" height="{display_height:.2f}px"',
        1,
    )
    root_tag = re.sub(
        r"max-width:\s*[0-9.]+px", f"max-width: {display_width:.2f}px", root_tag, count=1
    )
    return root_tag + svg[root.end() :]


def _render_mermaid(mmd: Path, out_svg: Path, mmdc: str, work: Path) -> str:
    config = work / "puppeteer-config.json"
    if not config.is_file():
        config.write_text(json.dumps({"args": ["--no-sandbox", "--disable-gpu"]}), encoding="utf-8")
    mermaid_config = work / "mermaid-config.json"
    mermaid_config.write_text(json.dumps(MERMAID_CONFIG, indent=2) + "\n", encoding="utf-8")
    proc = subprocess.run(
        [
            mmdc,
            "-i",
            str(mmd),
            "-o",
            str(out_svg),
            "-b",
            "white",
            "-w",
            "1400",
            "-H",
            "1000",
            "-p",
            str(config),
            "-c",
            str(mermaid_config),
        ],
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    if proc.returncode != 0 or not out_svg.is_file():
        raise BuildError(
            f"mermaid-cli failed for {mmd.name}: {(proc.stderr or proc.stdout)[-800:]}"
        )
    svg = out_svg.read_text(encoding="utf-8", errors="replace")
    svg = re.sub(r"<\?xml[^>]*\?>", "", svg)
    return _fit_mermaid_svg(svg)


def _render_formula(tex: str, out_png: Path) -> None:
    formula = tex.replace(r"\text{", r"\mathrm{").strip()
    if not formula.startswith("$"):
        formula = "$" + formula + "$"
    try:
        mathtext.math_to_image(formula, str(out_png), dpi=220, format="png", color="black")
    except Exception as exc:  # pragma: no cover - host formula renderer
        raise BuildError(f"matplotlib mathtext could not render formula: {exc}") from exc
    if not out_png.is_file() or out_png.stat().st_size == 0:
        raise BuildError("formula renderer produced no image")


CSS = """
@page { size: A4; margin: 18mm 15mm 20mm 15mm; }
* { box-sizing: border-box; }
body { font-family: "STHeiti", "Heiti SC", "Songti SC", sans-serif;
       font-size: 10.2pt; line-height: 1.58; color: #111; margin: 0; }
h1, h2, h3, h4 { font-family: "STHeiti", "Heiti SC", "Songti SC", sans-serif;
                 color: #0b2a4a; line-height: 1.3; page-break-after: avoid; }
h1 { font-size: 19pt; margin: 18pt 0 10pt; border-bottom: 1.2pt solid #0b2a4a; padding-bottom: 4pt; }
h2 { font-size: 15pt; margin: 15pt 0 8pt; }
h3 { font-size: 12.2pt; margin: 12pt 0 6pt; }
h4 { font-size: 10.8pt; margin: 10pt 0 5pt; }
p { margin: 5pt 0; text-align: justify; }
ul, ol { margin: 5pt 0 5pt 18pt; padding: 0; }
li { margin: 2pt 0; }
table { width: 100%; border-collapse: collapse; margin: 7pt 0; font-size: 7.6pt;
        line-height: 1.35; table-layout: auto; }
th, td { border: 0.5pt solid #8a97a6; padding: 2.4pt 3pt; vertical-align: top;
         word-break: break-word; overflow-wrap: anywhere; }
th { background: #e8eef5; font-weight: 600; }
tr { page-break-inside: avoid; }
pre { font-family: "SFMono-Regular", Menlo, Consolas, "STHeiti", "Heiti SC", monospace; font-size: 7.3pt;
      line-height: 1.35; background: #f4f6f8; border: 0.5pt solid #c9d2dc;
      padding: 5pt; white-space: pre-wrap; word-break: break-word; }
code { font-family: "SFMono-Regular", Menlo, Consolas, "STHeiti", "Heiti SC", monospace; font-size: 8.6pt; }
blockquote { border-left: 2.5pt solid #8aa4bd; margin: 6pt 0; padding: 2pt 8pt;
             color: #333; background: #f7f9fb; }
img { max-width: 100%; }
.mermaid-svg { text-align: center; margin: 8pt 0; page-break-inside: avoid;
               break-inside: avoid; }
.mermaid-svg svg { display: block; margin: 0 auto; max-width: 100%; height: auto; }
.formula { text-align: center; margin: 7pt 0; page-break-inside: avoid; }
.formula img { height: auto; max-width: 95%; }
.toc { page-break-after: always; }
.toc-title { text-align: center; border-bottom: 1.2pt solid #0b2a4a; }
.toc ul { list-style: none; margin: 0; padding: 0; }
.toc li { margin: 0; line-height: 1.34; font-size: 8.7pt; }
.toc li.lvl1 { margin-top: 4pt; font-size: 10pt; font-weight: 700; }
.toc li.lvl2 { margin-left: 12pt; font-weight: 600; }
.toc li.lvl3 { margin-left: 26pt; }
.toc a { color: #111; text-decoration: none; }
.toc .toc-row { display: flex; align-items: baseline; }
.toc .toc-text { flex: 1; }
.toc .toc-dots { flex: 0 1 auto; border-bottom: 0.4pt dotted #999; margin: 0 4pt; min-width: 8pt; }
.toc .toc-page { width: 2.6em; text-align: right; font-variant-numeric: tabular-nums; }
.body-marker { color: #f2f2f2; font-size: 3pt; line-height: 1; margin: 0; }
"""


def _build_html(
    source: str,
    headings: list[tuple[int, str]],
    special: list[dict],
    work: Path,
    mmdc: str,
    *,
    toc_pages: list[str] | None = None,
) -> str:
    processed, _ = _protect_special_blocks(source, work)
    rendered = markdown.markdown(
        processed,
        extensions=["tables", "fenced_code", "sane_lists", "md_in_html"],
        output_format="html5",
    )
    heading_index = 0
    toc_rows = []

    def heading_sub(match: re.Match) -> str:
        nonlocal heading_index
        level = int(match.group(1))
        inner = match.group(2)
        if heading_index < len(headings):
            title = headings[heading_index][1]
        else:
            title = _strip_inline(re.sub(r"<[^>]+>", "", inner))
        anchor = f"h-{heading_index}"
        level_text = re.sub(r"<[^>]+>", "", inner)
        rendered_tag = f'<h{level} id="{anchor}">{level_text}</h{level}>'
        if heading_index < len(toc_pages or []):
            page = toc_pages[heading_index]
        else:
            page = "0"
        toc_rows.append(
            f'<li class="lvl{level}"><div class="toc-row"><span class="toc-text">'
            f'<a href="#{anchor}">{html_lib.escape(title)}</a></span>'
            f'<span class="toc-dots"></span><span class="toc-page">{page}</span></div></li>'
        )
        heading_index += 1
        return rendered_tag

    rendered = re.sub(r"<h([1-6])>(.*?)</h\1>", heading_sub, rendered, flags=re.S)

    for item in special:
        if item["kind"] == "mermaid":
            svg = _render_mermaid(item["path"], work / f"mermaid-{item['index']}.svg", mmdc, work)
            block = f'<div class="mermaid-svg">{svg}</div>'
            placeholder = f"@@MERMAID_{item['index']}@@"
            rendered = rendered.replace(f"<p>{placeholder}</p>", block).replace(placeholder, block)
        else:
            png = work / f"formula-{item['index']}.png"
            _render_formula(item["tex"], png)
            encoded = base64.b64encode(png.read_bytes()).decode("ascii")
            block = f'<div class="formula"><img alt="formula" src="data:image/png;base64,{encoded}"></div>'
            placeholder = f"@@FORMULA_{item['index']}@@"
            rendered = rendered.replace(f"<p>{placeholder}</p>", block).replace(placeholder, block)
    toc = (
        '<div class="toc"><h1 class="toc-title">目录 / Contents</h1><ul>'
        + "".join(toc_rows)
        + "</ul></div>"
    )
    body = f'<div class="body-marker">{BODY_MARKER}</div>' + rendered
    return (
        '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
        "<title>BDRE Technical Charter V2.0.1</title><style>"
        + CSS
        + "</style></head><body>"
        + toc
        + body
        + "</body></html>"
    )


def _render_pdf(html_path: Path, pdf_path: Path, chrome: str, work: Path) -> None:
    if pdf_path.exists():
        pdf_path.unlink()
    proc = subprocess.run(
        [
            chrome,
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--no-pdf-header-footer",
            "--allow-file-access-from-files",
            "--virtual-time-budget=8000",
            f"--print-to-pdf={pdf_path}",
            html_path.as_uri(),
        ],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    if proc.returncode != 0 or not pdf_path.is_file():
        raise BuildError(f"Chrome PDF export failed: {(proc.stderr or proc.stdout)[-1000:]}")
    if pdf_path.stat().st_size < 10_000:
        raise BuildError("Chrome PDF export produced an unexpectedly small file")


def _locate_headings(
    pdf_path: Path, headings: list[tuple[int, str]]
) -> tuple[list[int], list[str], int]:
    doc = fitz.open(pdf_path)
    pages = [page.get_text() for page in doc]
    first_body = 0
    for index, text in enumerate(pages):
        if BODY_MARKER in text:
            first_body = index
            break
    page_numbers: list[int] = []
    missing: list[str] = []
    for _level, title in headings:
        needle = title[:32]
        found = None
        for index in range(first_body, len(pages)):
            if needle and needle in pages[index]:
                found = index + 1
                break
        if found is None:
            shorter = title[:12]
            for index in range(first_body, len(pages)):
                if shorter and shorter in pages[index]:
                    found = index + 1
                    break
        if found is None:
            missing.append(title)
            page_numbers.append(0)
        else:
            page_numbers.append(found)
    doc.close()
    return page_numbers, missing, first_body + 1


def _add_page_numbers(source_pdf: Path, output_pdf: Path) -> None:
    doc = fitz.open(source_pdf)
    total = len(doc)
    for index, page in enumerate(doc):
        for marker_rect in page.search_for(BODY_MARKER):
            page.add_redact_annot(marker_rect, fill=(1, 1, 1))
            page.apply_redactions()
        rect = page.rect
        text = f"Page {index + 1} of {total}"
        width = fitz.get_text_length(text, fontname="helv", fontsize=8)
        page.insert_text(
            (rect.width / 2 - width / 2, rect.height - 18),
            text,
            fontname="helv",
            fontsize=8,
            color=(0.3, 0.3, 0.3),
        )
    doc.set_metadata(
        {
            "title": "BDRE Technical Charter V2.0.1 (reviewed publication)",
            "author": "BDRE project",
            "subject": "BDRE Technical Charter V2.0.1 reviewed source publication",
            "keywords": "BDRE, charter, V2.0.1, binary defect repairing engine",
            "creator": "scripts/build_charter_pdf.py",
            "producer": "Google Chrome headless + PyMuPDF",
        }
    )
    doc.save(output_pdf, garbage=3, deflate=True)
    doc.close()


def _tool_version(command: list[str]) -> str | None:
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
        text = (proc.stdout or proc.stderr or "").strip().splitlines()
        return text[0].strip() if text else None
    except Exception:
        return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--provenance", required=True, type=Path)
    parser.add_argument("--work-dir", type=Path, default=None)
    parser.add_argument("--mmdc", default=None)
    parser.add_argument("--chrome", default=None)
    parser.add_argument("--toc-depth", type=int, default=3)
    args = parser.parse_args(argv)
    source_path = args.source.resolve()
    output_path = args.output.resolve()
    provenance_path = args.provenance.resolve()
    work = (args.work_dir or Path(tempfile.mkdtemp(prefix="bdre-charter-"))).resolve()
    work.mkdir(parents=True, exist_ok=True)
    mmdc = args.mmdc or shutil.which("mmdc")
    if not mmdc:
        candidates = sorted(Path.home().glob(".npm/_npx/*/node_modules/.bin/mmdc"))
        mmdc = str(candidates[0]) if candidates else None
    if not mmdc:
        raise BuildError("mermaid-cli mmdc not found; install @mermaid-js/mermaid-cli")
    chrome = args.chrome or "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    if not Path(chrome).is_file():
        chrome = shutil.which("google-chrome") or shutil.which("chromium") or chrome
    if not Path(chrome).is_file():
        raise BuildError("Google Chrome executable not found")
    source = source_path.read_text(encoding="utf-8")
    headings = _headings(source, args.toc_depth)
    if not headings:
        raise BuildError("no headings found in reviewed source")
    special_dir = work / "assets"
    special_dir.mkdir(parents=True, exist_ok=True)
    _, special = _protect_special_blocks(source, special_dir)

    toc_pages: list[str] = [str(item) for item in ([0] * len(headings))]
    html_path = work / "index.html"
    pdf_tmp = work / "draft.pdf"
    page_numbers: list[int] = []
    missing: list[str] = []
    first_body = 1
    for _attempt in range(4):
        html = _build_html(source, headings, special, special_dir, mmdc, toc_pages=toc_pages)
        html_path.write_text(html, encoding="utf-8")
        _render_pdf(html_path, pdf_tmp, chrome, work)
        page_numbers, missing, first_body = _locate_headings(pdf_tmp, headings)
        if page_numbers == [int(item) if item.isdigit() else 0 for item in toc_pages]:
            break
        toc_pages = [str(item) for item in page_numbers]
    else:
        raise BuildError("TOC page numbers did not converge")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    _add_page_numbers(pdf_tmp, output_path)
    doc = fitz.open(output_path)
    page_count = len(doc)
    fonts: set[str] = set()
    image_count = 0
    blank_pages: list[int] = []
    for index, page in enumerate(doc):
        for font in page.get_fonts():
            fonts.add(str(font[3]))
        image_count += len(page.get_images(full=True))
        if not page.get_text().strip():
            blank_pages.append(index + 1)
    doc.close()
    provenance = {
        "schema_version": 1,
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "source": {"path": str(source_path.name), "sha256": _sha256(source_path)},
        "pdf": {
            "path": str(output_path.name),
            "sha256": _sha256(output_path),
            "size_bytes": output_path.stat().st_size,
        },
        "pages": page_count,
        "headings": len(headings),
        "toc_entries": len(headings),
        "toc_pages": first_body - 1,
        "toc_page_numbers": {
            f"{level}:{title}": number
            for (level, title), number in zip(headings, page_numbers, strict=False)
        },
        "missing_heading_pages": missing,
        "blank_pages": blank_pages,
        "image_count": image_count,
        "fonts": sorted(fonts),
        "mermaid_diagrams": len([item for item in special if item["kind"] == "mermaid"]),
        "formulas": len([item for item in special if item["kind"] == "formula"]),
        "tools": {
            "chrome": _tool_version([chrome, "--version"]),
            "mermaid_cli": _tool_version([mmdc, "--version"]),
            "python": sys.version.split()[0],
            "markdown": markdown.__version__,
            "matplotlib": matplotlib.__version__,
            "pymupdf": fitz.__doc__.splitlines()[0] if fitz.__doc__ else None,
            "mmdc_path": mmdc,
        },
        "commands": {
            "chrome_print_to_pdf": "Google Chrome --headless=new --no-pdf-header-footer --print-to-pdf",
            "mermaid": (
                "mmdc -i <block>.mmd -o <block>.svg -b white -w 1400 -H 1000 "
                "-p puppeteer-config.json -c mermaid-config.json; SVG fitted to "
                "178mm x 238mm"
            ),
            "formula": "matplotlib.mathtext.math_to_image(tex, format=png, dpi=220)",
        },
        "mermaid_config": MERMAID_CONFIG,
        "diagram_fit": {
            "max_width_mm": MERMAID_MAX_WIDTH_MM,
            "max_height_mm": MERMAID_MAX_HEIGHT_MM,
        },
        "qa": {
            "toc_converged": True,
            "missing_heading_pages": missing,
            "blank_pages": blank_pages,
            "chinese_fonts_used": sorted(fonts),
            "mermaid_rendered": len([item for item in special if item["kind"] == "mermaid"]),
            "formulas_rendered": len([item for item in special if item["kind"] == "formula"]),
            "note": "Automated structural QA + sampled visual QA; final publication acceptance remains with M1/owner.",
        },
    }
    provenance_path.parent.mkdir(parents=True, exist_ok=True)
    provenance_path.write_text(
        json.dumps(provenance, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "output": str(output_path),
                "pages": page_count,
                "source_sha256": provenance["source"]["sha256"],
                "pdf_sha256": provenance["pdf"]["sha256"],
                "toc_pages": provenance["toc_pages"],
                "missing_heading_pages": missing,
                "blank_pages": blank_pages,
                "images": image_count,
                "provenance": str(provenance_path),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BuildError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        raise SystemExit(2) from exc
