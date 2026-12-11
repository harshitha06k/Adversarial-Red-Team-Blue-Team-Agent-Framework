"""Isolated PDF/DOCX text extraction worker.

Run by DocumentManager in a separate Python process (``python -I extract_worker.py
<suffix> <limits-json>`` with the file bytes on stdin). Running the parser in a child
process lets the parent enforce a hard wall-clock timeout: a malicious or
pathological file that hangs or bloats the parser is killed, and it cannot crash
the dashboard process.

Output: one JSON object on stdout:
  {"ok": true, "text": str, "pages": [{"page": int|None, "text": str}], "extras": {...}}
  {"ok": false, "error": str}

This file deliberately imports nothing from the project.
"""

from __future__ import annotations

import io
import json
import sys


def _limit_memory() -> None:
    """Best-effort address-space cap on POSIX (ignored where unsupported)."""
    try:
        import resource  # POSIX only
        soft = 1536 * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (soft, soft))
    except Exception:
        pass


def extract_pdf(data: bytes, limits: dict) -> dict:
    try:
        import pymupdf  # PyMuPDF >= 1.24
    except ImportError:
        try:
            import fitz as pymupdf  # older PyMuPDF
        except ImportError:
            return {"ok": False, "error": "PDF extraction requires PyMuPDF (pip install pymupdf)."}
    try:
        pdf = pymupdf.open(stream=data, filetype="pdf")
    except Exception as exc:
        return {"ok": False, "error": f"Could not open PDF: {exc}"}
    if pdf.is_encrypted:
        return {"ok": False, "error": "Encrypted PDFs are not supported; provide an unlocked copy."}
    if pdf.page_count > limits["max_pdf_pages"]:
        return {"ok": False, "error": f"PDF has {pdf.page_count} pages; the limit is {limits['max_pdf_pages']}."}
    pages, total, truncated = [], 0, False
    for i, page in enumerate(pdf):
        text = page.get_text("text")
        if total + len(text) > limits["max_extracted_chars"]:
            text = text[: max(0, limits["max_extracted_chars"] - total)]
            truncated = True
        total += len(text)
        pages.append({"page": i + 1, "text": text})
        if truncated:
            break
    if not any(p["text"].strip() for p in pages):
        return {"ok": False, "error": "This PDF contains no extractable text; scanned PDFs require OCR."}
    meta = pdf.metadata or {}
    return {"ok": True, "text": "\n".join(p["text"] for p in pages), "pages": pages,
            "extras": {"title": meta.get("title", ""), "page_count": pdf.page_count, "truncated": truncated}}


def extract_docx(data: bytes, limits: dict) -> dict:
    try:
        from docx import Document
    except ImportError:
        return {"ok": False, "error": "DOCX extraction requires python-docx (pip install python-docx)."}
    try:
        d = Document(io.BytesIO(data))
    except Exception as exc:
        return {"ok": False, "error": f"Could not open DOCX: {exc}"}
    lines, total, truncated = [], 0, False
    def add(line: str) -> bool:
        nonlocal total, truncated
        if total + len(line) > limits["max_extracted_chars"]:
            truncated = True
            return False
        lines.append(line)
        total += len(line) + 1
        return True
    for p in d.paragraphs:
        if p.text.strip():
            style = getattr(p.style, "name", "") or ""
            if not add((f"[{style}] " if style.startswith("Heading") else "") + p.text):
                break
    if not truncated:
        for table in d.tables:
            for row in table.rows:
                if not add(" | ".join(cell.text for cell in row.cells)):
                    break
            if truncated:
                break
    text = "\n".join(lines)
    return {"ok": True, "text": text, "pages": [{"page": None, "text": text}],
            "extras": {"paragraph_count": len(d.paragraphs), "table_count": len(d.tables), "truncated": truncated}}


def main() -> int:
    _limit_memory()
    suffix = sys.argv[1]
    limits = json.loads(sys.argv[2])
    data = sys.stdin.buffer.read()
    if suffix == ".pdf":
        result = extract_pdf(data, limits)
    elif suffix == ".docx":
        result = extract_docx(data, limits)
    else:
        result = {"ok": False, "error": f"Unsupported type for worker: {suffix}"}
    sys.stdout.write(json.dumps(result))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
