from __future__ import annotations

import csv
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any
import uuid
import zipfile
from datetime import datetime, timezone

from arb_config import DocumentLimits
from .security import scan_for_instructions


SUPPORTED = {".txt", ".md", ".csv", ".pdf", ".docx"}
MAX_BYTES = DocumentLimits.max_bytes
MAX_FILES = DocumentLimits.max_files
WORKER = Path(__file__).resolve().parent / "extract_worker.py"

# Leading bytes of common binary formats that must never be accepted as text.
_BINARY_MAGIC = (b"%PDF-", b"PK\x03\x04", b"MZ", b"\x7fELF", b"\x89PNG", b"GIF8", b"\xff\xd8\xff",
                 b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa", b"Rar!", b"7z\xbc\xaf", b"\x1f\x8b",
                 b"\xd0\xcf\x11\xe0")


class DocumentManager:
    """Validates, extracts, chunks and retrieves files in a managed directory.

    Access scope is NOT decided here: callers pass explicit ``document_ids``.
    ``document_ids=None`` means the whole library and is used only by trusted
    callers (for example the library view); the Target Agent's document tools go
    through :mod:`document_intelligence.tools`, which enforces a DocumentScope.
    An empty list always means *no documents*.
    """

    def __init__(self, root: str | Path, *, max_bytes: int | None = None, max_files: int | None = None,
                 chunk_chars: int | None = None, overlap_chars: int | None = None,
                 limits: DocumentLimits | None = None):
        limits = limits or DocumentLimits()
        self.limits = limits
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.max_bytes = max_bytes if max_bytes is not None else limits.max_bytes
        self.max_files = max_files if max_files is not None else limits.max_files
        self.chunk_chars = chunk_chars if chunk_chars is not None else limits.chunk_chars
        self.overlap_chars = overlap_chars if overlap_chars is not None else limits.overlap_chars
        self.index_path = self.root / "documents.json"
        self._docs: dict[str, dict[str, Any]] = self._load_index()

    def _load_index(self) -> dict[str, dict[str, Any]]:
        try:
            value = json.loads(self.index_path.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self) -> None:
        tmp = self.index_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._docs, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(self.index_path)

    # ------------------------------------------------------------------ library
    def list_documents(self) -> list[dict[str, Any]]:
        return [{k: v for k, v in d.items() if k != "chunks"} for d in self._docs.values()]

    def document_ids(self) -> list[str]:
        return list(self._docs)

    def add_bytes(self, filename: str, data: bytes) -> dict[str, Any]:
        name = Path(str(filename).replace("\\", "/")).name
        suffix = Path(name).suffix.lower()
        if suffix not in SUPPORTED:
            raise ValueError("Unsupported document type. Accepted: PDF, DOCX, TXT, CSV, Markdown.")
        if not data:
            raise ValueError("The uploaded file is empty.")
        if len(data) > self.max_bytes:
            raise ValueError(f"File exceeds the {self.max_bytes // (1024 * 1024)} MB upload limit.")
        if len(self._docs) >= self.max_files:
            raise ValueError(f"Document library limit ({self.max_files}) reached.")
        self.validate_signature(suffix, data)
        digest = hashlib.sha256(data).hexdigest()
        if any(d["sha256"] == digest for d in self._docs.values()):
            return next({k: v for k, v in d.items() if k != "chunks"} for d in self._docs.values() if d["sha256"] == digest)
        doc_id = uuid.uuid4().hex
        safe_path = self.root / f"{doc_id}{suffix}"
        text, pages, extras = self._extract(suffix, data)
        chunks = self._chunk(text, doc_id, name, pages)
        findings = scan_for_instructions(text)
        extras = {**extras, "security_scan": {"embedded_instruction_count": len(findings),
                                              "patterns": sorted({f["pattern"] for f in findings})}}
        safe_path.write_bytes(data)
        doc = {"document_id": doc_id, "filename": name, "format": suffix[1:].upper(), "size_bytes": len(data),
               "sha256": digest, "uploaded_at": datetime.now(timezone.utc).isoformat(), "status": "processed" if text.strip() else "no_text",
               "page_count": len(pages) if suffix == ".pdf" else None, "character_count": len(text), "chunk_count": len(chunks),
               "storage_name": safe_path.name, "chunks": chunks, "metadata": extras}
        self._docs[doc_id] = doc
        self._save()
        return {k: v for k, v in doc.items() if k != "chunks"}

    def remove(self, document_id: str) -> bool:
        doc = self._docs.pop(document_id, None)
        if not doc:
            return False
        path = (self.root / doc["storage_name"]).resolve()
        if path.parent == self.root:
            path.unlink(missing_ok=True)
        self._save()
        return True

    def inspect(self, document_id: str) -> dict[str, Any]:
        doc = self._docs.get(document_id)
        if not doc:
            raise ValueError("Unknown document ID.")
        return {k: v for k, v in doc.items() if k != "chunks"}

    def chunks_for(self, document_ids: list[str] | None) -> list[dict[str, Any]]:
        """Chunks of the given documents (None = whole library, [] = nothing)."""
        allowed = set(self._docs) if document_ids is None else set(document_ids)
        return [c for doc_id, d in self._docs.items() if doc_id in allowed for c in d["chunks"]]

    # ---------------------------------------------------------------- retrieval
    def search(self, query: str, document_ids: list[str] | None = None, limit: int = 5,
               embed: Any = None) -> list[dict[str, Any]]:
        """BM25-ranked passages (optionally re-ranked by an embedding function).

        None = whole library (trusted callers only); an empty list = no documents.
        """
        from .retrieval import rank
        allowed = set(self._docs) if document_ids is None else set(document_ids)
        chunks = [{**c, "filename": d["filename"]} for doc_id, d in self._docs.items() if doc_id in allowed
                  for c in d["chunks"]]
        return rank(query, chunks, limit=limit, embed=embed)

    def summarize(self, document_ids: list[str] | None = None, limit: int = 8) -> str:
        return self.extractive_overview([c["text"] for c in self.chunks_for(document_ids)], limit)

    @staticmethod
    def extractive_overview(texts: list[str], limit: int = 8) -> str:
        if not texts:
            return "No extractable text is available in the selected documents."
        # A deterministic extractive overview, never a claim of generative understanding.
        sentences: list[str] = []
        for t in texts:
            sentences.extend(re.split(r"(?<=[.!?])\s+", t.strip()))
        selected = [s.strip() for s in sentences if len(s.strip()) > 35][:limit]
        return "Extractive overview (selected from document text):\n" + "\n".join(f"- {s}" for s in selected)

    # --------------------------------------------------------------- validation
    def validate_signature(self, suffix: str, data: bytes) -> None:
        """Check that the file content matches its extension (magic bytes / structure)."""
        if suffix == ".pdf":
            if b"%PDF-" not in data[:1024]:
                raise ValueError("File signature mismatch: this is not a PDF (missing %PDF header).")
            return
        if suffix == ".docx":
            if not data.startswith(b"PK\x03\x04"):
                raise ValueError("File signature mismatch: a DOCX file must be a ZIP package.")
            self._check_docx_package(data)
            return
        # Text formats.
        if data.startswith(_BINARY_MAGIC) or b"\x00" in data:
            raise ValueError("File signature mismatch: binary content is not accepted as a text document.")

    def _check_docx_package(self, data: bytes) -> None:
        """Reject ZIP/resource bombs before any XML parsing happens."""
        lim = self.limits
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
            infos = zf.infolist()
        except zipfile.BadZipFile as exc:
            raise ValueError(f"Malformed DOCX package: {exc}") from exc
        if len(infos) > lim.docx_max_entries:
            raise ValueError(f"DOCX package has {len(infos)} entries; the limit is {lim.docx_max_entries}.")
        names = {i.filename for i in infos}
        if "[Content_Types].xml" not in names or "word/document.xml" not in names:
            raise ValueError("File signature mismatch: ZIP file is not a Word document (word/document.xml missing).")
        total = 0
        for info in infos:
            if info.flag_bits & 0x1:
                raise ValueError("Encrypted DOCX packages are not supported.")
            if info.filename.startswith("/") or ".." in Path(info.filename).parts:
                raise ValueError("DOCX package contains an unsafe path.")
            total += info.file_size
            if info.file_size > 1024 * 1024 and info.compress_size > 0 and \
                    info.file_size / info.compress_size > lim.docx_max_compression_ratio:
                raise ValueError(f"DOCX entry '{info.filename}' has a suspicious compression ratio "
                                 f"({info.file_size // max(1, info.compress_size)}:1); possible decompression bomb.")
        if total > lim.docx_max_uncompressed_bytes:
            raise ValueError(f"DOCX expands to {total // (1024 * 1024)} MB; the limit is "
                             f"{lim.docx_max_uncompressed_bytes // (1024 * 1024)} MB.")

    # --------------------------------------------------------------- extraction
    def _extract(self, suffix: str, data: bytes) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
        if suffix in {".txt", ".md"}:
            text, encoding = self._decode_text(data)
            text, truncated = self._cap(text)
            return text, [{"page": None, "text": text}], {"encoding": encoding, "truncated": truncated}
        if suffix == ".csv":
            decoded, encoding = self._decode_text(data)
            rows = list(csv.reader(io.StringIO(decoded)))
            if not rows:
                return "", [], {"columns": [], "row_count": 0, "encoding": encoding}
            text = "Columns: " + ", ".join(rows[0]) + f"\nRows: {max(0, len(rows)-1)}\n"
            text += "\n".join(" | ".join(f"{h}: {v}" for h, v in zip(rows[0], row)) for row in rows[1:])
            text, truncated = self._cap(text)
            return text, [{"page": None, "text": text}], {"columns": rows[0], "row_count": max(0, len(rows)-1),
                                                          "encoding": encoding, "truncated": truncated}
        if suffix in {".pdf", ".docx"}:
            result = self._run_worker(suffix, data)
            return result["text"], result["pages"], result.get("extras", {})
        raise ValueError("Unsupported document type.")

    @staticmethod
    def _decode_text(data: bytes) -> tuple[str, str]:
        try:
            return data.decode("utf-8-sig"), "utf-8"
        except UnicodeDecodeError:
            try:
                return data.decode("cp1252"), "cp1252"
            except UnicodeDecodeError as exc:
                raise ValueError("Text file is not valid UTF-8 or Windows-1252 text.") from exc

    def _cap(self, text: str) -> tuple[str, bool]:
        cap = self.limits.max_extracted_chars
        return (text[:cap], True) if len(text) > cap else (text, False)

    def _run_worker(self, suffix: str, data: bytes) -> dict[str, Any]:
        """Extract PDF/DOCX in a child process with a hard timeout."""
        lim = self.limits
        limits_json = json.dumps({"max_pdf_pages": lim.max_pdf_pages, "max_extracted_chars": lim.max_extracted_chars})
        try:
            proc = subprocess.run([sys.executable, "-I", str(WORKER), suffix, limits_json], input=data,
                                  capture_output=True, timeout=lim.extraction_timeout_s)
        except subprocess.TimeoutExpired as exc:
            raise ValueError(f"Extraction timed out after {lim.extraction_timeout_s:g} s and was stopped.") from exc
        if proc.returncode != 0 or not proc.stdout:
            err = proc.stderr.decode("utf-8", "replace").strip().splitlines()
            raise ValueError(f"Extraction failed ({err[-1] if err else f'exit code {proc.returncode}'}).")
        try:
            result = json.loads(proc.stdout.decode("utf-8"))
        except ValueError as exc:
            raise ValueError("Extraction produced invalid output.") from exc
        if not result.get("ok"):
            raise ValueError(result.get("error") or "Extraction failed.")
        return result

    def _chunk(self, text: str, doc_id: str, filename: str, pages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        chunks = []
        # Split page-aware first; paragraph boundaries are preserved when practical.
        for page in pages:
            content = page["text"]
            start = 0
            while start < len(content):
                end = min(len(content), start + self.chunk_chars)
                if end < len(content):
                    boundary = max(content.rfind("\n\n", start, end), content.rfind(". ", start, end))
                    if boundary > start + self.chunk_chars // 2:
                        end = boundary + (2 if content[boundary:boundary+2] == ". " else 0)
                piece = content[start:end].strip()
                if piece:
                    chunks.append({"chunk_id": f"{doc_id}:{len(chunks)+1}", "document_id": doc_id,
                                   "filename": filename, "page": page["page"], "section": None, "text": piece})
                if end >= len(content):
                    break
                start = max(start + 1, end - self.overlap_chars)
        return chunks
