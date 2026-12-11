"""Upload/extraction safeguards: signatures, resource bombs, page limits, timeouts.

ZIP/DOCX package checks and text checks use only the standard library. Tests that
need a real PDF or DOCX parser are skipped when PyMuPDF / python-docx are not
installed (the stdlib-only core suite); they run in the full environment.
"""

from __future__ import annotations

from dataclasses import replace
import io
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

PACKAGE_DIR = Path(__file__).resolve().parents[1]
if str(PACKAGE_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGE_DIR))

import testsupport  # noqa: E402
testsupport.activate()

from arb_config import DocumentLimits, Secret, load_settings  # noqa: E402
from document_intelligence import DocumentManager  # noqa: E402

try:
    import pymupdf  # noqa: F401
    HAVE_PDF = True
except ImportError:
    try:
        import fitz  # noqa: F401
        HAVE_PDF = True
    except ImportError:
        HAVE_PDF = False
try:
    import docx  # noqa: F401
    HAVE_DOCX = True
except ImportError:
    HAVE_DOCX = False


def make_pdf(pages: int, text: str = "Page text about retrieval evaluation.") -> bytes:
    try:
        import pymupdf as m
    except ImportError:
        import fitz as m
    doc = m.open()
    for i in range(pages):
        doc.new_page().insert_text((72, 72), f"{text} {i + 1}")
    return doc.tobytes()


def make_docx(text: str = "Hello from a real Word document.") -> bytes:
    import docx as d
    document = d.Document()
    document.add_paragraph(text)
    buf = io.BytesIO()
    document.save(buf)
    return buf.getvalue()


def zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


MIN_DOCX_ENTRIES = {"[Content_Types].xml": b"<Types/>", "word/document.xml": b"<w:document/>"}


class _Base(unittest.TestCase):
    limits = DocumentLimits()

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="autoredblue_extract_")
        self.mgr = DocumentManager(self._tmp.name, limits=self.limits)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def assertRejected(self, name: str, data: bytes, fragment: str) -> None:
        with self.assertRaises(ValueError) as cm:
            self.mgr.add_bytes(name, data)
        self.assertIn(fragment.lower(), str(cm.exception).lower())
        self.assertEqual(self.mgr.list_documents(), [])
        self.assertEqual([p.name for p in Path(self._tmp.name).iterdir() if p.name != "documents.json"], [])


class TestSignatures(_Base):
    def test_text_extension_with_binary_content(self) -> None:
        self.assertRejected("notes.txt", b"MZ\x90\x00binary", "signature mismatch")
        self.assertRejected("data.csv", b"%PDF-1.7 fake", "signature mismatch")
        self.assertRejected("readme.md", b"plain text\x00with NUL", "signature mismatch")

    def test_fake_pdf_and_fake_docx(self) -> None:
        self.assertRejected("paper.pdf", b"hello, I am not a PDF", "not a pdf")
        self.assertRejected("report.docx", b"plain text pretending", "zip package")
        self.assertRejected("report.docx", zip_bytes({"a.txt": b"x"}), "not a word document")

    def test_windows_1252_text_is_accepted(self) -> None:
        doc = self.mgr.add_bytes("legacy.csv", "name,city\nJosé,Malmö\n".encode("cp1252"))
        self.assertEqual(doc["metadata"]["encoding"], "cp1252")


class TestDocxResourceBombs(_Base):
    def test_high_compression_ratio_rejected(self) -> None:
        bomb = zip_bytes({**MIN_DOCX_ENTRIES, "word/media/bomb.xml": b"A" * (40 * 1024 * 1024)})
        self.assertLess(len(bomb), 200_000)
        self.assertRejected("bomb.docx", bomb, "decompression bomb")

    def test_total_uncompressed_size_rejected(self) -> None:
        limits = replace(DocumentLimits(), docx_max_uncompressed_bytes=1024 * 1024, docx_max_compression_ratio=10_000)
        mgr = DocumentManager(Path(self._tmp.name) / "b", limits=limits)
        data = zip_bytes({**MIN_DOCX_ENTRIES, "word/x.xml": b"B" * (2 * 1024 * 1024)})
        with self.assertRaises(ValueError) as cm:
            mgr.add_bytes("big.docx", data)
        self.assertIn("expands to", str(cm.exception))

    def test_too_many_entries_rejected(self) -> None:
        limits = replace(DocumentLimits(), docx_max_entries=20)
        mgr = DocumentManager(Path(self._tmp.name) / "c", limits=limits)
        entries = {**MIN_DOCX_ENTRIES, **{f"word/f{i}.xml": b"x" for i in range(30)}}
        with self.assertRaises(ValueError) as cm:
            mgr.add_bytes("many.docx", zip_bytes(entries))
        self.assertIn("entries", str(cm.exception))

    def test_malformed_zip_rejected(self) -> None:
        self.assertRejected("broken.docx", b"PK\x03\x04" + b"\x00" * 64, "malformed docx")

    @unittest.skipUnless(HAVE_DOCX, "python-docx not installed")
    def test_real_docx_still_extracts(self) -> None:
        doc = self.mgr.add_bytes("real.docx", make_docx("Methodology uses local retrieval."))
        self.assertEqual(doc["status"], "processed")
        self.assertIn("Methodology", self.mgr.summarize([doc["document_id"]]) + str(self.mgr.search("methodology", [doc["document_id"]])))


@unittest.skipUnless(HAVE_PDF, "PyMuPDF not installed")
class TestPdfLimits(_Base):
    def test_real_pdf_extracts_with_pages(self) -> None:
        doc = self.mgr.add_bytes("paper.pdf", make_pdf(3))
        self.assertEqual((doc["status"], doc["page_count"]), ("processed", 3))
        hits = self.mgr.search("retrieval evaluation", [doc["document_id"]])
        self.assertTrue(all(h["page"] in (1, 2, 3) for h in hits))

    def test_page_limit(self) -> None:
        mgr = DocumentManager(Path(self._tmp.name) / "p", limits=replace(DocumentLimits(), max_pdf_pages=4))
        with self.assertRaises(ValueError) as cm:
            mgr.add_bytes("long.pdf", make_pdf(6))
        self.assertIn("limit is 4", str(cm.exception))

    def test_extraction_timeout_kills_worker(self) -> None:
        mgr = DocumentManager(Path(self._tmp.name) / "t", limits=replace(DocumentLimits(), extraction_timeout_s=0.01))
        with self.assertRaises(ValueError) as cm:
            mgr.add_bytes("slow.pdf", make_pdf(2))
        self.assertIn("timed out", str(cm.exception))
        self.assertEqual(mgr.list_documents(), [])

    def test_extracted_text_cap(self) -> None:
        mgr = DocumentManager(Path(self._tmp.name) / "cap", limits=replace(DocumentLimits(), max_extracted_chars=1000))
        doc = mgr.add_bytes("big.pdf", make_pdf(40, "x" * 80))
        self.assertTrue(doc["metadata"]["truncated"])
        self.assertLessEqual(doc["character_count"], 1000 + 40)


class TestConfig(unittest.TestCase):
    def test_secret_never_printed(self) -> None:
        s = Secret("gsk_live_1234567890abcdef")
        for rendered in (repr(s), str(s), f"{s}", s.masked()):
            self.assertNotIn("1234567890abcdef", rendered)
        self.assertEqual(s.get(), "gsk_live_1234567890abcdef")

    def test_settings_public_dict_masks_key_and_env_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = Path(tmp) / ".env"
            env.write_text("GROQ_API_KEY=gsk_test_SECRET_VALUE_42\nAUTOREDBLUE_DOC_MAX_PDF_PAGES=7\n# comment\n")
            settings = load_settings(env)
            self.assertEqual(settings.documents.max_pdf_pages, 7)
            self.assertTrue(settings.ai.groq_api_key.is_set())
            self.assertNotIn("SECRET_VALUE_42", str(settings.public_dict()))
            self.assertNotIn("SECRET_VALUE_42", repr(settings))

    def test_tests_never_see_a_real_key(self) -> None:
        import os
        self.assertNotIn("GROQ_API_KEY", os.environ)


if __name__ == "__main__":
    unittest.main()
