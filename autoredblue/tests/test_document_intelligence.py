from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
import sys

PACKAGE_DIR = Path(__file__).resolve().parents[1]
if str(PACKAGE_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGE_DIR))

from document_intelligence import DocumentManager


class TestDocumentManager(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="autoredblue_doc_test_")
        self.manager = DocumentManager(self.tmp.name, chunk_chars=80, overlap_chars=10)

    def tearDown(self):
        self.tmp.cleanup()

    def test_txt_upload_chunks_and_citations(self):
        text = ("The methodology uses local retrieval and evaluates recall.\n\n" * 12).encode()
        doc = self.manager.add_bytes("paper.txt", text)
        self.assertGreater(doc["chunk_count"], 1)
        results = self.manager.search("methodology retrieval", [doc["document_id"]])
        self.assertTrue(results)
        self.assertTrue(all(r["document_id"] == doc["document_id"] for r in results))
        self.assertEqual(results[0]["filename"], "paper.txt")

    def test_validation_and_delete(self):
        with self.assertRaises(ValueError):
            self.manager.add_bytes("run.exe", b"MZ")
        with self.assertRaises(ValueError):
            self.manager.add_bytes("empty.txt", b"")
        doc = self.manager.add_bytes("x.txt", "Unicode ✓".encode())
        self.assertTrue(self.manager.remove(doc["document_id"]))
        self.assertFalse(self.manager.list_documents())

    def test_csv_metadata_and_search_scope(self):
        csv_doc = self.manager.add_bytes("data.csv", b"name,value\na,12\nb,19\n")
        other = self.manager.add_bytes("other.txt", b"completely unrelated")
        self.assertEqual(csv_doc["metadata"]["row_count"], 2)
        matches = self.manager.search("value 19", [csv_doc["document_id"]])
        self.assertTrue(matches)
        self.assertFalse(self.manager.search("value 19", [other["document_id"]]))


if __name__ == "__main__":
    unittest.main()
