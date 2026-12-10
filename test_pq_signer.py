import io
import json
import tempfile
import unittest
import uuid
import zipfile
from pathlib import Path

import pymupdf
from PIL import Image, ImageDraw

import pq_core as core
from visual_mark import add_mark


def certificate(score):
    image = Image.new("RGB", (480, 260), "white")
    ImageDraw.Draw(image).text((30, 90), f"Score: {score}", fill="black")
    output = io.BytesIO()
    image.save(output, "PNG")
    return output.getvalue()


class SignerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.directory = Path(temporary.name)
        cls.store = core.PQStore(cls.directory / "store")
        cls.a = core.create_keypair("Tên tự khai A", "test-password-A", cls.store)
        cls.b = core.create_keypair("Tên tự khai B", "test-password-B", cls.store)
        core.add_trusted(core.load_pubkey(cls.a, cls.store), "Danh tính A", cls.store)
        cls.original = cls.directory / "original.zip"
        cls.untrusted = cls.directory / "untrusted.zip"
        for path, fp, password in [(cls.original, cls.a, "test-password-A"),
                                   (cls.untrusted, cls.b, "test-password-B")]:
            core.export_package(path, *core.sign_bytes(
                certificate("41/42"), "certificate.png", fp, password, cls.store))

    def verify(self, path, expected=None):
        return core.verify_package(path, expected, self.store)

    def modified(self, member, data):
        path = self.directory / "modified.zip"
        with zipfile.ZipFile(self.original) as source, zipfile.ZipFile(path, "w") as output:
            for name in source.namelist():
                output.writestr(name, data if name == member else source.read(name))
        return path

    def test_trusted(self):
        result = self.verify(self.original, self.a)
        self.assertEqual(result["status"], "valid_trusted")
        self.assertEqual(result["trusted_name"], "Danh tính A")
        self.assertEqual(result["claimed_name"], "Tên tự khai A")

    def test_score_changed(self):
        path = self.modified("certificate.png", certificate("42/42"))
        self.assertEqual(self.verify(path, self.a)["status"], "file_modified")

    def test_manifest_changed(self):
        with zipfile.ZipFile(self.original) as archive:
            manifest = json.loads(archive.read("manifest.json"))
        manifest["signer_name"] = "Tên đã bị sửa"
        path = self.modified("manifest.json", core.canonical_json(manifest))
        self.assertEqual(self.verify(path)["status"], "invalid_signature")

    def test_wrong_expected_key(self):
        self.assertEqual(self.verify(self.untrusted, self.a)["status"], "pubkey_mismatch")

    def test_untrusted(self):
        result = self.verify(self.untrusted)
        self.assertEqual(result["status"], "valid_untrusted")
        self.assertIsNone(result["trusted_name"])

    def test_malformed_manifest(self):
        with zipfile.ZipFile(self.original) as archive:
            manifest = json.loads(archive.read("manifest.json"))
        manifest["file_sha256"] = "z" * 64
        for bad in (b"[]", bytes([255]), core.canonical_json(manifest)):
            with self.subTest(bad=bad):
                self.assertEqual(self.verify(self.modified("manifest.json", bad))["status"],
                                 "structure_error")

    def test_bad_crc(self):
        replacement = certificate("41/42")
        path = self.modified("certificate.png", replacement)
        raw = path.read_bytes()
        index = raw.index(replacement)
        data = bytearray(raw)
        data[index] ^= 1
        path.write_bytes(data)
        self.assertEqual(self.verify(path)["status"], "structure_error")

    def test_visible_marks_signed(self):
        with pymupdf.open() as pdf:
            pdf.new_page().insert_text((40, 50), "Certificate 41/42")
            sources = [(certificate("41/42"), "certificate.png"),
                       (pdf.tobytes(), "certificate.pdf")]
        for data, name in sources:
            with self.subTest(name=name):
                doc_id = str(uuid.uuid4())
                marked, marked_name = add_mark(data, name, doc_id)
                self.assertNotEqual(marked, data)
                if name.endswith(".pdf"):
                    with pymupdf.open(stream=marked, filetype="pdf") as pdf:
                        self.assertEqual(len(pdf), 2)
                        self.assertIn(doc_id, pdf[-1].get_text())
                else:
                    with Image.open(io.BytesIO(marked)) as image:
                        self.assertGreater(image.height, 260)
                path = self.directory / "marked.zip"
                core.export_package(path, *core.sign_bytes(
                    marked, marked_name, self.a, "test-password-A", self.store, doc_id=doc_id))
                result = self.verify(path, self.a)
                self.assertEqual(result["status"], "valid_trusted")
                self.assertEqual(result["doc_id"], doc_id)


if __name__ == "__main__":
    unittest.main(verbosity=2)
