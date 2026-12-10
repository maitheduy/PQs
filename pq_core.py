"""Tạo khóa, ký và xác minh gói tài liệu cục bộ."""
import hashlib
import json
import os
import re
import tempfile
import uuid
import zipfile
import zlib
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey, MLDSA65PublicKey,
)

MAX_DOCUMENT_SIZE = 500 * 1024 * 1024
MAX_MANIFEST_SIZE = 64 * 1024
PUBLIC_KEY_SIZE = 1952
SIGNATURE_SIZE = 3309
ALGORITHM = "ML-DSA-65"
VERSION = "1.0"
REQUIRED = {"manifest.json", "signature.bin", "pubkey.bin", "README.txt"}
FIELDS = {
    "format_version", "doc_id", "algorithm", "pubkey_fingerprint",
    "file_sha256", "signer_name", "timestamp_local",
}


@dataclass(frozen=True)
class PQStore:
    app_dir: Path

    @property
    def keys_dir(self):
        return self.app_dir / "keys"

    @property
    def trusted_file(self):
        return self.app_dir / "trusted_keys.json"


DEFAULT_STORE = PQStore(Path.home() / ".pq_signer_mldsa")


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


pubkey_fingerprint = sha256_bytes


def canonical_json(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def valid_fingerprint(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def _replace(path, write):
    path = Path(path)
    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            write(stream)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _key_path(fp, suffix, store):
    if not valid_fingerprint(fp):
        raise ValueError("Dấu vân tay khóa sai định dạng.")
    return store.keys_dir / (fp + suffix)


def create_keypair(name, password, store=DEFAULT_STORE):
    if not name.strip() or not password:
        raise ValueError("Cần tên người ký và mật khẩu.")
    key = MLDSA65PrivateKey.generate()
    pub = key.public_key().public_bytes_raw()
    fp = pubkey_fingerprint(pub)
    store.keys_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    key_bytes = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password.encode("utf-8")),
    )
    _replace(_key_path(fp, ".private.pem", store), lambda f: f.write(key_bytes))
    _replace(_key_path(fp, ".pub.bin", store), lambda f: f.write(pub))
    metadata = canonical_json({"name": name.strip(), "fingerprint": fp})
    _replace(_key_path(fp, ".meta.json", store), lambda f: f.write(metadata))
    return fp


def list_keys(store=DEFAULT_STORE):
    return [json.loads(path.read_bytes())
            for path in sorted(store.keys_dir.glob("*.meta.json"))]


def load_pubkey(fp, store=DEFAULT_STORE):
    pub = _key_path(fp, ".pub.bin", store).read_bytes()
    if len(pub) != PUBLIC_KEY_SIZE or pubkey_fingerprint(pub) != fp:
        raise ValueError("Khóa công khai không khớp dấu vân tay.")
    return pub


def get_trusted(store=DEFAULT_STORE):
    try:
        data = json.loads(store.trusted_file.read_bytes())
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict) or any(
        not valid_fingerprint(fp) or not isinstance(entry, dict)
        or not isinstance(entry.get("verified_name"), str)
        for fp, entry in data.items()
    ):
        raise ValueError("Kho khóa tin cậy sai cấu trúc.")
    return data


def add_trusted(pub, verified_name, store=DEFAULT_STORE):
    if len(pub) != PUBLIC_KEY_SIZE or not verified_name.strip():
        raise ValueError("Khóa công khai hoặc tên xác thực không hợp lệ.")
    MLDSA65PublicKey.from_public_bytes(pub)
    fp = pubkey_fingerprint(pub)
    trusted = get_trusted(store)
    trusted[fp] = {"verified_name": verified_name.strip()}
    store.app_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    _replace(store.trusted_file, lambda f: f.write(canonical_json(trusted)))
    return fp


def _document_name_ok(name):
    return (bool(name) and name not in REQUIRED
            and "/" not in name and chr(92) not in name
            and Path(name).suffix.lower() in {".pdf", ".png", ".jpeg", ".jpg"})


def sign_bytes(file_bytes, file_name, signer_fp, password, store=DEFAULT_STORE,
               *, doc_id=None):
    if not _document_name_ok(file_name) or not 0 < len(file_bytes) <= MAX_DOCUMENT_SIZE:
        raise ValueError("Cần một ảnh PNG/JPEG hoặc PDF trong giới hạn kích thước.")
    doc_id = str(uuid.UUID(doc_id)) if doc_id is not None else str(uuid.uuid4())
    pub = load_pubkey(signer_fp, store)
    key = serialization.load_pem_private_key(
        _key_path(signer_fp, ".private.pem", store).read_bytes(),
        password.encode("utf-8"),
    )
    if not isinstance(key, MLDSA65PrivateKey) or key.public_key().public_bytes_raw() != pub:
        raise ValueError("Khóa riêng và khóa công khai không cùng cặp.")
    meta = json.loads(_key_path(signer_fp, ".meta.json", store).read_bytes())
    manifest = canonical_json({
        "format_version": VERSION,
        "doc_id": doc_id,
        "algorithm": ALGORITHM,
        "pubkey_fingerprint": signer_fp,
        "file_sha256": sha256_bytes(file_bytes),
        "signer_name": meta["name"],
        "timestamp_local": datetime.now().astimezone().isoformat(),
    })
    if len(manifest) > MAX_MANIFEST_SIZE:
        raise ValueError("Bản kê quá lớn.")
    return manifest, key.sign(manifest), pub, file_bytes, file_name


def export_package(out_zip, manifest_bytes, signature, pub, file_bytes, file_name):
    if not _document_name_ok(file_name):
        raise ValueError("Tên tài liệu không hợp lệ.")
    def write(stream):
        with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("manifest.json", manifest_bytes)
            archive.writestr("signature.bin", signature)
            archive.writestr("pubkey.bin", pub)
            archive.writestr("README.txt", "Xác minh bằng PQ Signer hoặc cli_verify.py.")
            archive.writestr(file_name, file_bytes)
    _replace(out_zip, write)


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Bản kê chứa tên trường trùng.")
    return result


def _parse_manifest(raw):
    manifest = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    if not isinstance(manifest, dict) or not FIELDS <= manifest.keys():
        raise ValueError("Bản kê phải là đối tượng JSON có đủ các trường bắt buộc.")
    if any(not isinstance(manifest[field], str) for field in FIELDS):
        raise ValueError("Các trường bắt buộc của bản kê phải là chuỗi.")
    if manifest["format_version"] != VERSION or manifest["algorithm"] != ALGORITHM:
        raise ValueError("Phiên bản hoặc thuật toán không được hỗ trợ.")
    if not all(valid_fingerprint(manifest[field])
               for field in ("pubkey_fingerprint", "file_sha256")):
        raise ValueError("Giá trị SHA-256 sai định dạng.")
    uuid.UUID(manifest["doc_id"])
    datetime.fromisoformat(manifest["timestamp_local"])
    return manifest


def _hash_document(stream):
    digest = hashlib.sha256()
    remaining = MAX_DOCUMENT_SIZE
    while chunk := stream.read(min(1024 * 1024, remaining + 1)):
        remaining -= len(chunk)
        if remaining < 0:
            raise ValueError("Tài liệu vượt giới hạn.")
        digest.update(chunk)
    return digest.hexdigest()


def verify_package(zip_path, expected_fp=None, store=DEFAULT_STORE):
    result = dict(status="structure_error", trusted_name=None, claimed_name=None,
                  fingerprint=None, doc_id=None, message="")
    if expected_fp is not None and not valid_fingerprint(expected_fp):
        return dict(result, message="Dấu vân tay kỳ vọng phải gồm 64 ký tự hex thường.")
    try:
        with zipfile.ZipFile(zip_path) as archive:
            entries = archive.infolist()
            names = {info.filename for info in entries}
            if len(entries) != 5 or len(names) != 5 or not REQUIRED <= names:
                raise ValueError("Gói phải chứa bốn mục phụ và đúng một tài liệu.")
            name = (names - REQUIRED).pop()
            if not _document_name_ok(name):
                raise ValueError("Tên tài liệu không hợp lệ.")
            sizes = {info.filename: info.file_size for info in entries}
            if (not 0 < sizes[name] <= MAX_DOCUMENT_SIZE
                    or not 0 < sizes["manifest.json"] <= MAX_MANIFEST_SIZE
                    or sizes["README.txt"] > 64 * 1024
                    or sizes["pubkey.bin"] != PUBLIC_KEY_SIZE
                    or sizes["signature.bin"] != SIGNATURE_SIZE):
                raise ValueError("Kích thước thành phần trong gói không hợp lệ.")
            raw = archive.read("manifest.json")
            manifest = _parse_manifest(raw)
            pub = archive.read("pubkey.bin")
            signature = archive.read("signature.bin")
            fp = pubkey_fingerprint(pub)
            try:
                MLDSA65PublicKey.from_public_bytes(pub).verify(signature, raw)
            except InvalidSignature:
                return dict(result, status="invalid_signature",
                            message="Chữ ký không khớp bản kê và khóa đi kèm.")
            if fp != manifest["pubkey_fingerprint"] or (
                expected_fp is not None and fp != expected_fp
            ):
                return dict(result, status="pubkey_mismatch", fingerprint=fp,
                            message="Dấu vân tay khóa không khớp.")
            with archive.open(name) as stream:
                document_sha = _hash_document(stream)
            if document_sha != manifest["file_sha256"]:
                return dict(result, status="file_modified", fingerprint=fp,
                            message="Tài liệu không khớp SHA-256 trong bản kê.")
    except (ValueError, OSError, RuntimeError, zipfile.BadZipFile, EOFError,
            zlib.error, RecursionError) as error:
        return dict(result, message=f"Gói không đọc được: {error}")

    result.update(fingerprint=fp, doc_id=manifest["doc_id"],
                  claimed_name=manifest["signer_name"])
    try:
        trusted = get_trusted(store).get(fp)
    except (ValueError, OSError, RecursionError) as error:
        return dict(result, status="trust_store_error",
                    message=f"Không đọc được kho khóa tin cậy: {error}")
    if trusted is None:
        return dict(result, status="valid_untrusted",
                    message="Chữ ký hợp lệ. Danh tính người ký chưa được xác nhận.")
    return dict(result, status="valid_trusted", trusted_name=trusted["verified_name"],
                message="Chữ ký hợp lệ. Khóa khớp với danh tính trong kho tin cậy.")
