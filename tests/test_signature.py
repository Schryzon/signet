from __future__ import annotations

import json

import pytest

from signet import crypto, signature
from signet.errors import Signature_Format_Error
from signet.keystore import Signet_Store


def make_signed_document(tmp_path, algorithm=crypto.ALGORITHM_ED25519):
    store = Signet_Store(tmp_path / "home")
    metadata = store.generate_key("Alice", algorithm, passphrase=b"secret")
    private_key = store.load_private_key(metadata.key_id, b"secret")

    document = tmp_path / "note.txt"
    document.write_bytes(b"hello world")

    record, signature_path = signature.create_signature(
        document,
        private_key,
        metadata.algorithm,
        metadata.key_id,
        "Alice",
    )
    return store, metadata, document, record, signature_path


def test_sign_and_verify_ed25519(tmp_path):
    store, metadata, document, _, signature_path = make_signed_document(tmp_path)

    result = signature.verify_file(
        document, signature_path, store.load_public_key(metadata.key_id)
    )

    assert result.status == signature.STATUS_VALID
    assert result.record["sha256"] == crypto.hash_bytes(b"hello world")


def test_sign_and_verify_rsa(tmp_path):
    store, metadata, document, _, signature_path = make_signed_document(
        tmp_path, crypto.ALGORITHM_RSA_PSS_SHA256
    )

    result = signature.verify_file(
        document, signature_path, store.load_public_key(metadata.key_id)
    )

    assert result.status == signature.STATUS_VALID


def test_tampered_document_is_detected(tmp_path):
    store, metadata, document, _, signature_path = make_signed_document(tmp_path)
    document.write_bytes(b"hello WORLD")

    result = signature.verify_file(
        document, signature_path, store.load_public_key(metadata.key_id)
    )

    assert result.status == signature.STATUS_FILE_MODIFIED


def test_tampered_metadata_is_detected(tmp_path):
    store, metadata, document, _, signature_path = make_signed_document(tmp_path)

    data = json.loads(signature_path.read_text(encoding="utf-8"))
    data["signer"] = "Mallory"
    signature_path.write_text(json.dumps(data), encoding="utf-8")

    result = signature.verify_file(
        document, signature_path, store.load_public_key(metadata.key_id)
    )

    assert result.status == signature.STATUS_SIGNATURE_INVALID


def test_wrong_public_key_is_detected(tmp_path):
    store, _, document, _, signature_path = make_signed_document(tmp_path)
    other = store.generate_key("Mallory", passphrase=b"secret")

    result = signature.verify_file(
        document, signature_path, store.load_public_key(other.key_id)
    )

    assert result.status == signature.STATUS_SIGNATURE_INVALID


def test_missing_document_is_detected(tmp_path):
    store, metadata, document, _, signature_path = make_signed_document(tmp_path)
    document.unlink()

    result = signature.verify_file(
        document, signature_path, store.load_public_key(metadata.key_id)
    )

    assert result.status == signature.STATUS_FILE_MISSING


def test_load_signature_rejects_bad_format(tmp_path):
    bad = tmp_path / "bad.sig"
    bad.write_text("{}", encoding="utf-8")

    with pytest.raises(Signature_Format_Error):
        signature.load_signature(bad)


def test_canonical_payload_is_deterministic():
    record = {
        "format": signature.SIGNATURE_FORMAT,
        "version": signature.SIGNATURE_VERSION,
        "algorithm": crypto.ALGORITHM_ED25519,
        "key_id": "0123456789abcdef",
        "signer": "Alice",
        "file": "note.txt",
        "file_size": 11,
        "sha256": "abc",
        "created_at": "2026-01-01T00:00:00+00:00",
    }

    assert signature.canonical_payload(record) == signature.canonical_payload(record)

    changed = dict(record)
    changed["signer"] = "Mallory"
    assert signature.canonical_payload(record) != signature.canonical_payload(changed)


def test_default_signature_path_appends_suffix(tmp_path):
    _, _, document, _, signature_path = make_signed_document(tmp_path)

    assert signature_path.name == "note.txt.sig"
