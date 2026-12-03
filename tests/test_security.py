"""Adversarial security and negative tests for Signet."""

from __future__ import annotations

import base64
import json

import pytest

from signet import crypto, signature
from signet.cli import EXIT_ERROR, EXIT_FAIL, EXIT_OK, main
from signet.errors import Key_Load_Error, Signature_Format_Error, Signet_Error
from signet.keystore import Signet_Store


def _create_signed_fixture(tmp_path, algorithm=crypto.ALGORITHM_ED25519):
    store = Signet_Store(tmp_path / "home")
    rsa_bits = 2048 if algorithm == crypto.ALGORITHM_RSA_PSS_SHA256 else crypto.DEFAULT_RSA_BITS
    metadata = store.generate_key("Alice", algorithm, passphrase=b"strong-pass", rsa_bits=rsa_bits)
    private_key = store.load_private_key(metadata.key_id, b"strong-pass")

    document = tmp_path / "contract.txt"
    document.write_bytes(b"Agreement terms: deliver milestone 1 on schedule.\n")

    record, signature_path = signature.create_signature(
        document,
        private_key,
        metadata.algorithm,
        metadata.key_id,
        "Alice",
    )
    return store, metadata, document, record, signature_path


def test_streaming_hash_multi_chunk_file(tmp_path):
    store = Signet_Store(tmp_path / "home")
    metadata = store.generate_key("Alice", passphrase=b"pass")
    private_key = store.load_private_key(metadata.key_id, b"pass")

    payload = (b"Signet streaming integrity block\n" * 80_000)
    assert len(payload) > crypto.HASH_CHUNK_SIZE * 2

    document = tmp_path / "large.bin"
    document.write_bytes(payload)
    _, signature_path = signature.create_signature(
        document, private_key, metadata.algorithm, metadata.key_id, "Alice"
    )

    public_key = store.load_public_key(metadata.key_id)
    assert signature.verify_file(document, signature_path, public_key).status == signature.STATUS_VALID

    mutated = bytearray(payload)
    mutated[len(mutated) // 2] ^= 0x01
    document.write_bytes(bytes(mutated))
    assert signature.verify_file(document, signature_path, public_key).status == signature.STATUS_FILE_MODIFIED


def test_single_bit_flip_in_document_detected(tmp_path):
    store, metadata, document, _, signature_path = _create_signed_fixture(tmp_path)
    raw = bytearray(document.read_bytes())
    raw[0] ^= 0x01
    document.write_bytes(bytes(raw))

    result = signature.verify_file(
        document, signature_path, store.load_public_key(metadata.key_id)
    )
    assert result.status == signature.STATUS_FILE_MODIFIED


def test_signature_transplantation_between_files_rejected(tmp_path):
    store, metadata, _, _, signature_path = _create_signed_fixture(tmp_path)
    other_document = tmp_path / "other.txt"
    other_document.write_bytes(b"Different document contents.\n")

    result = signature.verify_file(
        other_document, signature_path, store.load_public_key(metadata.key_id)
    )
    assert result.status == signature.STATUS_FILE_MODIFIED


def test_single_bit_flip_in_signature_bytes_rejected(tmp_path):
    store, metadata, document, _, signature_path = _create_signed_fixture(tmp_path)
    data = json.loads(signature_path.read_text(encoding="utf-8"))
    sig_bytes = bytearray(base64.b64decode(data["signature"]))
    sig_bytes[-1] ^= 0x01
    data["signature"] = base64.b64encode(bytes(sig_bytes)).decode("ascii")
    signature_path.write_text(json.dumps(data), encoding="utf-8")

    result = signature.verify_file(
        document, signature_path, store.load_public_key(metadata.key_id)
    )
    assert result.status == signature.STATUS_SIGNATURE_INVALID


def test_corrupted_base64_signature_rejected_safely(tmp_path):
    store, metadata, document, _, signature_path = _create_signed_fixture(tmp_path)
    data = json.loads(signature_path.read_text(encoding="utf-8"))
    data["signature"] = "%%%not-valid-base64%%%"
    signature_path.write_text(json.dumps(data), encoding="utf-8")

    result = signature.verify_file(
        document, signature_path, store.load_public_key(metadata.key_id)
    )
    assert result.status == signature.STATUS_SIGNATURE_INVALID


@pytest.mark.parametrize(
    "field,new_value",
    [
        ("signer", "Mallory"),
        ("created_at", "2020-01-01T00:00:00+00:00"),
        ("file", "forged.txt"),
        ("key_id", "0000000000000000"),
        ("algorithm", crypto.ALGORITHM_RSA_PSS_SHA256),
    ],
)
def test_metadata_field_tampering_invalidates_signature(tmp_path, field, new_value):
    store, metadata, document, _, signature_path = _create_signed_fixture(tmp_path)
    data = json.loads(signature_path.read_text(encoding="utf-8"))
    data[field] = new_value
    signature_path.write_text(json.dumps(data), encoding="utf-8")

    result = signature.verify_file(
        document, signature_path, store.load_public_key(metadata.key_id)
    )
    assert result.status == signature.STATUS_SIGNATURE_INVALID


def test_cross_algorithm_key_confusion_rejected(tmp_path):
    store, _, document, _, signature_path = _create_signed_fixture(
        tmp_path, crypto.ALGORITHM_ED25519
    )
    rsa_meta = store.generate_key(
        "BobRSA", crypto.ALGORITHM_RSA_PSS_SHA256, passphrase=b"pass", rsa_bits=2048
    )

    result = signature.verify_file(
        document, signature_path, store.load_public_key(rsa_meta.key_id)
    )
    assert result.status == signature.STATUS_SIGNATURE_INVALID


def test_rsa_wrong_public_key_rejected(tmp_path):
    store, _, document, _, signature_path = _create_signed_fixture(
        tmp_path, crypto.ALGORITHM_RSA_PSS_SHA256
    )
    other_rsa = store.generate_key(
        "OtherRSA", crypto.ALGORITHM_RSA_PSS_SHA256, passphrase=b"pass", rsa_bits=2048
    )

    result = signature.verify_file(
        document, signature_path, store.load_public_key(other_rsa.key_id)
    )
    assert result.status == signature.STATUS_SIGNATURE_INVALID


def test_canonical_json_reordering_preserves_validity(tmp_path):
    store, metadata, document, _, signature_path = _create_signed_fixture(tmp_path)
    data = json.loads(signature_path.read_text(encoding="utf-8"))
    reversed_order = dict(reversed(list(data.items())))
    signature_path.write_text(
        json.dumps(reversed_order, indent=4, sort_keys=False), encoding="utf-8"
    )

    result = signature.verify_file(
        document, signature_path, store.load_public_key(metadata.key_id)
    )
    assert result.status == signature.STATUS_VALID


def test_public_key_file_substitution_detected(tmp_path):
    store, metadata, _, _, _ = _create_signed_fixture(tmp_path)
    store.trust_key(metadata.key_id, "verified in person")

    attacker_key = crypto.generate_private_key(crypto.ALGORITHM_ED25519)
    attacker_pem = crypto.serialize_public_key(attacker_key.public_key())
    store.public_key_path(metadata.key_id).write_bytes(attacker_pem)

    with pytest.raises(Key_Load_Error):
        store.load_public_key(metadata.key_id)

    attacker_fp = crypto.public_key_fingerprint(attacker_key.public_key())
    assert store.is_trusted(metadata.key_id, attacker_fp) is False


def test_private_key_encrypted_at_rest_with_pbes2(tmp_path):
    store = Signet_Store(tmp_path / "home")
    metadata = store.generate_key("Alice", passphrase=b"correct-horse-battery")
    private_pem = (store.keys_dir / f"{metadata.key_id}.priv.pem").read_bytes()

    assert b"BEGIN ENCRYPTED PRIVATE KEY" in private_pem
    with pytest.raises(Key_Load_Error):
        store.load_private_key(metadata.key_id, passphrase=None)
    with pytest.raises(Key_Load_Error):
        store.load_private_key(metadata.key_id, passphrase=b"wrong-passphrase")


def test_imported_public_only_key_cannot_sign(tmp_path):
    source = Signet_Store(tmp_path / "source")
    meta = source.generate_key("Alice", passphrase=b"pass")

    verifier = Signet_Store(tmp_path / "verifier")
    imported = verifier.import_public_key(source.export_public_key(meta.key_id), "Alice")

    with pytest.raises(Key_Load_Error):
        verifier.load_private_key(imported.key_id)


def test_malformed_signature_records_rejected(tmp_path):
    valid_base = {
        "format": signature.SIGNATURE_FORMAT,
        "version": signature.SIGNATURE_VERSION,
        "algorithm": crypto.ALGORITHM_ED25519,
        "key_id": "0123456789abcdef",
        "signer": "Alice",
        "file": "a.txt",
        "file_size": 10,
        "sha256": "a" * 64,
        "created_at": "2026-01-01T00:00:00+00:00",
        "signature": "AAAA",
    }

    cases = [
        {**valid_base, "version": 99},
        {**valid_base, "algorithm": "MD5-RSA"},
        {**valid_base, "file_size": -5},
        {**valid_base, "file_size": True},
        {**valid_base, "sha256": "not-a-hex-digest"},
        {**valid_base, "signature": ""},
    ]
    for idx, case in enumerate(cases):
        bad_path = tmp_path / f"bad_{idx}.sig"
        bad_path.write_text(json.dumps(case), encoding="utf-8")
        with pytest.raises(Signature_Format_Error):
            signature.load_signature(bad_path)


def test_key_id_path_traversal_rejected(tmp_path):
    store = Signet_Store(tmp_path / "home")
    with pytest.raises(Signet_Error):
        store._validate_key_id("../../etc/passwd")


def test_cli_json_output_remains_valid_when_untrusted_or_wrong_passphrase(
    tmp_path, monkeypatch, capsys
):
    home = tmp_path / "home"
    monkeypatch.setenv("SIGNET_PASSPHRASE", "secret")
    assert main(["keygen", "--home", str(home), "--name", "Alice"]) == EXIT_OK

    doc = tmp_path / "doc.txt"
    doc.write_bytes(b"confidential report")
    assert main(["sign", str(doc), "--key", "Alice", "--home", str(home)]) == EXIT_OK

    capsys.readouterr()
    code = main(["verify", str(doc), "--home", str(home), "--require-trusted", "--json"])
    captured = capsys.readouterr()
    assert code == EXIT_FAIL
    parsed = json.loads(captured.out)
    assert parsed["valid"] is True
    assert parsed["trusted"] is False

    monkeypatch.setenv("SIGNET_PASSPHRASE", "wrong-secret")
    assert main(["sign", str(doc), "--key", "Alice", "--home", str(home)]) == EXIT_ERROR
