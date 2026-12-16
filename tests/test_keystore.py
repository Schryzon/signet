from __future__ import annotations

import pytest

from signet import crypto
from signet.errors import Key_Load_Error, Signet_Error
from signet.keystore import Signet_Store


def make_store(tmp_path) -> Signet_Store:
    return Signet_Store(tmp_path / "signet-home")


def test_generate_key_and_list(tmp_path):
    store = make_store(tmp_path)
    metadata = store.generate_key("Alice", passphrase=b"secret")

    assert metadata.has_private is True
    assert metadata.private_encrypted is True
    assert len(store.list_keys()) == 1

    public_key = store.load_public_key(metadata.key_id)
    assert crypto.public_key_fingerprint(public_key) == metadata.fingerprint


def test_public_key_path_exists(tmp_path):
    store = make_store(tmp_path)
    metadata = store.generate_key("Alice", passphrase=b"secret")

    path = store.public_key_path(metadata.key_id)

    assert path.exists()
    assert path.name == f"{metadata.key_id}.pub.pem"


def test_load_private_key_with_passphrase(tmp_path):
    store = make_store(tmp_path)
    metadata = store.generate_key("Alice", passphrase=b"secret")

    private_key = store.load_private_key(metadata.key_id, b"secret")
    assert crypto.algorithm_for_key(private_key) == metadata.algorithm


def test_load_private_key_wrong_passphrase(tmp_path):
    store = make_store(tmp_path)
    metadata = store.generate_key("Alice", passphrase=b"secret")

    with pytest.raises(Key_Load_Error):
        store.load_private_key(metadata.key_id, b"wrong")


def test_duplicate_name_rejected(tmp_path):
    store = make_store(tmp_path)
    store.generate_key("Alice", passphrase=b"secret")

    with pytest.raises(Signet_Error):
        store.generate_key("alice", passphrase=b"secret")


def test_get_key_by_name(tmp_path):
    store = make_store(tmp_path)
    metadata = store.generate_key("Alice", passphrase=b"secret")

    assert store.get_key("Alice").key_id == metadata.key_id


def test_import_public_key(tmp_path):
    source = make_store(tmp_path / "source")
    metadata = source.generate_key("Alice", passphrase=b"secret")
    rsa_meta = source.generate_key(
        "AliceRSA", crypto.ALGORITHM_RSA_PSS_SHA256, passphrase=b"secret", rsa_bits=2048
    )
    pem_data = source.export_public_key(metadata.key_id)

    target = make_store(tmp_path / "target")
    imported = target.import_public_key(pem_data, "Alice Public")
    imported_rsa = target.import_public_key(
        source.export_public_key(rsa_meta.key_id), "Alice RSA Public"
    )

    assert imported.fingerprint == metadata.fingerprint
    assert imported.has_private is False
    assert imported.rsa_bits is None
    assert imported_rsa.rsa_bits == 2048
    assert target.get_key(metadata.key_id).name == "Alice Public"


def test_import_same_key_is_idempotent(tmp_path):
    store = make_store(tmp_path)
    metadata = store.generate_key("Alice", passphrase=b"secret")
    pem_data = store.export_public_key(metadata.key_id)

    first = store.import_public_key(pem_data, "Copy")
    second = store.import_public_key(pem_data, "Copy")

    assert first.key_id == second.key_id


def test_trust_store(tmp_path):
    store = make_store(tmp_path)
    metadata = store.generate_key("Alice", passphrase=b"secret")

    assert not store.is_trusted(metadata.key_id, metadata.fingerprint)

    entry = store.trust_key(metadata.key_id, "met in person")
    assert entry["note"] == "met in person"
    assert store.is_trusted(metadata.key_id, metadata.fingerprint)
    assert len(store.list_trusted()) == 1

    assert store.untrust_key(metadata.key_id) is True
    assert not store.is_trusted(metadata.key_id, metadata.fingerprint)
