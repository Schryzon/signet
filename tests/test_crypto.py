from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from signet import crypto


RFC8032_SECRET = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
)
RFC8032_PUBLIC = bytes.fromhex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
)
RFC8032_SIGNATURE = bytes.fromhex(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)


def test_sha256_known_vector():
    assert (
        crypto.hash_bytes(b"abc")
        == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_ed25519_rfc8032_vector_1():
    private_key = ed25519.Ed25519PrivateKey.from_private_bytes(RFC8032_SECRET)
    public_key = private_key.public_key()

    assert public_key.public_bytes_raw() == RFC8032_PUBLIC

    signature = crypto.sign_bytes(
        private_key, crypto.ALGORITHM_ED25519, b""
    )
    assert signature == RFC8032_SIGNATURE
    assert crypto.verify_bytes(
        public_key, crypto.ALGORITHM_ED25519, b"", RFC8032_SIGNATURE
    )


def test_ed25519_wrong_message_fails():
    private_key = crypto.generate_private_key(crypto.ALGORITHM_ED25519)
    signature = crypto.sign_bytes(
        private_key, crypto.ALGORITHM_ED25519, b"payload"
    )
    assert not crypto.verify_bytes(
        private_key.public_key(), crypto.ALGORITHM_ED25519, b"other", signature
    )


def test_rsa_pss_roundtrip():
    private_key = crypto.generate_private_key(
        crypto.ALGORITHM_RSA_PSS_SHA256, 2048
    )
    signature = crypto.sign_bytes(
        private_key, crypto.ALGORITHM_RSA_PSS_SHA256, b"payload"
    )
    assert crypto.verify_bytes(
        private_key.public_key(),
        crypto.ALGORITHM_RSA_PSS_SHA256,
        b"payload",
        signature,
    )
    assert not crypto.verify_bytes(
        private_key.public_key(),
        crypto.ALGORITHM_RSA_PSS_SHA256,
        b"other",
        signature,
    )


def test_algorithm_mismatch_raises():
    private_key = crypto.generate_private_key(crypto.ALGORITHM_ED25519)
    with pytest.raises(ValueError):
        crypto.sign_bytes(private_key, crypto.ALGORITHM_RSA_PSS_SHA256, b"x")


def test_fingerprint_and_key_id_are_stable():
    private_key = crypto.generate_private_key(crypto.ALGORITHM_ED25519)
    public_key = private_key.public_key()
    fingerprint = crypto.public_key_fingerprint(public_key)

    assert len(fingerprint) == 64
    assert crypto.key_id_from_fingerprint(fingerprint) == fingerprint[:16]
    assert fingerprint == crypto.public_key_fingerprint(public_key)
