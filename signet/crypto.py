"""Cryptographic primitives used by Signet.

Only two signature families are exposed on purpose:

* Ed25519: the default, small keys, deterministic signatures.
* RSA-PSS with SHA-256: interoperability with existing RSA tooling.

The module also provides the streaming SHA-256 file digest that binds a
signature record to the actual bytes of a document.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa

ALGORITHM_ED25519 = "Ed25519"
ALGORITHM_RSA_PSS_SHA256 = "RSA-PSS-SHA256"
SUPPORTED_ALGORITHMS = (ALGORITHM_ED25519, ALGORITHM_RSA_PSS_SHA256)

DEFAULT_RSA_BITS = 3072
MIN_RSA_BITS = 2048
MAX_RSA_BITS = 4096
HASH_CHUNK_SIZE = 1024 * 1024


def generate_private_key(algorithm: str, rsa_bits: int = DEFAULT_RSA_BITS):
    if algorithm == ALGORITHM_ED25519:
        return ed25519.Ed25519PrivateKey.generate()

    if algorithm == ALGORITHM_RSA_PSS_SHA256:
        if not MIN_RSA_BITS <= rsa_bits <= MAX_RSA_BITS:
            raise ValueError(
                f"RSA key size must be between {MIN_RSA_BITS} and {MAX_RSA_BITS} bits"
            )
        return rsa.generate_private_key(public_exponent=65537, key_size=rsa_bits)

    raise ValueError(f"Unsupported algorithm: {algorithm}")


def algorithm_for_key(key) -> str:
    if isinstance(key, (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey)):
        return ALGORITHM_ED25519
    if isinstance(key, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
        return ALGORITHM_RSA_PSS_SHA256
    raise ValueError("Unsupported key type")


def public_key_fingerprint(public_key) -> str:
    der = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def key_id_from_fingerprint(fingerprint: str) -> str:
    return fingerprint[:16]


def serialize_private_key(private_key, passphrase: bytes | None) -> bytes:
    if passphrase:
        encryption = serialization.BestAvailableEncryption(passphrase)
    else:
        encryption = serialization.NoEncryption()

    return private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        encryption,
    )


def serialize_public_key(public_key) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_private_key(pem_data: bytes, passphrase: bytes | None = None):
    return serialization.load_pem_private_key(pem_data, password=passphrase)


def load_public_key(pem_data: bytes):
    return serialization.load_pem_public_key(pem_data)


def hash_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_file(file_path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with open(file_path, "rb") as handle:
        while True:
            chunk = handle.read(HASH_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def sign_bytes(private_key, algorithm: str, payload: bytes) -> bytes:
    if algorithm_for_key(private_key) != algorithm:
        raise ValueError("Private key type does not match the requested algorithm")

    if algorithm == ALGORITHM_ED25519:
        return private_key.sign(payload)

    return private_key.sign(
        payload,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.DIGEST_LENGTH,
        ),
        hashes.SHA256(),
    )


def verify_bytes(public_key, algorithm: str, payload: bytes, signature: bytes) -> bool:
    if algorithm_for_key(public_key) != algorithm:
        raise ValueError("Public key type does not match the signature algorithm")

    try:
        if algorithm == ALGORITHM_ED25519:
            public_key.verify(signature, payload)
        else:
            public_key.verify(
                signature,
                payload,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.DIGEST_LENGTH,
                ),
                hashes.SHA256(),
            )
        return True
    except InvalidSignature:
        return False
