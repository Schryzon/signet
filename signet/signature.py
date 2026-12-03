"""Signature record format, creation, and verification.

A `.sig` file is a small JSON document that travels next to the signed
file. The signature itself is computed over a canonical payload that
includes the document SHA-256 digest, size, signer label, timestamp, and
the signing key id. Any edit to the record therefore invalidates the
signature, and any edit to the document is caught by the digest check.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import crypto
from .errors import Signature_Format_Error
from .models import Verify_Result

SIGNATURE_FORMAT = "signet-signature"
SIGNATURE_VERSION = 1
SIGNATURE_SUFFIX = ".sig"
PAYLOAD_PREFIX = b"signet:v1\n"
SHA256_HEX_PATTERN = re.compile(r"^[0-9a-f]{64}$")

PAYLOAD_FIELDS = (
    "format",
    "version",
    "algorithm",
    "key_id",
    "signer",
    "file",
    "file_size",
    "sha256",
    "created_at",
)

STATUS_VALID = "valid"
STATUS_FILE_MODIFIED = "file_modified"
STATUS_SIGNATURE_INVALID = "signature_invalid"
STATUS_FILE_MISSING = "file_missing"
STATUS_INVALID_FORMAT = "invalid_format"


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def canonical_payload(record: dict[str, Any]) -> bytes:
    missing = [field for field in PAYLOAD_FIELDS if field not in record]
    if missing:
        raise Signature_Format_Error(
            "Signature record is missing fields: " + ", ".join(missing)
        )

    body = {field: record[field] for field in PAYLOAD_FIELDS}
    encoded = json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return PAYLOAD_PREFIX + encoded.encode("utf-8")


def create_signature(
    file_path: Path,
    private_key,
    algorithm: str,
    key_id: str,
    signer: str,
    output_path: Path | None = None,
) -> tuple[dict[str, Any], Path]:
    file_path = Path(file_path)
    if not file_path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")

    sha256_digest, file_size = crypto.hash_file(file_path)
    record: dict[str, Any] = {
        "format": SIGNATURE_FORMAT,
        "version": SIGNATURE_VERSION,
        "algorithm": algorithm,
        "key_id": key_id,
        "signer": signer,
        "file": file_path.name,
        "file_size": file_size,
        "sha256": sha256_digest,
        "created_at": utc_now(),
    }

    signature_bytes = crypto.sign_bytes(
        private_key, algorithm, canonical_payload(record)
    )
    record["signature"] = base64.b64encode(signature_bytes).decode("ascii")

    if output_path is None:
        output_path = file_path.with_name(file_path.name + SIGNATURE_SUFFIX)

    output_path = Path(output_path)
    output_path.write_text(
        json.dumps(record, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return record, output_path


def load_signature(signature_path: Path) -> dict[str, Any]:
    signature_path = Path(signature_path)
    try:
        data = json.loads(signature_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise Signature_Format_Error(f"Cannot read signature file: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise Signature_Format_Error("Signature file is not valid JSON") from exc

    if not isinstance(data, dict):
        raise Signature_Format_Error("Signature file must contain a JSON object")
    if data.get("format") != SIGNATURE_FORMAT:
        raise Signature_Format_Error("Unrecognized signature format")
    if data.get("version") != SIGNATURE_VERSION:
        raise Signature_Format_Error(
            f"Unsupported signature version: {data.get('version')!r}"
        )

    required = PAYLOAD_FIELDS + ("signature",)
    missing = [field for field in required if field not in data]
    if missing:
        raise Signature_Format_Error(
            "Signature record is missing fields: " + ", ".join(missing)
        )
    if data.get("algorithm") not in crypto.SUPPORTED_ALGORITHMS:
        raise Signature_Format_Error(
            f"Unsupported signature algorithm: {data.get('algorithm')!r}"
        )
    file_size = data.get("file_size")
    if not isinstance(file_size, int) or isinstance(file_size, bool) or file_size < 0:
        raise Signature_Format_Error("Signature record has an invalid file_size field")
    sha256_value = data.get("sha256")
    if not isinstance(sha256_value, str) or not SHA256_HEX_PATTERN.match(sha256_value):
        raise Signature_Format_Error("Signature record has an invalid sha256 digest")
    if not isinstance(data.get("signature"), str) or not data["signature"].strip():
        raise Signature_Format_Error("Signature record has an invalid signature field")
    return data


def verify_record(
    file_path: Path,
    record: dict[str, Any],
    public_key,
    trusted: bool | None = None,
) -> Verify_Result:
    file_path = Path(file_path)
    if not file_path.is_file():
        return Verify_Result(
            STATUS_FILE_MISSING,
            f"Signed file is missing: {file_path}",
            record,
            trusted,
        )

    actual_sha, actual_size = crypto.hash_file(file_path)
    expected_sha = str(record.get("sha256", ""))
    if not hmac.compare_digest(actual_sha, expected_sha) or actual_size != record.get("file_size"):
        return Verify_Result(
            STATUS_FILE_MODIFIED,
            "File contents changed after signing",
            record,
            trusted,
        )

    try:
        payload = canonical_payload(record)
        signature_bytes = base64.b64decode(record["signature"], validate=True)
        valid = crypto.verify_bytes(
            public_key, record["algorithm"], payload, signature_bytes
        )
    except (Signature_Format_Error, ValueError, binascii.Error) as exc:
        return Verify_Result(
            STATUS_SIGNATURE_INVALID,
            f"Signature could not be verified: {exc}",
            record,
            trusted,
        )

    if not valid:
        return Verify_Result(
            STATUS_SIGNATURE_INVALID,
            "Signature does not match the public key",
            record,
            trusted,
        )

    return Verify_Result(
        STATUS_VALID,
        "File is intact and the signature is valid",
        record,
        trusted,
    )


def verify_file(
    file_path: Path,
    signature_path: Path,
    public_key,
    trusted: bool | None = None,
) -> Verify_Result:
    record = load_signature(signature_path)
    return verify_record(file_path, record, public_key, trusted)
