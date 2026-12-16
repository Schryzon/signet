"""On-disk key and trust management.

Layout under the Signet home directory:

    signet/
    |-- keys/
    |   |-- <key_id>.json        metadata
    |   |-- <key_id>.pub.pem     public key (always present)
    |   `-- <key_id>.priv.pem    encrypted private key (optional)
    `-- trust.json               pinned public key fingerprints
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import crypto
from .errors import Key_Load_Error, Key_Not_Found_Error, Signet_Error
from .models import Key_Metadata
from .paths import default_home

KEY_ID_PATTERN = re.compile(r"^[0-9a-f]{16}$")
KEYS_DIRNAME = "keys"
TRUST_FILENAME = "trust.json"
KEY_FORMAT = "signet-key"
KEY_FORMAT_VERSION = 1


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class Signet_Store:
    def __init__(self, home: Path | None = None):
        self.home = Path(home) if home is not None else default_home()
        self.keys_dir = self.home / KEYS_DIRNAME
        self.trust_path = self.home / TRUST_FILENAME
        self.ensure()

    def ensure(self) -> None:
        self.keys_dir.mkdir(parents=True, exist_ok=True)

    def _validate_key_id(self, key_id: str) -> None:
        if not KEY_ID_PATTERN.match(key_id):
            raise Signet_Error(f"Invalid key id: {key_id}")

    def _metadata_path(self, key_id: str) -> Path:
        self._validate_key_id(key_id)
        return self.keys_dir / f"{key_id}.json"

    def _private_path(self, key_id: str) -> Path:
        self._validate_key_id(key_id)
        return self.keys_dir / f"{key_id}.priv.pem"

    def _public_path(self, key_id: str) -> Path:
        self._validate_key_id(key_id)
        return self.keys_dir / f"{key_id}.pub.pem"

    def list_keys(self) -> list[Key_Metadata]:
        keys: list[Key_Metadata] = []
        for metadata_path in sorted(self.keys_dir.glob("*.json")):
            data = json.loads(metadata_path.read_text(encoding="utf-8"))
            keys.append(Key_Metadata.from_dict(data))
        keys.sort(key=lambda item: item.created_at)
        return keys

    def get_key(self, token: str) -> Key_Metadata:
        token = token.strip()
        if KEY_ID_PATTERN.match(token):
            metadata_path = self._metadata_path(token)
            if metadata_path.exists():
                return Key_Metadata.from_dict(
                    json.loads(metadata_path.read_text(encoding="utf-8"))
                )

        matches = [
            key for key in self.list_keys() if key.name.casefold() == token.casefold()
        ]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise Signet_Error(f"Key name is ambiguous: {token}")
        raise Key_Not_Found_Error(f"Key not found: {token}")

    def _ensure_name_available(self, name: str) -> None:
        for key in self.list_keys():
            if key.name.casefold() == name.casefold():
                raise Signet_Error(f"Key name already in use: {name}")

    def generate_key(
        self,
        name: str,
        algorithm: str = crypto.ALGORITHM_ED25519,
        passphrase: bytes | None = None,
        rsa_bits: int = crypto.DEFAULT_RSA_BITS,
    ) -> Key_Metadata:
        name = name.strip()
        if not name:
            raise Signet_Error("Key name cannot be empty")
        self._ensure_name_available(name)

        private_key = crypto.generate_private_key(algorithm, rsa_bits)
        public_key = private_key.public_key()
        fingerprint = crypto.public_key_fingerprint(public_key)
        key_id = crypto.key_id_from_fingerprint(fingerprint)

        if self._metadata_path(key_id).exists():
            raise Signet_Error(f"Key id already exists: {key_id}")

        encrypted = bool(passphrase)
        metadata = Key_Metadata(
            key_id=key_id,
            fingerprint=fingerprint,
            name=name,
            algorithm=algorithm,
            created_at=utc_now(),
            has_private=True,
            private_encrypted=encrypted,
            rsa_bits=rsa_bits if algorithm == crypto.ALGORITHM_RSA_PSS_SHA256 else None,
        )

        private_pem = crypto.serialize_private_key(
            private_key, passphrase if encrypted else None
        )
        private_path = self._private_path(key_id)
        private_path.write_bytes(private_pem)
        try:
            os.chmod(private_path, 0o600)
        except OSError:
            pass
        self._public_path(key_id).write_bytes(
            crypto.serialize_public_key(public_key)
        )
        self._write_metadata(metadata)
        return metadata

    def import_public_key(
        self, pem_data: bytes, name: str | None = None
    ) -> Key_Metadata:
        try:
            public_key = crypto.load_public_key(pem_data)
        except ValueError as exc:
            raise Key_Load_Error(
                "Imported file is not a valid public key PEM"
            ) from exc

        fingerprint = crypto.public_key_fingerprint(public_key)
        key_id = crypto.key_id_from_fingerprint(fingerprint)

        if self._metadata_path(key_id).exists():
            return self.get_key(key_id)

        resolved_name = (name or f"imported-{key_id[:8]}").strip()
        self._ensure_name_available(resolved_name)
        algorithm = crypto.algorithm_for_key(public_key)
        rsa_bits = (
            getattr(public_key, "key_size", None)
            if algorithm == crypto.ALGORITHM_RSA_PSS_SHA256
            else None
        )

        metadata = Key_Metadata(
            key_id=key_id,
            fingerprint=fingerprint,
            name=resolved_name,
            algorithm=algorithm,
            created_at=utc_now(),
            has_private=False,
            private_encrypted=False,
            rsa_bits=rsa_bits,
        )
        self._public_path(key_id).write_bytes(
            crypto.serialize_public_key(public_key)
        )
        self._write_metadata(metadata)
        return metadata

    def public_key_path(self, token: str) -> Path:
        metadata = self.get_key(token)
        return self._public_path(metadata.key_id)

    def export_public_key(self, token: str) -> bytes:
        metadata = self.get_key(token)
        return self._public_path(metadata.key_id).read_bytes()

    def load_public_key(self, token: str):
        metadata = self.get_key(token)
        try:
            public_key = crypto.load_public_key(
                self._public_path(metadata.key_id).read_bytes()
            )
        except (OSError, ValueError) as exc:
            raise Key_Load_Error("Stored public key file is unreadable or corrupt") from exc

        actual_fingerprint = crypto.public_key_fingerprint(public_key)
        if (
            actual_fingerprint != metadata.fingerprint
            or crypto.key_id_from_fingerprint(actual_fingerprint) != metadata.key_id
        ):
            raise Key_Load_Error(
                "Stored public key fingerprint does not match its metadata"
            )
        if crypto.algorithm_for_key(public_key) != metadata.algorithm:
            raise Key_Load_Error("Stored public key type does not match its metadata")
        return public_key

    def load_private_key(self, token: str, passphrase: bytes | None = None):
        metadata = self.get_key(token)
        if not metadata.has_private:
            raise Key_Load_Error(f"Key has no private material: {metadata.name}")

        pem_data = self._private_path(metadata.key_id).read_bytes()
        try:
            private_key = crypto.load_private_key(pem_data, passphrase)
        except (TypeError, ValueError) as exc:
            raise Key_Load_Error(
                "Could not unlock private key (wrong passphrase or corrupt file)"
            ) from exc

        if crypto.algorithm_for_key(private_key) != metadata.algorithm:
            raise Key_Load_Error("Stored key type does not match its metadata")
        actual_fingerprint = crypto.public_key_fingerprint(private_key.public_key())
        if actual_fingerprint != metadata.fingerprint:
            raise Key_Load_Error(
                "Stored private key does not match its metadata fingerprint"
            )
        return private_key

    def _write_metadata(self, metadata: Key_Metadata) -> None:
        payload: dict[str, Any] = metadata.to_dict()
        payload["format"] = KEY_FORMAT
        payload["version"] = KEY_FORMAT_VERSION
        self._metadata_path(metadata.key_id).write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    def _load_trust(self) -> dict[str, dict[str, Any]]:
        if not self.trust_path.exists():
            return {}
        return json.loads(self.trust_path.read_text(encoding="utf-8"))

    def _save_trust(self, data: dict[str, dict[str, Any]]) -> None:
        self.trust_path.write_text(
            json.dumps(data, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    def trust_key(self, token: str, note: str = "") -> dict[str, Any]:
        metadata = self.get_key(token)
        data = self._load_trust()
        entry = {
            "key_id": metadata.key_id,
            "fingerprint": metadata.fingerprint,
            "name": metadata.name,
            "added_at": utc_now(),
            "note": note.strip(),
        }
        data[metadata.key_id] = entry
        self._save_trust(data)
        return entry

    def untrust_key(self, token: str) -> bool:
        metadata = self.get_key(token)
        data = self._load_trust()
        existed = data.pop(metadata.key_id, None) is not None
        if existed:
            self._save_trust(data)
        return existed

    def is_trusted(self, key_id: str, fingerprint: str) -> bool:
        entry = self._load_trust().get(key_id)
        return bool(entry and entry.get("fingerprint") == fingerprint)

    def list_trusted(self) -> list[dict[str, Any]]:
        return sorted(
            self._load_trust().values(), key=lambda item: item.get("added_at", "")
        )
