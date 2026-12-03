"""Plain data types shared across the Signet modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Key_Metadata:
    key_id: str
    fingerprint: str
    name: str
    algorithm: str
    created_at: str
    has_private: bool
    private_encrypted: bool = False
    rsa_bits: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_id": self.key_id,
            "fingerprint": self.fingerprint,
            "name": self.name,
            "algorithm": self.algorithm,
            "created_at": self.created_at,
            "has_private": self.has_private,
            "private_encrypted": self.private_encrypted,
            "rsa_bits": self.rsa_bits,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Key_Metadata":
        return cls(
            key_id=data["key_id"],
            fingerprint=data["fingerprint"],
            name=data["name"],
            algorithm=data["algorithm"],
            created_at=data["created_at"],
            has_private=bool(data["has_private"]),
            private_encrypted=bool(data.get("private_encrypted", False)),
            rsa_bits=data.get("rsa_bits"),
        )


@dataclass
class Verify_Result:
    status: str
    message: str
    record: dict[str, Any] | None = None
    trusted: bool | None = None
