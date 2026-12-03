"""Exception hierarchy for user-facing Signet failures."""

from __future__ import annotations


class Signet_Error(Exception):
    """Base class for expected, recoverable application errors."""


class Key_Not_Found_Error(Signet_Error):
    """Raised when a key id or name cannot be resolved in the keystore."""


class Key_Load_Error(Signet_Error):
    """Raised when a stored key cannot be decrypted or parsed."""


class Signature_Format_Error(Signet_Error):
    """Raised when a signature record is malformed or unsupported."""


class Trust_Error(Signet_Error):
    """Raised when trust store operations cannot be completed."""
