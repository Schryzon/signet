# Signet Technical Design and Security Specification

This document describes the architecture, cryptographic parameters, key
management lifecycle, canonicalization rules, threat model, and limitations of
Signet v1.0.0.

![Signet Architecture](figures/architecture_diagram.png)

---

## 1. Goals and Non-Goals

Goals:
- Sign arbitrary files locally without any server, account, or network call.
- Detect any single-bit change to the signed document via streaming SHA-256.
- Detect any change to signature metadata by signing a canonical JSON payload.
- Enforce explicit separation between cryptographic validity and human trust.
- Provide reproducible functional, security, and performance verification.

Non-goals:
- Replacing an X.509 Certification Authority or legally regulated e-signature.
- Providing trusted third-party timestamps (RFC 3161 TSA) or CRL/OCSP services.
- Integrating hardware security modules (HSMs) or OS keychains in v1.0.0.
- Embedding signatures inside PDF or Office container formats.

---

## 2. Cryptographic Primitives and Exact Parameters

1. **SHA-256 (FIPS 180-4)**:
   - Used for file hashing in 1 MB (`1,048,576`-byte) streaming chunks so large
     files are processed in constant memory.
   - Used for computing the 64-hex SPKI fingerprint of every public key;
     `key_id` is defined as the first 16 lowercase hexadecimal characters
     (64 bits of collision resistance for local disambiguation, backed by full
     256-bit fingerprint comparison during loading and trust pinning).
   - Digests are compared with `hmac.compare_digest`.
2. **Ed25519 (RFC 8032, Default)**:
   - Curve25519 twisted Edwards signature scheme offering ~128-bit classical
     security, 32-byte keys, and compact 64-byte signatures.
   - Uses deterministic nonce generation derived from the private scalar and
     message, eliminating catastrophic nonce-reuse failures found in naive
     ECDSA implementations.
3. **RSA-PSS-SHA256 (RFC 8017, Interoperability Option)**:
   - Supports 2048, 3072 (default, ~128-bit security per NIST SP 800-57), and
     4096-bit moduli with public exponent `e = 65537`.
   - Uses Probabilistic Signature Scheme padding with `MGF1(SHA-256)` and a
     32-byte (`padding.PSS.DIGEST_LENGTH`) cryptographically random salt drawn
     from the OS CSPRNG on every signing operation.
4. **PKCS#8 PBES2 Key Encryption at Rest (RFC 8018)**:
   - When a passphrase is supplied, private keys are serialized via PyCA
     `cryptography`'s `BestAvailableEncryption`.
   - Empirical ASN.1 DER inspection of output from `cryptography` 48.0.0 shows:
     PBES2 (`1.2.840.113549.1.5.13`) wrapping PBKDF2 (`1.2.840.113549.1.5.12`)
     with HMAC-SHA256 (`1.2.840.113549.2.9`), 16-byte random salt, **2,048
     iterations**, and AES-256-CBC (`2.16.840.1.101.3.4.1.42`) with a 16-byte
     random IV.
   - Local `.priv.pem` files are additionally restricted with `os.chmod(..., 0o600)`
     on POSIX systems.

---

## 3. Key Lifecycle and Storage Layout

```
<SIGNET_HOME>/
|-- keys/
|   |-- <key_id>.json        metadata (name, algorithm, full fingerprint, flags)
|   |-- <key_id>.pub.pem     SubjectPublicKeyInfo PEM (always present)
|   `-- <key_id>.priv.pem    PKCS#8 PEM (present only for locally generated keys)
`-- trust.json               key_id -> pinned 64-hex SPKI fingerprint + note
```

Integrity invariants enforced by `Signet_Store`:
- `key_id` is strictly validated against `^[0-9a-f]{16}$` before constructing
  filesystem paths, preventing path traversal.
- `load_public_key` recomputes `SHA-256(DER(SPKI))` from `<key_id>.pub.pem` and
  verifies that it matches `metadata.fingerprint`, `metadata.key_id`, and
  `metadata.algorithm`; mismatches raise `Key_Load_Error`.
- `load_private_key` verifies that the unlocked private key's derived public
  fingerprint and algorithm match `metadata`.
- Verification passes the recomputed PEM fingerprint (never the unverified JSON
  metadata string) into `is_trusted(key_id, actual_fingerprint)`.

---

## 4. Signature Record and Canonicalization

Each detached `.sig` sidecar is a UTF-8 JSON object containing 10 required
fields: `format` (`"signet-signature"`), `version` (`1`), `algorithm`,
`key_id`, `signer`, `file`, `file_size`, `sha256`, `created_at`, and
`signature` (Base64).

The canonical byte string signed and verified by both parties is:

```python
b"signet:v1\n" + json.dumps(
    {field: record[field] for field in PAYLOAD_FIELDS},
    sort_keys=True,
    separators=(",", ":"),
    ensure_ascii=False,
).encode("utf-8")
```

Domain separation (`signet:v1\n`) prevents cross-protocol signature reuse,
while sorted keys and fixed separators make verification invariant to JSON
reformatting or key reordering while binding every metadata field tightly to
the signature.

---

## 5. Verification State Machine

1. Parse and validate `.sig` schema: JSON object, format, version, required
   fields, supported algorithm, non-negative integer `file_size`, 64-hex
   `sha256`, and non-empty `signature` (`Signature_Format_Error` on failure).
2. Confirm target document exists (`file_missing` if absent).
3. Stream-hash the document with SHA-256 and verify both digest
   (`hmac.compare_digest`) and `file_size` (`file_modified` on mismatch).
4. Rebuild canonical payload, decode strict Base64 signature, confirm public
   key algorithm matches record algorithm, and run Ed25519 or RSA-PSS
   verification (`signature_invalid` on failure).
5. Report `valid` alongside decoupled trust state (`trusted`, `not trusted`, or
   `unverified`). With `--require-trusted`, CLI exit code is `1` unless
   `trusted is True`.

---

## 6. Threat Model and Security Analysis

| Threat | Mechanism / Mitigation | Verified By |
|---|---|---|
| Post-signing document modification | Streaming SHA-256 + `file_size` + `hmac.compare_digest` | `test_single_bit_flip_in_document_detected`, `test_streaming_hash_multi_chunk_file` |
| Signature metadata forgery (`signer`, `created_at`, `file`, `key_id`) | Signature computed over domain-separated canonical JSON payload | `test_metadata_field_tampering_invalidates_signature` |
| Signature transplantation (`doc_a.sig` applied to `doc_b`) | SHA-256 digest binds `.sig` to exact document bytes | `test_signature_transplantation_between_files_rejected` |
| Wrong signer key or forged signature bytes | Ed25519 / RSA-PSS verification fails (`signature_invalid`) | `test_wrong_public_key_is_detected`, `test_single_bit_flip_in_signature_bytes_rejected` |
| Cross-algorithm confusion (Ed25519 vs RSA key) | Strict `algorithm_for_key(key) == algorithm` check | `test_cross_algorithm_key_confusion_rejected` |
| Keystore `.pub.pem` substitution under trusted `key_id` | Recomputed SPKI fingerprint checked against metadata and `trust.json` | `test_public_key_file_substitution_detected` |
| Unauthorized acceptance of valid but unknown signer | Explicit `trust.json` pinning and `--require-trusted` | `test_cli_json_output_remains_valid_when_untrusted_or_wrong_passphrase` |
| Malformed `.sig` parser abuse or `key_id` path traversal | Strict schema type checks and 16-hex regex | `test_malformed_signature_records_rejected`, `test_key_id_path_traversal_rejected` |
| Offline theft of `.priv.pem` | PKCS#8 PBES2 encryption at rest (passphrase strength critical) | `test_private_key_encrypted_at_rest_with_pbes2` |

### Security Limitations and Out-of-Scope Threats

- **PBES2 2,048-round KDF weakness**: Because `BestAvailableEncryption` in PyCA
  `cryptography` 48.0.0 uses only 2,048 PBKDF2-HMAC-SHA256 iterations (measured
  at `0.91 ms` per Ed25519 unlock), weak user passphrases remain vulnerable to
  offline GPU brute-force attacks if `.priv.pem` is exfiltrated. Hardening the
  keystore with Argon2id or Scrypt plus AES-256-GCM authenticated encryption is
  the primary security upgrade planned for future releases.
- **Compromised endpoint**: Malware running on the signer's host while the
  private key is unlocked or capturing passphrases is out of scope.
- **Dishonest signer clock**: Without a third-party RFC 3161 TSA, `created_at`
  cannot prove a document existed prior to an external audit date.
- **No automated revocation**: Key compromise requires out-of-band notification
  and manual `signet untrust`.
- **Single-signer detached sidecars**: Multi-signer Merkle envelopes and
  embedded PDF/Office signatures are deferred to future versions.

---

## 7. Terminal Interface Notes

Signet shares a single Rich rendering module (`signet/presentation.py`) across
both the CLI and the interactive TUI (`signet/tui.py`):

- Uses terminal-native ANSI colors (cyan for menu indices and key IDs, green for
  valid verdicts, red for modified files or invalid signatures, yellow for
  warnings) so output stays readable across light and dark terminal themes.
- Renders a bordered panel only for the verification verdict or recoverable
  TUI errors, keeping key listings and summaries compact.
- Emits pure JSON on stdout when `--json` is passed to `signet verify`, paired
  with deterministic exit codes (`0` valid, `1` verification or trust failure,
  `2` usage or key/format error).
