# Signet Verification and Security Test Report

All tests below were executed locally with `python312 -m pytest -v` on Signet v1.0.0. Raw test runner output is preserved in `results/pytest_output.txt` and end-to-end demonstration output is preserved in `results/demo_output.txt`.

## Test Environment

- Operating System: Windows 11 64-bit (`Windows-11-10.0.26300-SP0`)
- CPU: AMD Ryzen 7 6800H (8 cores, 16 logical processors, 3.20 GHz)
- RAM: 32 GB DDR5
- Python: 3.12.4
- Cryptographic Backend: `cryptography` 48.0.0
- Test Runner: `pytest` 9.0.3

## Summary Matrix

| Category | Test File | Cases | Passed | Failed |
|---|---|---:|---:|---:|
| Cryptographic primitives & vectors | `tests/test_crypto.py` | 6 | 6 | 0 |
| Keystore & trust store lifecycle | `tests/test_keystore.py` | 9 | 9 | 0 |
| Signature creation & verification | `tests/test_signature.py` | 9 | 9 | 0 |
| End-to-end CLI workflows | `tests/test_cli.py` | 1 | 1 | 0 |
| Adversarial & negative security tests | `tests/test_security.py` | 19 | 19 | 0 |
| **Total** | **5 test modules** | **44** | **44** | **0** |

## Detailed Security and Functional Test Scenarios

| ID | RTM Category | Scenario | Expected Result | Actual Observed Result | Status |
|---|---|---|---|---|---|
| T01 | Standards / Normal | FIPS 180-4 SHA-256 vector (`"abc"`) | Exact 64-hex digest match | Exact digest match | PASS |
| T02 | Standards / Normal | RFC 8032 Ed25519 Test Vector 1 | Exact 64-byte signature and verification | Exact byte-for-byte match | PASS |
| T03 | Normal functionality | Ed25519 & RSA-PSS-SHA256 file sign/verify roundtrip | `status == "valid"`, exit code `0` | Verified valid for both schemes | PASS |
| T04 | Normal functionality | Multi-chunk streaming SHA-256 (> 2 MB binary file) | Valid intact; `file_modified` on 1-bit mid-file flip | Valid intact, detected 1-bit flip | PASS |
| T05 | Normal functionality | Canonical JSON key reordering and indentation changes | Signature stays `valid` | Verified `valid` | PASS |
| T06 | Wrong key / credentials | Wrong Ed25519 or RSA public key used for verification | `status == "signature_invalid"` | Rejected with `signature_invalid` | PASS |
| T07 | Wrong key / credentials | Wrong or missing passphrase on encrypted `.priv.pem` | `Key_Load_Error`, CLI exit code `2` | Safely rejected, no key leak | PASS |
| T08 | Wrong key / credentials | Attempt to sign with imported public-only key | `Key_Load_Error` / `Signet_Error` | Rejected cleanly | PASS |
| T09 | Data tampering | Single-bit flip in signed document | `status == "file_modified"`, exit code `1` | Detected as `file_modified` | PASS |
| T10 | Data tampering | Missing signed document | `status == "file_missing"` | Detected as `file_missing` | PASS |
| T11 | Signature tampering | Single-bit flip in Base64 signature bytes | `status == "signature_invalid"` | Detected as `signature_invalid` | PASS |
| T12 | Signature tampering | Corrupted non-Base64 signature string | `status == "signature_invalid"` | Handled safely without crash | PASS |
| T13 | Metadata tampering | Tampering `signer`, `created_at`, `file`, `key_id`, or `algorithm` (5 cases) | `status == "signature_invalid"` for all 5 | All 5 cases rejected | PASS |
| T14 | Application threat | Signature transplantation (`doc_a.sig` applied to `doc_b`) | `status == "file_modified"` | Rejected as `file_modified` | PASS |
| T15 | Application threat | Cross-algorithm confusion (Ed25519 `.sig` vs RSA key) | `status == "signature_invalid"` | Rejected safely | PASS |
| T16 | Application threat | Key-file substitution (replacing `<key_id>.pub.pem` under trusted ID) | `Key_Load_Error` on load; `is_trusted` returns `False` | Blocked by SPKI fingerprint check & pin | PASS |
| T17 | Application threat | Valid signature from untrusted key with `--require-trusted --json` | Exit code `1`, clean JSON (`valid=true`, `trusted=false`) | Exit code `1`, valid JSON emitted | PASS |
| T18 | Application threat | Malformed `.sig` records (bad version, MD5, negative/bool size, bad hex, empty sig) | `Signature_Format_Error` | All 6 variants rejected | PASS |
| T19 | Application threat | Path traversal payload in `key_id` (`../../etc/passwd`) | `Signet_Error` via strict 16-hex regex | Rejected cleanly | PASS |
| T20 | Key protection at rest | Private key saved with passphrase uses PKCS#8 PBES2 | `BEGIN ENCRYPTED PRIVATE KEY` header; fails without passphrase | Verified encrypted at rest | PASS |

## Reproduction Instructions

```powershell
python312 -m pytest -v
python312 scripts/demo_signet.py
python312 -m signet verify examples/sample_contract.txt --sig examples/sample_contract.txt.sig --pubkey examples/sample_signer.pub.pem --json
```
