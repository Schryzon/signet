# Signet

Local-first digital document signing and verification prototype (`v1.0.0`).

Signet lets a signer produce a detached JSON signature sidecar (`.sig`) for any
file using a local private key and lets any recipient verify document integrity
and signer authenticity offline. Each signature record binds the streaming
SHA-256 digest, file size, signer label, UTC timestamp, algorithm, and key ID
into a domain-separated canonical JSON payload. There is no server, no user
account, and no network dependency.

- Repository: https://github.com/Schryzon/signet
- Release tag: `v1.0.0`
- Conference paper: [paper/FinalProject_F1D02410053.pdf](paper/FinalProject_F1D02410053.pdf)

---

## Academic Metadata

- Course: Cryptography and Information Security (`MKL1304132` / RPS `P22201`)
- Assignment: Individual Final Project (RTM5, Topic 2: Digital Document Signing and Verification)
- Student: I Nyoman Widiyasa Jayananda (Student ID / NIM: `F1D02410053`)
- Institution: Department of Informatics Engineering, Faculty of Engineering, University of Mataram
- Lecturer: Heri Wijayanto, S.T., M.T., Ph.D.

---

## Objectives

1. Design and implement an offline document signing and verification tool using
   vetted modern cryptographic primitives from the Python `cryptography` library.
2. Bind both file content and signature metadata through a deterministic,
   domain-separated canonical JSON payload so post-signing edits to either the
   file or its `.sig` record are reliably detected.
3. Decouple mathematical signature validity from human trust using explicit
   SHA-256 SubjectPublicKeyInfo (SPKI) fingerprint pinning.
4. Evaluate functional correctness, adversarial security resilience, and
   multi-size performance across Ed25519 and RSA-PSS key profiles with
   reproducible evidence.

---

## Features

- Ed25519 signatures by default (deterministic RFC 8032 signing) and
  RSA-PSS with SHA-256 (2048, 3072, or 4096 bits) for interoperability.
- Streaming SHA-256 hashing in 1 MB chunks so arbitrarily large files are signed
  and verified in constant memory.
- Constant-time digest comparison (`hmac.compare_digest`) and strict `.sig`
  schema validation.
- Domain-separated canonical JSON payload (`signet:v1\n`) protecting all
  metadata fields against tampering.
- Passphrase-encrypted private keys at rest (PKCS#8 PBES2) with `0600` POSIX
  file permissions where supported.
- Local fingerprint-pinned trust store that verifies the actual loaded PEM
  fingerprint against both key metadata and `trust.json`.
- Both an interactive Rich terminal menu (TUI) and a scriptable CLI with pure
  `--json` output and deterministic exit codes (`0`, `1`, `2`).

---

## Cryptographic Algorithms and Parameters

| Mechanism | Standard | Parameters in Signet | Nonce / Salt Handling | Security Role |
|---|---|---|---|---|
| SHA-256 | FIPS 180-4 | 256-bit digest, 1 MB streaming chunks | N/A (deterministic hash) | File integrity binding and SPKI fingerprinting (`key_id` = first 16 hex chars) |
| Ed25519 | RFC 8032 | Curve25519, 32-byte keys, 64-byte signature (~128-bit security) | Deterministic RFC 8032 nonce derivation (no RNG nonce reuse risk) | Default digital signature over canonical payload |
| RSA-PSS-SHA256 | RFC 8017 | 2048, 3072 (default), or 4096 bits; `e = 65537`; MGF1(SHA-256) | 32-byte (`DIGEST_LENGTH`) OS CSPRNG salt per signature | Interoperable probabilistic digital signature |
| PBES2 (PKCS#8) | RFC 8018 | PBKDF2-HMAC-SHA256 (2,048 rounds, 16-byte salt) + AES-256-CBC (16-byte IV) | Fresh 128-bit random salt and 128-bit IV per key export | Passphrase encryption of `<key_id>.priv.pem` at rest |

---

## Architecture and Data Flow

![Signet Architecture and Verification Pipeline](docs/figures/architecture_diagram.png)

Verification executes two independent cryptographic checks followed by a
decoupled trust lookup:

1. **Digest check**: Recompute the document SHA-256 digest and byte size in
   streaming chunks and compare with `hmac.compare_digest`. Any mismatch returns
   `file_modified`.
2. **Signature check**: Rebuild `b"signet:v1\n"` + sorted compact JSON over the
   9 signed payload fields and verify the Base64 signature using the signer
   public key. Any record edit, bit flip, algorithm mismatch, or wrong key
   returns `signature_invalid`.
3. **Keystore and trust pin check**: Compute the SHA-256 fingerprint directly
   from the loaded SPKI PEM bytes, confirm it matches `<key_id>.json`, and check
   whether `trust.json` pins the same full 64-hex fingerprint. Trust is reported
   as `trusted`, `not trusted`, or `unverified`.

See [docs/DESIGN.md](docs/DESIGN.md) for the complete threat model, key
lifecycle, and canonicalization specification, and [DESIGN.md](DESIGN.md) for
the terminal UI direction.

---

## Prerequisites

- Python 3.10 or newer (developed and verified on Python 3.12.4 on Windows 11).
- `pip` for installing runtime and development dependencies.
- Runtime libraries: `cryptography>=42.0`, `rich>=13.0`.
- Optional test and plotting libraries: `pytest>=8.0`, `matplotlib>=3.8`.

---

## Installation

```powershell
git clone https://github.com/Schryzon/signet.git
cd signet
python312 -m pip install -r requirements.txt
```

For running tests and regenerating benchmark plots:

```powershell
python312 -m pip install -r requirements-dev.txt
```

Optional editable install to expose the `signet` command directly:

```powershell
python312 -m pip install -e .
```

---

## Configuration

Copy `.env.example` or set environment variables directly in your shell. Never
commit real passphrases, `.env` files, or `.priv.pem` files.

- `SIGNET_HOME`: Overrides the keystore directory (default: `~/.signet`). Can
  also be set per command with `--home <path>`.
- `SIGNET_PASSPHRASE`: Default environment variable read by `--password-env` for
  non-interactive key generation and signing so secrets stay out of shell
  history and command-line arguments.

```powershell
$env:SIGNET_HOME = "$PWD\.signet-local"
$env:SIGNET_PASSPHRASE = "correct horse battery staple"
```

Keystore directory layout:

```
<SIGNET_HOME>/
|-- keys/
|   |-- <key_id>.json        key metadata and SPKI fingerprint
|   |-- <key_id>.pub.pem     SubjectPublicKeyInfo public key
|   `-- <key_id>.priv.pem    PKCS#8 PBES2 encrypted private key (local keys only)
`-- trust.json               pinned public key fingerprints and notes
```

---

## User Manual

### Verify the Included Sample Immediately

```powershell
python312 -m signet verify examples/sample_contract.txt --sig examples/sample_contract.txt.sig --pubkey examples/sample_signer.pub.pem --json
```

### Interactive Terminal Menu (TUI)

```powershell
python312 -m signet
```

The interactive menu covers key generation, key listing, signing, verification,
public key import, and key trust management.

### Command Line Reference

```powershell
# 1. Generate a signing keypair (Ed25519 default; prompts for passphrase)
python312 -m signet keygen --name "Alice"

# Generate an RSA-PSS-3072 keypair
python312 -m signet keygen --name "Alice RSA" --algorithm rsa --rsa-bits 3072

# Disposable unencrypted demo key (never use for real keys)
python312 -m signet keygen --name "Demo" --no-password

# 2. List keys and trust status
python312 -m signet keys

# 3. Sign a document (creates contract.pdf.sig next to the file)
python312 -m signet sign contract.pdf --key "Alice"
python312 -m signet sign contract.pdf --key "Alice" --signer "Alice (Finance)" --output custom.sig

# 4. Verify a document against the local keystore
python312 -m signet verify contract.pdf
python312 -m signet verify contract.pdf --sig custom.sig --json

# 5. Export/import a public key on a verifier machine
python312 -m signet import path\to\<key_id>.pub.pem --name "Alice"

# Or verify directly against an external PEM without importing
python312 -m signet verify contract.pdf --pubkey path\to\<key_id>.pub.pem

# 6. Pin or remove trust after out-of-band fingerprint verification
python312 -m signet trust "Alice" --note "verified fingerprint in person"
python312 -m signet verify contract.pdf --require-trusted
python312 -m signet untrust "Alice"
```

### Exit Codes

- `0`: Signature valid (and trusted, when `--require-trusted` is set).
- `1`: Verification failed (`file_modified`, `signature_invalid`, `file_missing`),
  or trust policy failed under `--require-trusted`.
- `2`: Usage, missing key, wrong passphrase, or malformed record error.

---

## Testing, Security Evaluation, and Benchmarks

All tests and benchmarks are fully reproducible on a local workstation:

```powershell
# Run all 44 unit, CLI, and adversarial security tests
python312 -m pytest -v

# Run the scripted tamper-detection demo
python312 scripts/demo_signet.py

# Run controlled multi-size performance benchmarks (1 KB to 50 MB)
python312 scripts/benchmark_signet.py

# Regenerate architecture diagram and benchmark plots (300 DPI)
python312 scripts/generate_figures.py
```

### Summary of Verified Results (AMD Ryzen 7 6800H, Python 3.12.4, `cryptography` 48.0.0)

- **Functional and Security Tests**: `44 / 44` passed (FIPS 180-4 SHA-256
  vector, RFC 8032 Ed25519 Test Vector 1, multi-chunk streaming, single-bit
  document/signature flips, tampering of every metadata field, signature
  transplantation, cross-algorithm confusion, `.pub.pem` substitution attack,
  wrong passphrase, malformed records, path traversal rejection). Full report:
  [results/test_report.md](results/test_report.md).
- **Key Generation Latency**: Ed25519 `0.057 ms` vs RSA-2048 `61.26 ms`,
  RSA-3072 `159.51 ms`, RSA-4096 `880.29 ms`.
- **Pure Primitive Sign / Verify (256 B canonical payload)**: Ed25519
  `0.061 ms / 0.166 ms` (64 B sig) vs RSA-3072 `3.256 ms / 0.087 ms` (384 B sig).
- **End-to-End 50 MB Throughput**: All profiles converge to `622-690 MB/s`
  (limited by the `682.4 MB/s` streaming SHA-256 ceiling), whereas at `1 KB`
  Ed25519 signs in `1.50 ms` vs RSA-4096 in `9.10 ms`. Full data:
  [results/benchmark_summary.md](results/benchmark_summary.md) and
  [results/benchmark_results.csv](results/benchmark_results.csv).

---

## Limitations

Signet is a focused academic prototype, not a regulated PKI or notarization
platform:

- **PBES2 iteration count**: ASN.1 inspection confirms PyCA `cryptography`'s
  `BestAvailableEncryption` writes PKCS#8 PBES2 with 2,048 PBKDF2-HMAC-SHA256
  rounds (sub-millisecond Ed25519 unlock at `0.91 ms`), far below OWASP's
  600,000-round recommendation. High-entropy passphrases are essential if
  `.priv.pem` files are exposed, and migrating to Argon2id/Scrypt + AES-GCM
  wrapped keys is top-priority future work.
- **No Certification Authority**: Trust is established manually by comparing
  full SHA-256 fingerprints out of band.
- **No Timestamp Authority (TSA)**: `created_at` comes from the signer's local
  clock; it is protected against third-party alteration but not against a
  dishonest signer backdating a signature.
- **No online revocation**: Compromised keys must be removed locally via
  `untrust`.
- **Software keys and sidecars only**: Hardware security modules (HSMs), OS
  keychains, embedded PDF/Office signatures, and multi-signer workflows are not
  implemented.

---

## Repository Layout

```
.
|-- README.md                       project manual, evaluation summary, AI disclosure
|-- DESIGN.md                       terminal UI design direction
|-- .env.example                    safe sample environment configuration
|-- pyproject.toml                  package metadata and entry points
|-- requirements.txt                runtime dependencies
|-- requirements-dev.txt            test and visualization dependencies
|-- signet/                         executable Python package
|-- tests/                          unit, CLI, and adversarial security test suites
|-- scripts/                        demo, benchmark harness, and figure generator
|-- docs/                           security specification and architecture diagram
|-- examples/                       signed sample contract and JSON outputs
|-- results/                        test logs, reports, benchmark data, and plots
`-- paper/                          4-page IEEE conference paper (LaTeX + PDF)
```

---

## AI Assistance Disclosure

In accordance with the course academic integrity guidelines, this project was
conceived, designed, and led by the author (I Nyoman Widiyasa Jayananda,
F1D02410053), including the core Signet idea, cryptographic architecture,
security threat model, evaluation methodology, benchmark execution, and the
LaTeX conference paper. An LLM (`Google Gemini`) was used strictly as a
supplementary engineering and writing aid for discussing edge cases, assisting
with repetitive boilerplate and test scaffolding, and proofreading documentation
clarity. All source code, security hardening, test runs, empirical measurements,
references, and final deliverables were independently authored, reviewed,
executed, and verified by the author, who takes full responsibility for their
accuracy and integrity.

---

## License

Academic coursework for Cryptography and Information Security, University of
Mataram. No redistribution rights are granted outside the academic evaluation
context unless explicitly stated by the author.
