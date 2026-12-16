# Signet Sample Inputs and Outputs

This folder contains non-sensitive example artifacts for immediate offline verification. The throwaway Ed25519 private key used to sign `sample_contract.txt` was discarded after creation and is never stored in this repository.

## Files

- `sample_contract.txt`: Sample plain-text document.
- `sample_contract.txt.sig`: Detached Signet v1 JSON signature record.
- `sample_signer.pub.pem`: Matching Ed25519 SubjectPublicKeyInfo PEM public key.
- `verify_valid.json`: Expected JSON output for an intact document and matching key.
- `verify_modified.json`: Expected JSON output after altering the document contents.
- `verify_invalid_sig.json`: Expected JSON output when verifying against a non-matching public key.

## Verify Immediately from Repository Root

```powershell
python312 -m signet verify examples/sample_contract.txt --sig examples/sample_contract.txt.sig --pubkey examples/sample_signer.pub.pem --json
```

Expected exit code: `0`, with `"status": "valid"` and `"valid": true`.
