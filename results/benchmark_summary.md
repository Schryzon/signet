# Signet Performance Benchmark Summary

## Test Environment

- Timestamp (UTC): `2026-12-03T03:01:54+00:00`
- Signet Version: `1.0.0`
- Operating System: `Windows-11-10.0.26300-SP0`
- CPU / Logical Cores: `AMD64 Family 25 Model 68 Stepping 1, AuthenticAMD` (16 logical processors)
- Python: `3.12.4`
- cryptography: `48.0.0`

## Key Generation Latency

| Profile | Reps | Mean (ms) | Median (ms) | Stdev (ms) |
|---|---:|---:|---:|---:|
| Ed25519 | 50 | 0.057 | 0.056 | 0.003 |
| RSA-2048 | 10 | 61.262 | 42.871 | 39.332 |
| RSA-3072 | 5 | 159.505 | 146.379 | 77.011 |
| RSA-4096 | 5 | 880.294 | 486.189 | 715.446 |

## Pure Cryptographic Primitive Latency (256-Byte Canonical Payload)

| Profile | Sig Size (B) | Sign Mean (ms) | Verify Mean (ms) |
|---|---:|---:|---:|
| Ed25519 | 64 | 0.0610 | 0.1662 |
| RSA-2048 | 256 | 0.9666 | 0.0482 |
| RSA-3072 | 384 | 3.2556 | 0.0865 |
| RSA-4096 | 512 | 6.4371 | 0.1213 |

## End-to-End File Sign and Verify Performance

| Profile | File Size | Reps | Sign Mean (ms) | Sign (MB/s) | Verify Mean (ms) | Verify (MB/s) |
|---|---|---:|---:|---:|---:|---:|
| Ed25519 | 1 KB | 30 | 1.501 | 0.65 | 1.245 | 0.78 |
| RSA-2048 | 1 KB | 30 | 2.885 | 0.34 | 1.196 | 0.82 |
| RSA-3072 | 1 KB | 30 | 4.523 | 0.22 | 1.192 | 0.82 |
| RSA-4096 | 1 KB | 30 | 9.102 | 0.11 | 1.268 | 0.77 |
| Ed25519 | 64 KB | 30 | 1.869 | 33.44 | 1.631 | 38.33 |
| RSA-2048 | 64 KB | 30 | 2.838 | 22.03 | 1.470 | 42.53 |
| RSA-3072 | 64 KB | 30 | 4.872 | 12.83 | 1.317 | 47.46 |
| RSA-4096 | 64 KB | 30 | 9.221 | 6.78 | 1.664 | 37.56 |
| Ed25519 | 1 MB | 20 | 2.801 | 356.96 | 2.474 | 404.24 |
| RSA-2048 | 1 MB | 20 | 4.031 | 248.07 | 2.196 | 455.33 |
| RSA-3072 | 1 MB | 20 | 6.946 | 143.96 | 2.177 | 459.39 |
| RSA-4096 | 1 MB | 20 | 10.280 | 97.28 | 2.306 | 433.67 |
| Ed25519 | 10 MB | 10 | 16.345 | 611.82 | 15.541 | 643.47 |
| RSA-2048 | 10 MB | 10 | 17.350 | 576.38 | 16.507 | 605.79 |
| RSA-3072 | 10 MB | 10 | 22.709 | 440.36 | 15.093 | 662.55 |
| RSA-4096 | 10 MB | 10 | 22.779 | 439.01 | 16.128 | 620.05 |
| Ed25519 | 50 MB | 5 | 74.635 | 669.93 | 75.167 | 665.18 |
| RSA-2048 | 50 MB | 5 | 72.422 | 690.40 | 73.531 | 679.98 |
| RSA-3072 | 50 MB | 5 | 80.364 | 622.17 | 79.555 | 628.49 |
| RSA-4096 | 50 MB | 5 | 79.996 | 625.03 | 75.167 | 665.18 |

## Reproduction

```powershell
python312 scripts/benchmark_signet.py
```
