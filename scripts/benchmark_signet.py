"""Reproducible performance benchmark harness for Signet.

Measures key generation, PBES2 key serialization, pure primitive signing and
verification, streaming SHA-256 hashing, and end-to-end file signing and
verification across controlled payload sizes and repetitions.

Run from the repository root:

    python312 scripts/benchmark_signet.py
"""

from __future__ import annotations

import csv
import importlib.metadata
import json
import os
import platform
import statistics
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from signet import __version__, crypto, signature

FILE_SIZES: tuple[tuple[str, int, int], ...] = (
    ("1 KB", 1024, 30),
    ("64 KB", 64 * 1024, 30),
    ("1 MB", 1024 * 1024, 20),
    ("10 MB", 10 * 1024 * 1024, 10),
    ("50 MB", 50 * 1024 * 1024, 5),
)

KEY_PROFILES: tuple[tuple[str, str, int, int], ...] = (
    ("Ed25519", crypto.ALGORITHM_ED25519, 0, 50),
    ("RSA-2048", crypto.ALGORITHM_RSA_PSS_SHA256, 2048, 10),
    ("RSA-3072", crypto.ALGORITHM_RSA_PSS_SHA256, 3072, 5),
    ("RSA-4096", crypto.ALGORITHM_RSA_PSS_SHA256, 4096, 5),
)


def measure_ms(fn: Callable[[], Any], repetitions: int, warmup: int = 1) -> dict[str, float]:
    for _ in range(warmup):
        fn()
    samples: list[float] = []
    for _ in range(repetitions):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    return {
        "reps": repetitions,
        "mean_ms": round(statistics.mean(samples), 4),
        "median_ms": round(statistics.median(samples), 4),
        "stdev_ms": round(statistics.stdev(samples), 4) if len(samples) > 1 else 0.0,
        "min_ms": round(min(samples), 4),
        "max_ms": round(max(samples), 4),
    }


def collect_environment() -> dict[str, Any]:
    return {
        "timestamp_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "signet_version": __version__,
        "os": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
        "python_version": platform.python_version(),
        "cryptography_version": importlib.metadata.version("cryptography"),
        "rich_version": importlib.metadata.version("rich"),
    }


def run_benchmarks() -> dict[str, Any]:
    env = collect_environment()
    keygen_results: list[dict[str, Any]] = []
    primitive_results: list[dict[str, Any]] = []
    pbes2_results: list[dict[str, Any]] = []
    file_results: list[dict[str, Any]] = []
    sha256_results: list[dict[str, Any]] = []

    keys: dict[str, tuple[Any, Any, str, str]] = {}
    sample_payload = b"signet:v1\n" + (b"x" * 246)
    passphrase = b"benchmark-passphrase-2026"

    for label, algorithm, rsa_bits, keygen_reps in KEY_PROFILES:
        kg_stats = measure_ms(
            lambda a=algorithm, b=rsa_bits: crypto.generate_private_key(a, b or crypto.DEFAULT_RSA_BITS),
            repetitions=keygen_reps,
            warmup=1,
        )
        keygen_results.append({"profile": label, "algorithm": algorithm, "rsa_bits": rsa_bits or 256, **kg_stats})

        priv = crypto.generate_private_key(algorithm, rsa_bits or crypto.DEFAULT_RSA_BITS)
        pub = priv.public_key()
        key_id = crypto.key_id_from_fingerprint(crypto.public_key_fingerprint(pub))
        keys[label] = (priv, pub, algorithm, key_id)

        sig_sample = crypto.sign_bytes(priv, algorithm, sample_payload)
        prim_reps = 200 if label == "Ed25519" else 50
        sign_stats = measure_ms(
            lambda p=priv, a=algorithm: crypto.sign_bytes(p, a, sample_payload),
            repetitions=prim_reps,
            warmup=3,
        )
        verify_stats = measure_ms(
            lambda u=pub, a=algorithm, s=sig_sample: crypto.verify_bytes(u, a, sample_payload, s),
            repetitions=prim_reps,
            warmup=3,
        )
        primitive_results.append({
            "profile": label,
            "algorithm": algorithm,
            "sig_bytes": len(sig_sample),
            "sign": sign_stats,
            "verify": verify_stats,
        })

        if label in ("Ed25519", "RSA-3072"):
            enc_pem = crypto.serialize_private_key(priv, passphrase)
            enc_stats = measure_ms(
                lambda p=priv: crypto.serialize_private_key(p, passphrase),
                repetitions=40,
                warmup=2,
            )
            dec_stats = measure_ms(
                lambda data=enc_pem: crypto.load_private_key(data, passphrase),
                repetitions=40,
                warmup=2,
            )
            pbes2_results.append({
                "profile": label,
                "pem_bytes": len(enc_pem),
                "encrypt": enc_stats,
                "decrypt": dec_stats,
            })

    with tempfile.TemporaryDirectory(prefix="signet-bench-") as tmp_dir:
        workdir = Path(tmp_dir)
        seed_block = os.urandom(64 * 1024)

        for size_label, size_bytes, reps in FILE_SIZES:
            doc_path = workdir / f"payload_{size_bytes}.bin"
            with open(doc_path, "wb") as fh:
                remaining = size_bytes
                while remaining > 0:
                    chunk = seed_block if remaining >= len(seed_block) else seed_block[:remaining]
                    fh.write(chunk)
                    remaining -= len(chunk)

            hash_stats = measure_ms(lambda p=doc_path: crypto.hash_file(p), repetitions=reps, warmup=1)
            size_mb = size_bytes / (1024.0 * 1024.0)
            sha256_results.append({
                "size_label": size_label,
                "size_bytes": size_bytes,
                **hash_stats,
                "throughput_mb_s": round(size_mb / (hash_stats["mean_ms"] / 1000.0), 2),
            })

            for label, _, _, _ in KEY_PROFILES:
                priv, pub, algorithm, key_id = keys[label]
                sig_path = workdir / f"payload_{size_bytes}_{label}.sig"

                sign_stats = measure_ms(
                    lambda dp=doc_path, pr=priv, al=algorithm, ki=key_id, sp=sig_path: signature.create_signature(
                        dp, pr, al, ki, "Benchmark", sp
                    ),
                    repetitions=reps,
                    warmup=1,
                )
                verify_stats = measure_ms(
                    lambda dp=doc_path, sp=sig_path, pu=pub: signature.verify_file(dp, sp, pu),
                    repetitions=reps,
                    warmup=1,
                )
                file_results.append({
                    "profile": label,
                    "size_label": size_label,
                    "size_bytes": size_bytes,
                    "sign_mean_ms": sign_stats["mean_ms"],
                    "sign_median_ms": sign_stats["median_ms"],
                    "sign_stdev_ms": sign_stats["stdev_ms"],
                    "sign_mb_s": round(size_mb / (sign_stats["mean_ms"] / 1000.0), 2),
                    "verify_mean_ms": verify_stats["mean_ms"],
                    "verify_median_ms": verify_stats["median_ms"],
                    "verify_stdev_ms": verify_stats["stdev_ms"],
                    "verify_mb_s": round(size_mb / (verify_stats["mean_ms"] / 1000.0), 2),
                    "reps": reps,
                })

    return {
        "environment": env,
        "keygen": keygen_results,
        "primitives": primitive_results,
        "pbes2": pbes2_results,
        "sha256": sha256_results,
        "file_operations": file_results,
    }


def write_outputs(results: dict[str, Any], results_dir: Path) -> None:
    results_dir.mkdir(parents=True, exist_ok=True)
    json_path = results_dir / "benchmark_results.json"
    json_lines = ["{"]
    keys = list(results.keys())
    for idx, key in enumerate(keys):
        comma = "," if idx < len(keys) - 1 else ""
        val = results[key]
        if isinstance(val, list):
            json_lines.append(f'  "{key}": [')
            for r_idx, item in enumerate(val):
                r_comma = "," if r_idx < len(val) - 1 else ""
                json_lines.append("    " + json.dumps(item, separators=(", ", ": ")) + r_comma)
            json_lines.append(f"  ]{comma}")
        else:
            json_lines.append(f'  "{key}": ' + json.dumps(val, separators=(", ", ": ")) + comma)
    json_lines.append("}")
    json_path.write_text("\n".join(json_lines) + "\n", encoding="utf-8")

    csv_path = results_dir / "benchmark_results.csv"
    fieldnames = [
        "profile", "size_label", "size_bytes", "reps",
        "sign_mean_ms", "sign_median_ms", "sign_stdev_ms", "sign_mb_s",
        "verify_mean_ms", "verify_median_ms", "verify_stdev_ms", "verify_mb_s",
    ]
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results["file_operations"])

    env = results["environment"]
    lines = [
        "# Signet Performance Benchmark Summary",
        "",
        "## Test Environment",
        "",
        f"- Timestamp (UTC): `{env['timestamp_utc']}`",
        f"- Signet Version: `{env['signet_version']}`",
        f"- Operating System: `{env['os']}`",
        f"- CPU / Logical Cores: `{env['processor']}` ({env['cpu_count']} logical processors)",
        f"- Python: `{env['python_version']}`",
        f"- cryptography: `{env['cryptography_version']}`",
        "",
        "## Key Generation Latency",
        "",
        "| Profile | Reps | Mean (ms) | Median (ms) | Stdev (ms) |",
        "|---|---:|---:|---:|---:|",
    ]
    for row in results["keygen"]:
        lines.append(
            f"| {row['profile']} | {row['reps']} | {row['mean_ms']:.3f} | {row['median_ms']:.3f} | {row['stdev_ms']:.3f} |"
        )

    lines.extend([
        "",
        "## Pure Cryptographic Primitive Latency (256-Byte Canonical Payload)",
        "",
        "| Profile | Sig Size (B) | Sign Mean (ms) | Verify Mean (ms) |",
        "|---|---:|---:|---:|",
    ])
    for row in results["primitives"]:
        lines.append(
            f"| {row['profile']} | {row['sig_bytes']} | {row['sign']['mean_ms']:.4f} | {row['verify']['mean_ms']:.4f} |"
        )

    lines.extend([
        "",
        "## End-to-End File Sign and Verify Performance",
        "",
        "| Profile | File Size | Reps | Sign Mean (ms) | Sign (MB/s) | Verify Mean (ms) | Verify (MB/s) |",
        "|---|---|---:|---:|---:|---:|---:|",
    ])
    for row in results["file_operations"]:
        lines.append(
            f"| {row['profile']} | {row['size_label']} | {row['reps']} | "
            f"{row['sign_mean_ms']:.3f} | {row['sign_mb_s']:.2f} | "
            f"{row['verify_mean_ms']:.3f} | {row['verify_mb_s']:.2f} |"
        )

    lines.extend([
        "",
        "## Reproduction",
        "",
        "```powershell",
        "python312 scripts/benchmark_signet.py",
        "```",
        "",
    ])
    (results_dir / "benchmark_summary.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    results = run_benchmarks()
    out_dir = PROJECT_ROOT / "results"
    write_outputs(results, out_dir)
    print(f"Benchmarks complete. Saved outputs to {out_dir}")


if __name__ == "__main__":
    main()
