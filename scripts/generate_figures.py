"""Generate architecture diagram and benchmark plots for Signet.

Reads results/benchmark_results.json and writes 300 DPI PNG figures to:
    - docs/figures/architecture_diagram.png
    - results/figures/benchmark_latency_throughput.png
    - results/figures/benchmark_throughput_curve.png

Run from the repository root:

    python312 scripts/generate_figures.py
"""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.patches as patches
import matplotlib.pyplot as plt
import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parents[1]

NAVY = "#1B3A5C"
TEAL = "#0E7C7B"
AMBER = "#C27803"
CRIMSON = "#B42318"
SLATE = "#475467"
LIGHT_BG = "#F8FAFC"
BORDER = "#CBD5E1"


def configure_style() -> None:
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 9,
        "axes.titlesize": 10,
        "axes.titleweight": "bold",
        "axes.labelsize": 9,
        "axes.edgecolor": "#94A3B8",
        "axes.linewidth": 0.8,
        "grid.color": "#E2E8F0",
        "grid.linestyle": "--",
        "grid.linewidth": 0.6,
        "legend.frameon": True,
        "legend.facecolor": "white",
        "legend.edgecolor": "#CBD5E1",
        "legend.fontsize": 8,
    })


def _draw_box(ax, x, y, w, h, title, subtitle="", facecolor="white", edgecolor=NAVY, title_color=NAVY):
    rect = patches.FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.015,rounding_size=0.02",
        facecolor=facecolor,
        edgecolor=edgecolor,
        linewidth=1.2,
    )
    ax.add_patch(rect)
    if subtitle:
        ax.text(x + w / 2, y + h * 0.64, title, ha="center", va="center", fontsize=8.8, fontweight="bold", color=title_color)
        ax.text(x + w / 2, y + h * 0.28, subtitle, ha="center", va="center", fontsize=7.4, color="#334155")
    else:
        ax.text(x + w / 2, y + h / 2, title, ha="center", va="center", fontsize=8.8, fontweight="bold", color=title_color)


def _arrow(ax, x1, y1, x2, y2, color=SLATE, style="-|>", rad=0.0):
    ax.annotate(
        "",
        xy=(x2, y2),
        xytext=(x1, y1),
        arrowprops=dict(
            arrowstyle=style,
            color=color,
            lw=1.2,
            connectionstyle=f"arc3,rad={rad}",
        ),
    )


def build_architecture_diagram(output_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(9.2, 4.7), dpi=300)
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 5.2)
    ax.axis("off")

    # Zone frames
    sign_zone = patches.FancyBboxPatch(
        (0.15, 2.82), 9.7, 2.22,
        boxstyle="round,pad=0.02,rounding_size=0.06",
        facecolor="#F8FAFC", edgecolor="#CBD5E1", linewidth=1.0, linestyle="--",
    )
    verify_zone = patches.FancyBboxPatch(
        (0.15, 0.12), 9.7, 2.34,
        boxstyle="round,pad=0.02,rounding_size=0.06",
        facecolor="#F8FAFC", edgecolor="#CBD5E1", linewidth=1.0, linestyle="--",
    )
    ax.add_patch(sign_zone)
    ax.add_patch(verify_zone)

    ax.text(0.32, 4.86, "A. Signing Pipeline (Local Signer Host)", fontsize=9.2, fontweight="bold", color=NAVY)
    ax.text(1.52, 2.28, "B. Dual-Check Verification & Decoupled Trust Store (Verifier Host)", fontsize=9.2, fontweight="bold", color=TEAL)

    # Signing row
    _draw_box(ax, 0.35, 3.72, 1.55, 0.90, "Document", "Arbitrary file\n(1 MB chunks)", "#FFFFFF", NAVY)
    _draw_box(ax, 2.25, 3.72, 1.75, 0.90, "SHA-256 Digest", "Streaming hash\n+ file_size", "#EFF6FF", NAVY)
    _draw_box(ax, 4.35, 3.72, 1.95, 0.90, "Canonical Payload", "signet:v1\\n + sorted\ncompact JSON", "#EFF6FF", NAVY)
    _draw_box(ax, 6.65, 3.72, 1.65, 0.90, "Sign Engine", "Ed25519 or\nRSA-PSS-SHA256", "#ECFDF5", TEAL, TEAL)
    _draw_box(ax, 8.55, 3.72, 1.15, 0.90, ".sig Sidecar", "Metadata +\nBase64 sig", "#FEF3C7", AMBER, AMBER)

    # Private keystore feeding Sign Engine
    _draw_box(
        ax, 3.65, 2.94, 4.65, 0.56,
        "Encrypted Keystore (~/.signet/keys/*.priv.pem)",
        "PKCS#8 PBES2 (PBKDF2-SHA256 + AES-256-CBC) via passphrase/env",
        "#FFF7ED", AMBER, "#9A3412",
    )

    _arrow(ax, 1.90, 4.17, 2.25, 4.17, NAVY)
    _arrow(ax, 4.00, 4.17, 4.35, 4.17, NAVY)
    _arrow(ax, 6.30, 4.17, 6.65, 4.17, NAVY)
    _arrow(ax, 8.30, 4.17, 8.55, 4.17, TEAL)
    _arrow(ax, 7.45, 3.50, 7.45, 3.72, AMBER)

    # Transfer bus from .sig + Document to Verifier Stage 1
    ax.plot([9.12, 9.12, 1.27], [3.72, 2.64, 2.64], color=AMBER, lw=1.3)
    _arrow(ax, 1.27, 2.64, 1.27, 2.08, AMBER)
    ax.text(5.20, 2.67, "Detached transport: Document + <file>.sig (offline)", fontsize=7.6, color="#92400E", ha="center", va="bottom",
            bbox=dict(boxstyle="round,pad=0.15", facecolor="white", edgecolor="none"))

    # Verification row
    _draw_box(ax, 0.35, 1.14, 1.85, 0.92, "1. Digest Check", "Re-hash file;\nhmac.compare_digest", "#EFF6FF", NAVY)
    _draw_box(ax, 2.55, 1.14, 2.15, 0.92, "2. Signature Check", "Rebuild canonical JSON;\nverify with SPKI key", "#ECFDF5", TEAL, TEAL)
    _draw_box(ax, 5.05, 1.14, 2.25, 0.92, "3. Keystore & Pin", "Verify PEM fingerprint\nagainst trust.json", "#FFF7ED", AMBER, "#9A3412")
    _draw_box(ax, 7.65, 1.14, 2.05, 0.92, "Verdict Output", "CLI / Rich TUI / --json\nExit codes 0 / 1 / 2", "#FFFFFF", NAVY)

    # Reject badges below checks
    _draw_box(ax, 0.35, 0.26, 1.85, 0.56, "file_modified", "or file_missing (exit 1)", "#FEF2F2", CRIMSON, CRIMSON)
    _draw_box(ax, 2.55, 0.26, 2.15, 0.56, "signature_invalid", "Tamper / wrong key (exit 1)", "#FEF2F2", CRIMSON, CRIMSON)
    _draw_box(ax, 5.05, 0.26, 2.25, 0.56, "Trust State", "trusted / not trusted /\nunverified (--require-trusted)", "#F8FAFC", SLATE, SLATE)
    _draw_box(ax, 7.65, 0.26, 2.05, 0.56, "Public Keys", "<key_id>.pub.pem +\n<key_id>.json SPKI pin", "#F8FAFC", SLATE, SLATE)

    _arrow(ax, 2.20, 1.60, 2.55, 1.60, NAVY)
    _arrow(ax, 4.70, 1.60, 5.05, 1.60, TEAL)
    _arrow(ax, 7.30, 1.60, 7.65, 1.60, AMBER)
    _arrow(ax, 1.27, 1.14, 1.27, 0.82, CRIMSON)
    _arrow(ax, 3.62, 1.14, 3.62, 0.82, CRIMSON)
    _arrow(ax, 6.17, 1.14, 6.17, 0.82, SLATE)
    _arrow(ax, 7.65, 0.54, 7.30, 1.32, SLATE)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.tight_layout(pad=0.2)
    fig.savefig(output_path, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def build_benchmark_figures(results: dict, figures_dir: Path) -> None:
    figures_dir.mkdir(parents=True, exist_ok=True)
    profiles = ["Ed25519", "RSA-2048", "RSA-3072", "RSA-4096"]
    colors = {"Ed25519": TEAL, "RSA-2048": NAVY, "RSA-3072": AMBER, "RSA-4096": CRIMSON}
    markers = {"Ed25519": "o", "RSA-2048": "s", "RSA-3072": "^", "RSA-4096": "D"}

    sizes = [row["size_label"] for row in results["sha256"]]
    x_idx = np.arange(len(sizes))

    # Figure 1: Dual panel (a) End-to-End Sign Latency, (b) Keygen & Pure Primitive Latency
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.4, 3.8), dpi=300)

    for prof in profiles:
        rows = [r for r in results["file_operations"] if r["profile"] == prof]
        sign_y = [r["sign_mean_ms"] for r in rows]
        ax1.plot(x_idx, sign_y, marker=markers[prof], lw=1.8, color=colors[prof], label=prof)

    sha_y = [r["mean_ms"] for r in results["sha256"]]
    ax1.plot(x_idx, sha_y, linestyle="--", marker="x", lw=1.4, color=SLATE, label="SHA-256 only")

    ax1.set_yscale("log")
    ax1.set_xticks(x_idx)
    ax1.set_xticklabels(sizes)
    ax1.set_xlabel("Document Payload Size")
    ax1.set_ylabel("Mean Signing Latency (ms, log scale)")
    ax1.set_title("(a) End-to-End File Signing Latency")
    ax1.grid(True, which="both", alpha=0.5)
    ax1.legend(loc="upper left", ncol=2)

    # Panel (b): Keygen, Primitive Sign, Primitive Verify
    kg_map = {r["profile"]: r["mean_ms"] for r in results["keygen"]}
    prim_map = {r["profile"]: r for r in results["primitives"]}
    bar_x = np.arange(len(profiles))
    width = 0.25

    kg_vals = [kg_map[p] for p in profiles]
    ps_vals = [prim_map[p]["sign"]["mean_ms"] for p in profiles]
    pv_vals = [prim_map[p]["verify"]["mean_ms"] for p in profiles]

    ax2.bar(bar_x - width, kg_vals, width, label="Keygen", color=NAVY)
    ax2.bar(bar_x, ps_vals, width, label="Sign (256 B)", color=TEAL)
    ax2.bar(bar_x + width, pv_vals, width, label="Verify (256 B)", color=AMBER)

    ax2.set_yscale("log")
    ax2.set_xticks(bar_x)
    ax2.set_xticklabels(profiles, rotation=10)
    ax2.set_ylabel("Mean Operation Latency (ms, log scale)")
    ax2.set_title("(b) Keygen vs Pure Primitive Latency")
    ax2.grid(True, axis="y", which="both", alpha=0.5)
    ax2.legend(loc="upper left")

    fig.tight_layout(pad=1.0)
    fig.savefig(figures_dir / "benchmark_latency_throughput.png", dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)

    # Figure 2: End-to-End Verification Throughput Curve
    fig, ax = plt.subplots(figsize=(6.4, 3.6), dpi=300)
    for prof in profiles:
        rows = [r for r in results["file_operations"] if r["profile"] == prof]
        ver_mb_s = [r["verify_mb_s"] for r in rows]
        ax.plot(x_idx, ver_mb_s, marker=markers[prof], lw=1.8, color=colors[prof], label=f"{prof} Verify")

    sha_mb_s = [r["throughput_mb_s"] for r in results["sha256"]]
    ax.plot(x_idx, sha_mb_s, linestyle="--", marker="x", lw=1.5, color=SLATE, label="SHA-256 Ceiling")

    ax.set_xticks(x_idx)
    ax.set_xticklabels(sizes)
    ax.set_xlabel("Document Payload Size")
    ax.set_ylabel("Effective Throughput (MB/s)")
    ax.set_title("End-to-End Verification Throughput vs File Size")
    ax.grid(True, alpha=0.5)
    ax.legend(loc="upper left")

    fig.tight_layout(pad=0.8)
    fig.savefig(figures_dir / "benchmark_throughput_curve.png", dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def main() -> None:
    configure_style()
    build_architecture_diagram(PROJECT_ROOT / "docs" / "figures" / "architecture_diagram.png")

    bench_path = PROJECT_ROOT / "results" / "benchmark_results.json"
    if bench_path.exists():
        results = json.loads(bench_path.read_text(encoding="utf-8"))
        build_benchmark_figures(results, PROJECT_ROOT / "results" / "figures")
        print("Generated architecture diagram and benchmark plots.")
    else:
        print("Generated architecture diagram (run scripts/benchmark_signet.py first for benchmark plots).")


if __name__ == "__main__":
    main()
