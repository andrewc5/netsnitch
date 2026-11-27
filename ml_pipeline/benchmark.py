"""Benchmark inference throughput and per-flow latency for NetSnitch.

Measures Stage 1 (Fast-Path), Stage 2 (Supervised ONNX), and Stage 3 (Anomaly ONNX)
latency on flows from `ml_pipeline/data/test.parquet` (or synthetic data if absent).

Usage:
    python -m ml_pipeline.benchmark --n-flows 5000
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import numpy as np
import polars as pl

from ml_pipeline.preprocess import generate_synthetic_dataset
from src.config import load_config
from src.engine.ml_inference import HybridDetectionEngine
from src.features.schema import FEATURE_NAMES


def _summarize_latencies(latencies_s: list[float]) -> dict[str, float]:
    arr_ms = np.asarray(latencies_s, dtype=np.float64) * 1000.0
    total_s = float(np.sum(latencies_s))
    return {
        "count": int(len(arr_ms)),
        "total_seconds": round(total_s, 4),
        "throughput_flows_per_sec": round(len(arr_ms) / max(total_s, 1e-9), 1),
        "mean_ms": round(float(np.mean(arr_ms)), 4),
        "p50_ms": round(float(np.percentile(arr_ms, 50)), 4),
        "p95_ms": round(float(np.percentile(arr_ms, 95)), 4),
        "p99_ms": round(float(np.percentile(arr_ms, 99)), 4),
    }


def run_benchmark(n_flows: int = 5000, data_dir: Path = Path("ml_pipeline/data")) -> dict:
    config = load_config()
    engine = HybridDetectionEngine(config=config.inference)

    test_path = data_dir / "test.parquet"
    if test_path.exists():
        df = pl.read_parquet(test_path)
    else:
        print("[benchmark] test.parquet not found; generating synthetic flows...")
        df = generate_synthetic_dataset(n_samples=max(n_flows, 1000))

    vectors = df.select(list(FEATURE_NAMES)).to_numpy().astype(np.float32)
    if len(vectors) < n_flows:
        repeats = (n_flows // len(vectors)) + 1
        vectors = np.tile(vectors, (repeats, 1))
    vectors = vectors[:n_flows]

    # Warmup
    dummy_meta = {"src_ip": "172.28.10.10", "dst_ip": "172.28.20.10"}
    dummy_heur = {"syn_ack_ratio": 0.2, "rst_ratio": 0.0, "down_up_ratio": 0.8}
    for i in range(min(50, len(vectors))):
        engine.evaluate(dummy_meta, vectors[i], dummy_heur)

    latencies: list[float] = []
    stage_counts: dict[str, int] = {}

    for vec in vectors:
        t0 = time.perf_counter()
        res = engine.evaluate(dummy_meta, vec, dummy_heur)
        latencies.append(time.perf_counter() - t0)
        stage_counts[res.stage] = stage_counts.get(res.stage, 0) + 1

    stats = _summarize_latencies(latencies)
    report = {
        "benchmark": stats,
        "stage_breakdown": stage_counts,
        "models_loaded": {
            "fast_path": engine.fast_path is not None,
            "supervised_onnx": engine.supervised is not None,
            "anomaly_onnx": engine.anomaly is not None,
        },
    }
    return report


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Benchmark NetSnitch detection engine.")
    parser.add_argument("--n-flows", type=int, default=5000)
    parser.add_argument("--data-dir", type=Path, default=Path("ml_pipeline/data"))
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("ml_pipeline/models/benchmark.json"),
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    report = run_benchmark(n_flows=args.n_flows, data_dir=args.data_dir)
    stats = report["benchmark"]

    print("\n═══════════════════════════════════════════════════════")
    print("  NetSnitch Inference Benchmark")
    print("═══════════════════════════════════════════════════════")
    print(f"  Flows evaluated:  {stats['count']:,}")
    print(f"  Throughput:       {stats['throughput_flows_per_sec']:,.1f} flows/sec")
    print(f"  Mean latency:     {stats['mean_ms']:.4f} ms")
    print(f"  p50 latency:      {stats['p50_ms']:.4f} ms")
    print(f"  p95 latency:      {stats['p95_ms']:.4f} ms")
    print(f"  p99 latency:      {stats['p99_ms']:.4f} ms")
    print(f"  Stage breakdown:  {report['stage_breakdown']}")
    print("═══════════════════════════════════════════════════════\n")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(f"[benchmark] Saved report -> {args.output}")


if __name__ == "__main__":
    main()
