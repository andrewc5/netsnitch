"""CIC-IDS2018 preprocessing, feature alignment, and dataset splitting.

Transforms raw CIC-IDS2018 CSVs into cleaned, schema-aligned Parquet splits
(train / val / test) ready for supervised and anomaly model training.

Also provides a `--synthetic` mode so the full training and ONNX export
pipeline can be run and verified without downloading the multi-gigabyte
CIC-IDS2018 dataset.

Usage:
    # From real CIC-IDS2018 CSV directory:
    python -m ml_pipeline.preprocess --input /path/to/cicids2018_csvs --output ml_pipeline/data

    # Synthetic demo dataset:
    python -m ml_pipeline.preprocess --synthetic --output ml_pipeline/data
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import polars as pl
from sklearn.model_selection import train_test_split

from src.features.schema import (
    CLASS_NAMES,
    FEATURE_NAMES,
    FEATURE_SPECS,
    LABEL_TO_ID,
    map_cicids_label,
)


def _clean_single_dataframe(df: pl.DataFrame) -> pl.DataFrame:
    """Clean one raw CIC-IDS2018 DataFrame and align to canonical schema."""
    # Strip leading/trailing whitespace from column names
    df = df.rename({col: col.strip() for col in df.columns})

    required_raw_cols = [spec.cicids_column for spec in FEATURE_SPECS] + ["Label"]
    missing = [c for c in required_raw_cols if c not in df.columns]
    if missing:
        raise ValueError(f"Missing required CIC-IDS2018 columns: {missing}")

    df = df.select(required_raw_cols)

    # CIC-IDS2018 CSVs occasionally contain repeated header rows mid-file
    df = df.filter(pl.col("Label").cast(pl.Utf8).str.strip_chars() != "Label")

    # Map raw label strings to canonical class names and integer IDs
    mapped_labels = [
        map_cicids_label(val) if val is not None else None
        for val in df["Label"].to_list()
    ]
    df = df.with_columns(pl.Series("_mapped_label", mapped_labels)).filter(
        pl.col("_mapped_label").is_not_null()
    )

    # Cast feature columns to Float64, apply unit scaling, sanitize inf/nan, clamp >= 0
    feature_exprs: list[pl.Expr] = []
    for spec in FEATURE_SPECS:
        expr = (
            pl.col(spec.cicids_column)
            .cast(pl.Float64, strict=False)
            .fill_nan(None)
        )
        if spec.scale_to_canonical != 1.0:
            expr = expr * spec.scale_to_canonical
        expr = (
            pl.when(expr.is_infinite())
            .then(None)
            .otherwise(expr)
            .clip(lower_bound=0.0)
            .alias(spec.name)
        )
        feature_exprs.append(expr)

    label_id_expr = (
        pl.col("_mapped_label")
        .replace_strict(LABEL_TO_ID, return_dtype=pl.Int64)
        .alias("label_id")
    )

    cleaned = df.select(
        feature_exprs
        + [
            pl.col("_mapped_label").alias("label"),
            label_id_expr,
        ]
    )

    # Drop any row with nulls after sanitization (e.g. Flow Byts/s = Infinity/NaN)
    return cleaned.drop_nulls()


def load_and_clean_csvs(input_path: Path, max_rows_per_file: int | None = None) -> pl.DataFrame:
    """Load one CSV file or a directory of CSVs and return a unified DataFrame."""
    if input_path.is_file():
        csv_files = [input_path]
    elif input_path.is_dir():
        csv_files = sorted(input_path.glob("*.csv"))
    else:
        raise FileNotFoundError(f"Input path does not exist: {input_path}")

    if not csv_files:
        raise FileNotFoundError(f"No .csv files found in {input_path}")

    frames: list[pl.DataFrame] = []
    for csv_file in csv_files:
        print(f"[preprocess] Loading {csv_file.name}...")
        raw_df = pl.read_csv(
            csv_file,
            infer_schema_length=1000,
            ignore_errors=True,
            n_rows=max_rows_per_file,
        )
        cleaned = _clean_single_dataframe(raw_df)
        print(f"             -> {cleaned.height:,} valid flows")
        frames.append(cleaned)

    combined = pl.concat(frames, how="vertical")
    return combined


def generate_synthetic_dataset(n_samples: int = 12000, seed: int = 42) -> pl.DataFrame:
    """Generate a realistic synthetic flow dataset matching the canonical schema.

    Useful for CI, pipeline smoke-testing, and quick demonstrations when the
    full CIC-IDS2018 dataset is not present locally.
    """
    rng = np.random.default_rng(seed)

    # Realistic class proportions (heavy Benign, varied attack classes)
    class_weights = {
        "Benign": 0.55,
        "DoS_DDoS": 0.18,
        "PortScan_Infiltration": 0.10,
        "BruteForce": 0.08,
        "WebAttack": 0.05,
        "Bot": 0.04,
    }

    rows: list[dict[str, float | int | str]] = []
    for label_name, weight in class_weights.items():
        count = max(50, int(n_samples * weight))
        label_id = LABEL_TO_ID[label_name]

        for _ in range(count):
            if label_name == "Benign":
                proto = float(rng.choice([6, 17], p=[0.75, 0.25]))
                dur = float(rng.exponential(1500.0) + 20.0)
                fwd_pkts = float(rng.integers(3, 35))
                bwd_pkts = float(rng.integers(2, 30))
                fwd_mean = float(np.clip(rng.normal(220, 90), 40, 1400))
                bwd_mean = float(np.clip(rng.normal(480, 180), 40, 1460))
                syn, ack, rst, fin = 1.0, max(1.0, fwd_pkts - 1), 0.0, 2.0
            elif label_name == "DoS_DDoS":
                proto = 6.0
                dur = float(rng.exponential(180.0) + 1.0)
                fwd_pkts = float(rng.integers(15, 250))
                bwd_pkts = float(rng.integers(0, 5))
                fwd_mean = float(np.clip(rng.normal(64, 15), 40, 300))
                bwd_mean = float(np.clip(rng.normal(50, 15), 0, 120)) if bwd_pkts > 0 else 0.0
                syn, ack, rst, fin = float(rng.integers(5, 60)), 1.0, float(rng.integers(0, 5)), 0.0
            elif label_name == "PortScan_Infiltration":
                proto = 6.0
                dur = float(rng.exponential(12.0) + 0.5)
                fwd_pkts = float(rng.integers(1, 3))
                bwd_pkts = float(rng.integers(0, 2))
                fwd_mean = float(np.clip(rng.normal(48, 8), 40, 80))
                bwd_mean = 44.0 if bwd_pkts > 0 else 0.0
                syn, ack, rst, fin = 1.0, 0.0, float(bwd_pkts), 0.0
            elif label_name == "BruteForce":
                proto = 6.0
                dur = float(rng.exponential(650.0) + 50.0)
                fwd_pkts = float(rng.integers(8, 25))
                bwd_pkts = float(rng.integers(8, 25))
                fwd_mean = float(np.clip(rng.normal(130, 30), 60, 400))
                bwd_mean = float(np.clip(rng.normal(170, 40), 60, 500))
                syn, ack, rst, fin = 1.0, float(fwd_pkts + bwd_pkts - 2), 1.0, 1.0
            elif label_name == "WebAttack":
                proto = 6.0
                dur = float(rng.exponential(900.0) + 40.0)
                fwd_pkts = float(rng.integers(5, 18))
                bwd_pkts = float(rng.integers(4, 15))
                fwd_mean = float(np.clip(rng.normal(520, 140), 150, 1400))
                bwd_mean = float(np.clip(rng.normal(380, 120), 80, 1200))
                syn, ack, rst, fin = 1.0, float(fwd_pkts + bwd_pkts - 2), 0.0, 2.0
            else:  # Bot
                proto = 6.0
                dur = float(rng.exponential(3000.0) + 100.0)
                fwd_pkts = float(rng.integers(4, 15))
                bwd_pkts = float(rng.integers(4, 15))
                fwd_mean = float(np.clip(rng.normal(95, 20), 50, 250))
                bwd_mean = float(np.clip(rng.normal(110, 25), 50, 300))
                syn, ack, rst, fin = 1.0, float(fwd_pkts + bwd_pkts - 3), 0.0, 2.0

            fwd_bytes = fwd_pkts * fwd_mean
            bwd_bytes = bwd_pkts * bwd_mean
            dur_s = max(dur / 1000.0, 1e-4)
            total_pkts = fwd_pkts + bwd_pkts
            iat_mean = dur / max(total_pkts - 1.0, 1.0)
            iat_std = iat_mean * float(rng.uniform(0.15, 0.85))
            iat_max = iat_mean * float(rng.uniform(1.5, 4.0))

            rows.append(
                {
                    "protocol": proto,
                    "flow_duration_ms": dur,
                    "fwd_packets": fwd_pkts,
                    "bwd_packets": bwd_pkts,
                    "fwd_bytes": fwd_bytes,
                    "bwd_bytes": bwd_bytes,
                    "fwd_pkt_len_max": fwd_mean * float(rng.uniform(1.1, 1.6)),
                    "fwd_pkt_len_min": fwd_mean * float(rng.uniform(0.4, 0.9)),
                    "fwd_pkt_len_mean": fwd_mean,
                    "bwd_pkt_len_max": bwd_mean * float(rng.uniform(1.1, 1.6)),
                    "bwd_pkt_len_mean": bwd_mean,
                    "flow_bytes_per_sec": (fwd_bytes + bwd_bytes) / dur_s,
                    "flow_pkts_per_sec": total_pkts / dur_s,
                    "flow_iat_mean_ms": iat_mean,
                    "flow_iat_std_ms": iat_std,
                    "flow_iat_max_ms": iat_max,
                    "syn_flag_cnt": syn,
                    "ack_flag_cnt": ack,
                    "rst_flag_cnt": rst,
                    "fin_flag_cnt": fin,
                    "label": label_name,
                    "label_id": label_id,
                }
            )

    return pl.DataFrame(rows).sample(fraction=1.0, shuffle=True, seed=seed)


def split_and_save(
    df: pl.DataFrame,
    output_dir: Path,
    seed: int = 42,
) -> dict[str, int]:
    """Stratified 70 / 15 / 15 split saved as Parquet plus metadata.json."""
    output_dir.mkdir(parents=True, exist_ok=True)

    indices = np.arange(df.height)
    labels = df["label_id"].to_numpy()

    train_idx, temp_idx = train_test_split(
        indices, test_size=0.30, stratify=labels, random_state=seed
    )
    val_idx, test_idx = train_test_split(
        temp_idx, test_size=0.50, stratify=labels[temp_idx], random_state=seed
    )

    splits = {
        "train": df[train_idx],
        "val": df[val_idx],
        "test": df[test_idx],
    }

    counts: dict[str, int] = {}
    for name, split_df in splits.items():
        path = output_dir / f"{name}.parquet"
        split_df.write_parquet(path)
        counts[name] = split_df.height
        print(f"[preprocess] Saved {path} ({split_df.height:,} rows)")

    class_dist = {
        row["label"]: row["len"]
        for row in df.group_by("label").len().to_dicts()
    }

    metadata = {
        "feature_names": list(FEATURE_NAMES),
        "num_features": len(FEATURE_NAMES),
        "class_names": list(CLASS_NAMES),
        "label_to_id": LABEL_TO_ID,
        "splits": counts,
        "class_distribution": class_dist,
    }
    meta_path = output_dir / "metadata.json"
    meta_path.write_text(json.dumps(metadata, indent=2) + "\n")
    print(f"[preprocess] Saved {meta_path}")
    return counts


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Preprocess flow dataset for NetSnitch.")
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Path to raw CIC-IDS2018 CSV file or directory of CSVs.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("ml_pipeline/data"),
        help="Output directory for Parquet splits and metadata.json.",
    )
    parser.add_argument(
        "--synthetic",
        action="store_true",
        help="Generate a synthetic dataset instead of reading CIC-IDS2018 CSVs.",
    )
    parser.add_argument(
        "--n-samples",
        type=int,
        default=12000,
        help="Number of rows to generate when --synthetic is set.",
    )
    parser.add_argument(
        "--max-rows-per-file",
        type=int,
        default=None,
        help="Optional row cap per CSV file for quick local iteration.",
    )
    parser.add_argument("--seed", type=int, default=42, help="Random seed.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.synthetic:
        print(f"[preprocess] Generating synthetic dataset (~{args.n_samples:,} rows)...")
        df = generate_synthetic_dataset(n_samples=args.n_samples, seed=args.seed)
    elif args.input is not None:
        df = load_and_clean_csvs(args.input, max_rows_per_file=args.max_rows_per_file)
    else:
        raise SystemExit("Specify either --input <csv_dir> or --synthetic.")

    print(f"[preprocess] Total clean flows: {df.height:,}")
    split_and_save(df, args.output, seed=args.seed)


if __name__ == "__main__":
    main()
