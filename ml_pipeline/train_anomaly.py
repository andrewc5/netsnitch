"""Train the unsupervised Isolation Forest anomaly detector and export to ONNX.

Trains exclusively on Benign flows so the model learns a baseline of normal
network behavior and flags zero-day / novel deviations in Stage 3 inference.

Usage:
    python -m ml_pipeline.train_anomaly \
        --data-dir ml_pipeline/data \
        --output ml_pipeline/models/anomaly_flow.onnx
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import onnx
import onnxruntime as ort
import polars as pl
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from src.features.schema import FEATURE_NAMES, LABEL_TO_ID, NUM_FEATURES

BENIGN_ID = LABEL_TO_ID["Benign"]


def _load_split(path: Path) -> tuple[np.ndarray, np.ndarray]:
    df = pl.read_parquet(path)
    X = df.select(list(FEATURE_NAMES)).to_numpy().astype(np.float32)
    y = df["label_id"].to_numpy().astype(np.int64)
    return X, y


def export_and_verify_onnx(
    pipeline: Pipeline,
    X_sample: np.ndarray,
    output_path: Path,
) -> None:
    """Convert StandardScaler + IsolationForest pipeline to ONNX and verify parity."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    initial_types = [("float_input", FloatTensorType([None, NUM_FEATURES]))]
    onnx_model = convert_sklearn(
        pipeline,
        initial_types=initial_types,
        target_opset={"": 15, "ai.onnx.ml": 3},
    )
    onnx.checker.check_model(onnx_model)
    output_path.write_bytes(onnx_model.SerializeToString())
    print(f"[train_anomaly] Exported ONNX model -> {output_path}")

    # Verify ONNX Runtime outputs match scikit-learn pipeline
    sess = ort.InferenceSession(str(output_path), providers=["CPUExecutionProvider"])
    input_name = sess.get_inputs()[0].name
    ort_labels, ort_scores = sess.run(None, {input_name: X_sample})

    sk_labels = pipeline.predict(X_sample)
    sk_scores = pipeline.decision_function(X_sample).reshape(-1, 1)

    if not np.array_equal(ort_labels.ravel(), sk_labels.ravel()):
        mismatches = int(np.sum(ort_labels.ravel() != sk_labels.ravel()))
        raise RuntimeError(
            f"ONNX anomaly label parity failed: {mismatches}/{len(X_sample)} mismatches"
        )

    max_score_diff = float(np.max(np.abs(ort_scores - sk_scores)))
    if max_score_diff > 1e-4:
        raise RuntimeError(
            f"ONNX anomaly score parity failed: max diff = {max_score_diff:.6f}"
        )

    print(
        f"[train_anomaly] ONNX parity verified "
        f"(n={len(X_sample)}, max_score_diff={max_score_diff:.2e})"
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Train Isolation Forest anomaly model.")
    parser.add_argument("--data-dir", type=Path, default=Path("ml_pipeline/data"))
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("ml_pipeline/models/anomaly_flow.onnx"),
    )
    parser.add_argument("--n-estimators", type=int, default=200)
    parser.add_argument("--contamination", type=float, default=0.02)
    parser.add_argument("--seed", type=int, default=42)
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    X_train, y_train = _load_split(args.data_dir / "train.parquet")
    X_test, y_test = _load_split(args.data_dir / "test.parquet")

    # Filter training set to Benign flows only
    X_benign = X_train[y_train == BENIGN_ID]
    if len(X_benign) == 0:
        raise RuntimeError("No Benign flows found in train.parquet.")

    print(
        f"[train_anomaly] Training on {len(X_benign):,} Benign flows "
        f"(test set: {len(X_test):,} mixed flows)"
    )

    pipeline = Pipeline(
        steps=[
            ("scaler", StandardScaler()),
            (
                "iforest",
                IsolationForest(
                    n_estimators=args.n_estimators,
                    contamination=args.contamination,
                    random_state=args.seed,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    pipeline.fit(X_benign)

    # Evaluate anomaly detection: 1 = Attack (outlier), 0 = Benign (inlier)
    y_binary = (y_test != BENIGN_ID).astype(np.int64)
    # Negate decision_function so higher score == more anomalous
    anomaly_scores = -pipeline.decision_function(X_test)

    roc_auc = float(roc_auc_score(y_binary, anomaly_scores))
    pr_auc = float(average_precision_score(y_binary, anomaly_scores))
    benign_scores = anomaly_scores[y_binary == 0]
    attack_scores = anomaly_scores[y_binary == 1]

    print(f"[train_anomaly] Test ROC-AUC: {roc_auc:.4f} | PR-AUC: {pr_auc:.4f}")
    print(
        f"[train_anomaly] Benign mean score: {np.mean(benign_scores):.4f} | "
        f"Attack mean score: {np.mean(attack_scores):.4f}"
    )

    sample = X_test[: min(256, len(X_test))]
    export_and_verify_onnx(pipeline, sample, args.output)

    eval_path = args.output.with_name("anomaly_eval.json")
    eval_payload = {
        "model_type": "Pipeline(StandardScaler, IsolationForest)",
        "num_features": NUM_FEATURES,
        "feature_names": list(FEATURE_NAMES),
        "train_benign_samples": int(len(X_benign)),
        "contamination": args.contamination,
        "test_roc_auc": roc_auc,
        "test_pr_auc": pr_auc,
        "benign_score_mean": float(np.mean(benign_scores)),
        "attack_score_mean": float(np.mean(attack_scores)),
    }
    eval_path.write_text(json.dumps(eval_payload, indent=2) + "\n")
    print(f"[train_anomaly] Saved evaluation report -> {eval_path}")


if __name__ == "__main__":
    main()
