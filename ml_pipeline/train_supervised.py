"""Train the supervised LightGBM flow classifier and export to ONNX.

Usage:
    python -m ml_pipeline.train_supervised \
        --data-dir ml_pipeline/data \
        --output ml_pipeline/models/supervised_flow.onnx
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import lightgbm as lgb
import numpy as np
import onnx
import onnxruntime as ort
import onnxmltools
import polars as pl
from onnxmltools.convert.common.data_types import FloatTensorType
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
)

from src.features.schema import CLASS_NAMES, FEATURE_NAMES, NUM_FEATURES


def _load_split(path: Path) -> tuple[np.ndarray, np.ndarray]:
    df = pl.read_parquet(path)
    X = df.select(list(FEATURE_NAMES)).to_numpy().astype(np.float32)
    y = df["label_id"].to_numpy().astype(np.int64)
    return X, y


def export_and_verify_onnx(
    model: lgb.LGBMClassifier,
    X_sample: np.ndarray,
    output_path: Path,
) -> None:
    """Convert trained LightGBM model to ONNX and verify inference parity."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    initial_types = [("float_input", FloatTensorType([None, NUM_FEATURES]))]
    onnx_model = onnxmltools.convert_lightgbm(
        model,
        initial_types=initial_types,
        target_opset=15,
        zipmap=False,
    )
    onnx.checker.check_model(onnx_model)
    onnxmltools.utils.save_model(onnx_model, str(output_path))
    print(f"[train_supervised] Exported ONNX model -> {output_path}")

    # Verify ONNX Runtime predictions match scikit-learn/LightGBM API
    sess = ort.InferenceSession(str(output_path), providers=["CPUExecutionProvider"])
    input_name = sess.get_inputs()[0].name
    ort_labels, ort_probs = sess.run(None, {input_name: X_sample})

    lgb_labels = model.predict(X_sample)
    lgb_probs = model.predict_proba(X_sample)

    if not np.array_equal(ort_labels, lgb_labels):
        mismatches = int(np.sum(ort_labels != lgb_labels))
        raise RuntimeError(
            f"ONNX label parity check failed: {mismatches}/{len(X_sample)} mismatches"
        )

    max_prob_diff = float(np.max(np.abs(ort_probs - lgb_probs)))
    if max_prob_diff > 1e-4:
        raise RuntimeError(
            f"ONNX probability parity check failed: max diff = {max_prob_diff:.6f}"
        )

    print(
        f"[train_supervised] ONNX parity verified "
        f"(n={len(X_sample)}, max_prob_diff={max_prob_diff:.2e})"
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Train supervised LightGBM model.")
    parser.add_argument("--data-dir", type=Path, default=Path("ml_pipeline/data"))
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("ml_pipeline/models/supervised_flow.onnx"),
    )
    parser.add_argument("--n-estimators", type=int, default=300)
    parser.add_argument("--learning-rate", type=float, default=0.05)
    parser.add_argument("--seed", type=int, default=42)
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    X_train, y_train = _load_split(args.data_dir / "train.parquet")
    X_val, y_val = _load_split(args.data_dir / "val.parquet")
    X_test, y_test = _load_split(args.data_dir / "test.parquet")

    print(
        f"[train_supervised] Loaded train={len(X_train):,}, "
        f"val={len(X_val):,}, test={len(X_test):,}"
    )

    model = lgb.LGBMClassifier(
        objective="multiclass",
        num_class=len(CLASS_NAMES),
        n_estimators=args.n_estimators,
        learning_rate=args.learning_rate,
        num_leaves=63,
        class_weight="balanced",
        random_state=args.seed,
        n_jobs=-1,
        verbose=-1,
    )

    model.fit(
        X_train,
        y_train,
        eval_set=[(X_val, y_val)],
        callbacks=[lgb.early_stopping(stopping_rounds=25, verbose=False)],
    )

    y_pred = model.predict(X_test)
    acc = float(accuracy_score(y_test, y_pred))
    macro_f1 = float(f1_score(y_test, y_pred, average="macro", zero_division=0))

    present_labels = sorted(set(y_test.tolist()) | set(y_pred.tolist()))
    present_names = [CLASS_NAMES[i] for i in present_labels]
    report_str = classification_report(
        y_test,
        y_pred,
        labels=present_labels,
        target_names=present_names,
        zero_division=0,
    )
    report_dict = classification_report(
        y_test,
        y_pred,
        labels=present_labels,
        target_names=present_names,
        output_dict=True,
        zero_division=0,
    )

    print("\n[train_supervised] Test Set Evaluation:")
    print(report_str)

    sample = X_test[: min(256, len(X_test))]
    export_and_verify_onnx(model, sample, args.output)

    eval_path = args.output.with_name("supervised_eval.json")
    eval_payload = {
        "model_type": "LGBMClassifier",
        "num_features": NUM_FEATURES,
        "feature_names": list(FEATURE_NAMES),
        "class_names": list(CLASS_NAMES),
        "best_iteration": int(getattr(model, "best_iteration_", args.n_estimators)),
        "test_accuracy": acc,
        "test_macro_f1": macro_f1,
        "classification_report": report_dict,
        "confusion_matrix": confusion_matrix(
            y_test, y_pred, labels=list(range(len(CLASS_NAMES)))
        ).tolist(),
    }
    eval_path.write_text(json.dumps(eval_payload, indent=2) + "\n")
    print(f"[train_supervised] Saved evaluation report -> {eval_path}")


if __name__ == "__main__":
    main()
