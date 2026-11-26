"""ONNX Runtime ML inference (Stages 2 & 3) and unified HybridDetectionEngine."""

from __future__ import annotations

import logging
import math
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import numpy as np

from src.config import InferenceConfig
from src.engine.fast_path import DetectionResult, FastPathDetector
from src.features.schema import FEATURE_NAMES, ID_TO_LABEL, NUM_FEATURES

logger = logging.getLogger("netsnitch.engine")


def _to_input_tensor(features: Mapping[str, float] | Sequence[float]) -> np.ndarray:
    """Convert feature mapping or sequence into a (1, NUM_FEATURES) float32 array."""
    if isinstance(features, Mapping):
        vec = [float(features[name]) for name in FEATURE_NAMES]
    else:
        vec = [float(v) for v in features]
    if len(vec) != NUM_FEATURES:
        raise ValueError(f"Expected {NUM_FEATURES} features, got {len(vec)}")
    return np.asarray([vec], dtype=np.float32)


class SupervisedONNXModel:
    """Stage 2: Multi-class LightGBM classifier running via ONNX Runtime."""

    def __init__(self, model_path: Path | str) -> None:
        import onnxruntime as ort

        self.model_path = Path(model_path)
        self._session = ort.InferenceSession(
            str(self.model_path), providers=["CPUExecutionProvider"]
        )
        self._input_name = self._session.get_inputs()[0].name

    def predict(self, tensor: np.ndarray) -> DetectionResult:
        labels, probs = self._session.run(None, {self._input_name: tensor})
        label_id = int(labels[0])
        prob_row = probs[0]
        confidence = float(prob_row[label_id])
        category = ID_TO_LABEL.get(label_id, f"Class_{label_id}")

        is_threat = category != "Benign" and confidence >= 0.5
        return DetectionResult(
            is_threat=is_threat,
            stage="supervised" if is_threat else "benign",
            category=category,
            confidence=confidence,
            rule_name="lgbm_onnx" if is_threat else "",
            reason=f"Supervised ONNX classified {category} ({confidence:.2%})",
        )


class AnomalyONNXModel:
    """Stage 3: Unsupervised Isolation Forest anomaly detector via ONNX Runtime."""

    def __init__(self, model_path: Path | str) -> None:
        import onnxruntime as ort

        self.model_path = Path(model_path)
        self._session = ort.InferenceSession(
            str(self.model_path), providers=["CPUExecutionProvider"]
        )
        self._input_name = self._session.get_inputs()[0].name

    def predict(self, tensor: np.ndarray) -> DetectionResult:
        labels, scores = self._session.run(None, {self._input_name: tensor})
        pred_label = int(np.asarray(labels).ravel()[0])
        raw_score = float(np.asarray(scores).ravel()[0])

        # IsolationForest decision_function: < 0 indicates an outlier (anomaly).
        # Map -raw_score through a scaled logistic curve to [0.5, 1.0) for outliers.
        is_outlier = pred_label == -1
        anomaly_strength = -raw_score
        confidence = 1.0 / (1.0 + math.exp(-5.0 * anomaly_strength))

        return DetectionResult(
            is_threat=is_outlier,
            stage="anomaly" if is_outlier else "benign",
            category="Anomaly" if is_outlier else "Benign",
            confidence=float(confidence),
            rule_name="iforest_onnx" if is_outlier else "",
            reason=f"IsolationForest score={raw_score:.4f} (outlier={is_outlier})",
        )


class HybridDetectionEngine:
    """Three-stage detection pipeline: Fast-Path -> Supervised ONNX -> Anomaly ONNX."""

    def __init__(
        self,
        config: InferenceConfig,
        fast_path: FastPathDetector | None = None,
        supervised: Any | None = None,
        anomaly: Any | None = None,
    ) -> None:
        self.config = config
        self.fast_path = fast_path or (
            FastPathDetector() if config.enable_fast_path else None
        )
        self.supervised = supervised
        self.anomaly = anomaly

        if self.supervised is None and config.enable_supervised:
            sup_path = Path(config.supervised_model)
            if sup_path.exists():
                self.supervised = SupervisedONNXModel(sup_path)
                logger.info("Loaded supervised ONNX model from %s", sup_path)
            else:
                logger.warning(
                    "Supervised ONNX model not found at %s (Stage 2 disabled)", sup_path
                )

        if self.anomaly is None and config.enable_unsupervised:
            anom_path = Path(config.anomaly_model)
            if anom_path.exists():
                self.anomaly = AnomalyONNXModel(anom_path)
                logger.info("Loaded anomaly ONNX model from %s", anom_path)
            else:
                logger.warning(
                    "Anomaly ONNX model not found at %s (Stage 3 disabled)", anom_path
                )

    def evaluate(
        self,
        metadata: Mapping[str, Any],
        features: Mapping[str, float] | Sequence[float],
        heuristics: Mapping[str, float],
    ) -> DetectionResult:
        """Run a flow through Stages 1 -> 2 -> 3 and return the decision."""
        # Stage 1: Fast-Path heuristics
        if self.fast_path is not None:
            fp_result = self.fast_path.evaluate(metadata, features, heuristics)
            if fp_result is not None:
                return fp_result

        tensor = _to_input_tensor(features)

        # Stage 2: Supervised ONNX classification
        if self.supervised is not None:
            sup_result = self.supervised.predict(tensor)
            if sup_result.is_threat:
                return sup_result

        # Stage 3: Unsupervised Anomaly ONNX detection
        if self.anomaly is not None:
            anom_result = self.anomaly.predict(tensor)
            if anom_result.is_threat:
                return anom_result

        return DetectionResult(
            is_threat=False,
            stage="benign",
            category="Benign",
            confidence=1.0,
            reason="Passed all detection stages",
        )
