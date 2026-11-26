"""Real-time flow feature extraction aligned with the canonical schema.

Converts NFStream NFlow objects (with statistical_analysis=True) into the
exact 20-feature dictionary and ordered vector expected by the ONNX models.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from typing import Any

from src.features.schema import FEATURE_NAMES, FEATURE_SPECS

# Minimum duration floor (1 ms) when computing packet/byte rates so single-packet
# or sub-millisecond flows do not divide by zero or explode to infinity.
_MIN_DURATION_SEC = 1e-3


def _safe_float(value: Any, default: float = 0.0) -> float:
    """Convert a flow attribute to a non-negative finite float."""
    if value is None:
        return default
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(num) or num < 0.0:
        return default
    return num


def extract_flow_features(flow: Any) -> dict[str, float]:
    """Extract the 20 canonical ML features from an NFStream NFlow object."""
    features: dict[str, float] = {}

    for spec in FEATURE_SPECS:
        if spec.nfstream_attr is not None:
            features[spec.name] = _safe_float(getattr(flow, spec.nfstream_attr, 0.0))

    # Derived rate features (not exposed directly by NFStream)
    duration_s = max(features.get("flow_duration_ms", 0.0) / 1000.0, _MIN_DURATION_SEC)
    total_bytes = features.get("fwd_bytes", 0.0) + features.get("bwd_bytes", 0.0)
    total_packets = features.get("fwd_packets", 0.0) + features.get("bwd_packets", 0.0)

    features["flow_bytes_per_sec"] = total_bytes / duration_s
    features["flow_pkts_per_sec"] = total_packets / duration_s

    return features


def features_to_vector(features: Mapping[str, float]) -> list[float]:
    """Order extracted features into the canonical 20-element ML input vector."""
    return [float(features[name]) for name in FEATURE_NAMES]


def extract_flow_metadata(flow: Any) -> dict[str, Any]:
    """Extract identifying and contextual metadata for alerting and telemetry."""
    return {
        "src_ip": str(getattr(flow, "src_ip", "") or ""),
        "dst_ip": str(getattr(flow, "dst_ip", "") or ""),
        "src_port": int(getattr(flow, "src_port", 0) or 0),
        "dst_port": int(getattr(flow, "dst_port", 0) or 0),
        "protocol": int(getattr(flow, "protocol", 0) or 0),
        "first_seen_ms": int(getattr(flow, "bidirectional_first_seen_ms", 0) or 0),
        "last_seen_ms": int(getattr(flow, "bidirectional_last_seen_ms", 0) or 0),
        "application_name": str(getattr(flow, "application_name", "Unknown") or "Unknown"),
        "sni": str(getattr(flow, "requested_server_name", "") or ""),
    }
