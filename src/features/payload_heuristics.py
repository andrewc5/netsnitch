"""Payload and behavioural heuristics for fast-path rules and telemetry.

These metrics complement the 20-feature ML vector without altering its schema,
providing interpretable signals for Stage 1 fast-path detection and ECS logs.
"""

from __future__ import annotations

import math
from collections import Counter
from typing import Any

from src.features.temporal import _safe_float


def shannon_entropy(data: bytes | bytearray | memoryview) -> float:
    """Compute Shannon entropy in bits per byte (range 0.0 to 8.0)."""
    length = len(data)
    if length == 0:
        return 0.0

    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return entropy


def compute_flow_heuristics(flow: Any) -> dict[str, float]:
    """Compute behavioural ratios from an NFStream NFlow object."""
    fwd_pkts = _safe_float(getattr(flow, "src2dst_packets", 0.0))
    bwd_pkts = _safe_float(getattr(flow, "dst2src_packets", 0.0))
    fwd_bytes = _safe_float(getattr(flow, "src2dst_bytes", 0.0))
    bwd_bytes = _safe_float(getattr(flow, "dst2src_bytes", 0.0))

    syn_cnt = _safe_float(getattr(flow, "bidirectional_syn_packets", 0.0))
    ack_cnt = _safe_float(getattr(flow, "bidirectional_ack_packets", 0.0))
    rst_cnt = _safe_float(getattr(flow, "bidirectional_rst_packets", 0.0))

    total_pkts = fwd_pkts + bwd_pkts
    total_bytes = fwd_bytes + bwd_bytes

    return {
        "syn_ack_ratio": syn_cnt / max(ack_cnt, 1.0),
        "rst_ratio": rst_cnt / max(total_pkts, 1.0),
        "down_up_ratio": bwd_pkts / max(fwd_pkts, 1.0),
        "avg_pkt_size": total_bytes / max(total_pkts, 1.0),
    }
