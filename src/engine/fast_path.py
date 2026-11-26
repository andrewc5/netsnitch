"""Stage 1 Fast-Path heuristic and signature detector.

Evaluates cheap, deterministic rules before invoking ML inference so obvious
volumetric floods, SYN scans, and blacklisted subnets are caught in microseconds.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from src.features.schema import FEATURE_NAMES


@dataclass(frozen=True)
class DetectionResult:
    """Unified output produced by any stage of the detection pipeline."""

    is_threat: bool
    stage: str          # "fast_path", "supervised", "anomaly", or "benign"
    category: str       # Canonical class name or "Anomaly" / "Benign"
    confidence: float   # 0.0 .. 1.0
    rule_name: str = ""
    reason: str = ""


class FastPathDetector:
    """Deterministic Stage 1 rules operating on flow metadata and heuristics."""

    def __init__(self, bad_subnets: Sequence[str] = ()) -> None:
        self._bad_networks = [
            ipaddress.ip_network(cidr, strict=False) for cidr in bad_subnets
        ]

    def _is_bad_ip(self, ip_str: str) -> bool:
        if not self._bad_networks or not ip_str:
            return False
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        return any(addr in net for net in self._bad_networks)

    def evaluate(
        self,
        metadata: Mapping[str, Any],
        features: Mapping[str, float] | Sequence[float],
        heuristics: Mapping[str, float],
    ) -> DetectionResult | None:
        """Return a DetectionResult if a fast-path rule fires, else None."""
        src_ip = str(metadata.get("src_ip", ""))
        if self._is_bad_ip(src_ip):
            return DetectionResult(
                is_threat=True,
                stage="fast_path",
                category="Blacklist",
                confidence=1.0,
                rule_name="bad_subnet_match",
                reason=f"Source IP {src_ip} matched configured bad subnet",
            )

        feat_map = (
            features
            if isinstance(features, Mapping)
            else dict(zip(FEATURE_NAMES, features))
        )

        syn_cnt = float(feat_map.get("syn_flag_cnt", 0.0))
        ack_cnt = float(feat_map.get("ack_flag_cnt", 0.0))
        rst_cnt = float(feat_map.get("rst_flag_cnt", 0.0))
        fwd_pkts = float(feat_map.get("fwd_packets", 0.0))
        bwd_pkts = float(feat_map.get("bwd_packets", 0.0))
        pkts_per_sec = float(feat_map.get("flow_pkts_per_sec", 0.0))
        duration_ms = float(feat_map.get("flow_duration_ms", 0.0))

        syn_ack_ratio = float(heuristics.get("syn_ack_ratio", 0.0))
        rst_ratio = float(heuristics.get("rst_ratio", 0.0))
        down_up_ratio = float(heuristics.get("down_up_ratio", 0.0))

        # Rule 1: SYN flood (high SYN volume, minimal ACKs, near-zero return traffic)
        if syn_cnt >= 20.0 and syn_ack_ratio >= 5.0 and down_up_ratio <= 0.2:
            return DetectionResult(
                is_threat=True,
                stage="fast_path",
                category="DoS_DDoS",
                confidence=0.95,
                rule_name="syn_flood_heuristic",
                reason=(
                    f"SYN flood signature: syn={syn_cnt:.0f}, "
                    f"syn/ack={syn_ack_ratio:.1f}, down/up={down_up_ratio:.2f}"
                ),
            )

        # Rule 2: Volumetric packet-rate flood
        total_pkts = fwd_pkts + bwd_pkts
        if pkts_per_sec >= 5000.0 and total_pkts >= 50.0:
            return DetectionResult(
                is_threat=True,
                stage="fast_path",
                category="DoS_DDoS",
                confidence=0.90,
                rule_name="packet_rate_spike",
                reason=f"High packet rate: {pkts_per_sec:.0f} pkt/s over {total_pkts:.0f} pkts",
            )

        # Rule 3: Half-open TCP port scan / immediate RST probe
        if (
            fwd_pkts <= 3.0
            and syn_cnt >= 1.0
            and ack_cnt == 0.0
            and rst_cnt >= 1.0
            and rst_ratio >= 0.3
            and duration_ms <= 100.0
        ):
            return DetectionResult(
                is_threat=True,
                stage="fast_path",
                category="PortScan_Infiltration",
                confidence=0.88,
                rule_name="tcp_probe_rst",
                reason=f"Half-open scan probe: syn={syn_cnt:.0f}, rst={rst_cnt:.0f}, dur={duration_ms:.1f}ms",
            )

        return None
