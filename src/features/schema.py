"""Canonical flow feature schema and label definitions for NetSnitch.

This module is the single source of truth shared between:
  - Offline model training (ml_pipeline/)
  - Live NFStream feature extraction (src/features/)

Keeping one definition guarantees zero training/serving skew in feature order,
names, units, and class mappings.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class FeatureSpec:
    """Metadata for a single canonical flow feature."""

    name: str
    cicids_column: str
    scale_to_canonical: float  # Multiply raw CIC-IDS2018 value by this factor
    nfstream_attr: str | None  # Direct NFStream attribute, or None if derived
    description: str


# 20 real-time-computable flow features present in CIC-IDS2018 and computable
# from NFStream (with statistical_analysis=True) without deep payload parsing.
#
# Note on units:
#   CIC-IDS2018 (CICFlowMeter) records durations and IATs in microseconds (us).
#   NFStream records durations and IATs in milliseconds (ms).
#   Canonical schema standardizes on milliseconds (scale = 1e-3 for CIC-IDS2018).
FEATURE_SPECS: tuple[FeatureSpec, ...] = (
    FeatureSpec(
        name="protocol",
        cicids_column="Protocol",
        scale_to_canonical=1.0,
        nfstream_attr="protocol",
        description="IP protocol number (6=TCP, 17=UDP, 1=ICMP)",
    ),
    FeatureSpec(
        name="flow_duration_ms",
        cicids_column="Flow Duration",
        scale_to_canonical=1e-3,
        nfstream_attr="bidirectional_duration_ms",
        description="Total flow duration in milliseconds",
    ),
    FeatureSpec(
        name="fwd_packets",
        cicids_column="Tot Fwd Pkts",
        scale_to_canonical=1.0,
        nfstream_attr="src2dst_packets",
        description="Total packets in forward (src->dst) direction",
    ),
    FeatureSpec(
        name="bwd_packets",
        cicids_column="Tot Bwd Pkts",
        scale_to_canonical=1.0,
        nfstream_attr="dst2src_packets",
        description="Total packets in backward (dst->src) direction",
    ),
    FeatureSpec(
        name="fwd_bytes",
        cicids_column="TotLen Fwd Pkts",
        scale_to_canonical=1.0,
        nfstream_attr="src2dst_bytes",
        description="Total bytes in forward direction",
    ),
    FeatureSpec(
        name="bwd_bytes",
        cicids_column="TotLen Bwd Pkts",
        scale_to_canonical=1.0,
        nfstream_attr="dst2src_bytes",
        description="Total bytes in backward direction",
    ),
    FeatureSpec(
        name="fwd_pkt_len_max",
        cicids_column="Fwd Pkt Len Max",
        scale_to_canonical=1.0,
        nfstream_attr="src2dst_max_ps",
        description="Maximum packet size in forward direction",
    ),
    FeatureSpec(
        name="fwd_pkt_len_min",
        cicids_column="Fwd Pkt Len Min",
        scale_to_canonical=1.0,
        nfstream_attr="src2dst_min_ps",
        description="Minimum packet size in forward direction",
    ),
    FeatureSpec(
        name="fwd_pkt_len_mean",
        cicids_column="Fwd Pkt Len Mean",
        scale_to_canonical=1.0,
        nfstream_attr="src2dst_mean_ps",
        description="Mean packet size in forward direction",
    ),
    FeatureSpec(
        name="bwd_pkt_len_max",
        cicids_column="Bwd Pkt Len Max",
        scale_to_canonical=1.0,
        nfstream_attr="dst2src_max_ps",
        description="Maximum packet size in backward direction",
    ),
    FeatureSpec(
        name="bwd_pkt_len_mean",
        cicids_column="Bwd Pkt Len Mean",
        scale_to_canonical=1.0,
        nfstream_attr="dst2src_mean_ps",
        description="Mean packet size in backward direction",
    ),
    FeatureSpec(
        name="flow_bytes_per_sec",
        cicids_column="Flow Byts/s",
        scale_to_canonical=1.0,
        nfstream_attr=None,  # Derived: (src2dst_bytes + dst2src_bytes) / duration_s
        description="Bidirectional byte rate (bytes/sec)",
    ),
    FeatureSpec(
        name="flow_pkts_per_sec",
        cicids_column="Flow Pkts/s",
        scale_to_canonical=1.0,
        nfstream_attr=None,  # Derived: (src2dst_packets + dst2src_packets) / duration_s
        description="Bidirectional packet rate (packets/sec)",
    ),
    FeatureSpec(
        name="flow_iat_mean_ms",
        cicids_column="Flow IAT Mean",
        scale_to_canonical=1e-3,
        nfstream_attr="bidirectional_mean_piat_ms",
        description="Mean inter-arrival time across all packets (ms)",
    ),
    FeatureSpec(
        name="flow_iat_std_ms",
        cicids_column="Flow IAT Std",
        scale_to_canonical=1e-3,
        nfstream_attr="bidirectional_stddev_piat_ms",
        description="Std deviation of inter-arrival time (ms)",
    ),
    FeatureSpec(
        name="flow_iat_max_ms",
        cicids_column="Flow IAT Max",
        scale_to_canonical=1e-3,
        nfstream_attr="bidirectional_max_piat_ms",
        description="Maximum inter-arrival time (ms)",
    ),
    FeatureSpec(
        name="syn_flag_cnt",
        cicids_column="SYN Flag Cnt",
        scale_to_canonical=1.0,
        nfstream_attr="bidirectional_syn_packets",
        description="Count of packets with SYN flag set",
    ),
    FeatureSpec(
        name="ack_flag_cnt",
        cicids_column="ACK Flag Cnt",
        scale_to_canonical=1.0,
        nfstream_attr="bidirectional_ack_packets",
        description="Count of packets with ACK flag set",
    ),
    FeatureSpec(
        name="rst_flag_cnt",
        cicids_column="RST Flag Cnt",
        scale_to_canonical=1.0,
        nfstream_attr="bidirectional_rst_packets",
        description="Count of packets with RST flag set",
    ),
    FeatureSpec(
        name="fin_flag_cnt",
        cicids_column="FIN Flag Cnt",
        scale_to_canonical=1.0,
        nfstream_attr="bidirectional_fin_packets",
        description="Count of packets with FIN flag set",
    ),
)

FEATURE_NAMES: tuple[str, ...] = tuple(spec.name for spec in FEATURE_SPECS)
NUM_FEATURES: int = len(FEATURE_NAMES)

# Canonical multi-class attack taxonomy.
# Maps coarse attack families to integer class IDs.
CLASS_NAMES: tuple[str, ...] = (
    "Benign",
    "DoS_DDoS",
    "BruteForce",
    "PortScan_Infiltration",
    "WebAttack",
    "Bot",
)

LABEL_TO_ID: dict[str, int] = {name: idx for idx, name in enumerate(CLASS_NAMES)}
ID_TO_LABEL: dict[int, str] = {idx: name for idx, name in enumerate(CLASS_NAMES)}

# Maps raw CIC-IDS2018 Label strings (case-insensitive / stripped) -> canonical class.
CICIDS2018_LABEL_MAP: dict[str, str] = {
    "benign": "Benign",
    # DoS / DDoS
    "ddos attacks-loic-http": "DoS_DDoS",
    "ddos attack-loic-udp": "DoS_DDoS",
    "ddos attack-hoic": "DoS_DDoS",
    "dos attacks-hulk": "DoS_DDoS",
    "dos attacks-slowhttpstest": "DoS_DDoS",
    "dos attacks-goldeneye": "DoS_DDoS",
    "dos attacks-slowloris": "DoS_DDoS",
    # Brute Force
    "ftp-bruteforce": "BruteForce",
    "ssh-bruteforce": "BruteForce",
    "brute force -web": "BruteForce",
    "brute force -xss": "WebAttack",
    # Infiltration / Scanning
    "infilteration": "PortScan_Infiltration",  # CIC-IDS2018 original typo
    "infiltration": "PortScan_Infiltration",
    "portscan": "PortScan_Infiltration",
    # Web Attacks
    "sql injection": "WebAttack",
    "web attack - brute force": "WebAttack",
    "web attack - xss": "WebAttack",
    "web attack - sql injection": "WebAttack",
    # Botnet
    "bot": "Bot",
}


def map_cicids_label(raw_label: str) -> str | None:
    """Map a raw CIC-IDS2018 label string to a canonical class name.

    Returns None for unrecognised or header-artifact strings (e.g. 'Label').
    """
    normalized = raw_label.strip().lower()
    if normalized in CICIDS2018_LABEL_MAP:
        return CICIDS2018_LABEL_MAP[normalized]

    # Fallback substring matching for minor dataset naming variations
    if "dos" in normalized:
        return "DoS_DDoS"
    if "brute" in normalized:
        return "BruteForce"
    if "sql" in normalized or "xss" in normalized or "web" in normalized:
        return "WebAttack"
    if "infilt" in normalized or "scan" in normalized:
        return "PortScan_Infiltration"
    if "bot" in normalized:
        return "Bot"
    return None
