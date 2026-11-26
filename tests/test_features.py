"""Unit tests for real-time flow feature extraction and payload heuristics."""

import math
import unittest
from types import SimpleNamespace

from src.features.payload_heuristics import compute_flow_heuristics, shannon_entropy
from src.features.schema import FEATURE_NAMES, NUM_FEATURES
from src.features.temporal import (
    extract_flow_features,
    extract_flow_metadata,
    features_to_vector,
)


def _mock_nflow(**overrides: object) -> SimpleNamespace:
    defaults = {
        "src_ip": "172.28.10.10",
        "dst_ip": "172.28.20.10",
        "src_port": 54321,
        "dst_port": 80,
        "protocol": 6,
        "bidirectional_duration_ms": 200.0,
        "bidirectional_first_seen_ms": 1700000000000,
        "bidirectional_last_seen_ms": 1700000000200,
        "application_name": "HTTP",
        "requested_server_name": "victim",
        "src2dst_packets": 5,
        "dst2src_packets": 4,
        "src2dst_bytes": 500,
        "dst2src_bytes": 1500,
        "src2dst_max_ps": 180,
        "src2dst_min_ps": 52,
        "src2dst_mean_ps": 100.0,
        "dst2src_max_ps": 800,
        "dst2src_mean_ps": 375.0,
        "bidirectional_mean_piat_ms": 25.0,
        "bidirectional_stddev_piat_ms": 10.0,
        "bidirectional_max_piat_ms": 60.0,
        "bidirectional_syn_packets": 2,
        "bidirectional_ack_packets": 8,
        "bidirectional_rst_packets": 0,
        "bidirectional_fin_packets": 2,
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


class TestTemporalFeatures(unittest.TestCase):
    def test_extract_and_vector_order(self) -> None:
        flow = _mock_nflow()
        features = extract_flow_features(flow)
        vector = features_to_vector(features)

        self.assertEqual(len(vector), NUM_FEATURES)
        self.assertEqual(len(features), NUM_FEATURES)
        for name in FEATURE_NAMES:
            self.assertIn(name, features)

        # 200 ms = 0.2 s; total bytes = 2000 -> 10000 B/s; total pkts = 9 -> 45 pkt/s
        self.assertAlmostEqual(features["flow_bytes_per_sec"], 10000.0)
        self.assertAlmostEqual(features["flow_pkts_per_sec"], 45.0)
        self.assertAlmostEqual(vector[0], 6.0)  # protocol
        self.assertAlmostEqual(vector[1], 200.0)  # flow_duration_ms

    def test_zero_duration_and_non_finite_values(self) -> None:
        flow = _mock_nflow(
            bidirectional_duration_ms=0.0,
            bidirectional_mean_piat_ms=float("nan"),
            bidirectional_stddev_piat_ms=-5.0,
            src2dst_bytes=100,
            dst2src_bytes=0,
            src2dst_packets=1,
            dst2src_packets=0,
        )
        features = extract_flow_features(flow)

        # Zero duration floors at 1 ms (0.001 s) instead of ZeroDivisionError
        self.assertAlmostEqual(features["flow_bytes_per_sec"], 100_000.0)
        self.assertAlmostEqual(features["flow_pkts_per_sec"], 1_000.0)
        self.assertEqual(features["flow_iat_mean_ms"], 0.0)
        self.assertEqual(features["flow_iat_std_ms"], 0.0)
        self.assertTrue(all(math.isfinite(v) for v in features.values()))

    def test_extract_metadata(self) -> None:
        flow = _mock_nflow()
        meta = extract_flow_metadata(flow)
        self.assertEqual(meta["src_ip"], "172.28.10.10")
        self.assertEqual(meta["dst_ip"], "172.28.20.10")
        self.assertEqual(meta["dst_port"], 80)
        self.assertEqual(meta["application_name"], "HTTP")


class TestPayloadHeuristics(unittest.TestCase):
    def test_shannon_entropy(self) -> None:
        self.assertEqual(shannon_entropy(b""), 0.0)
        self.assertEqual(shannon_entropy(b"AAAAAAAA"), 0.0)
        self.assertAlmostEqual(shannon_entropy(bytes(range(256))), 8.0)

    def test_compute_flow_heuristics_syn_flood(self) -> None:
        syn_flood = _mock_nflow(
            src2dst_packets=100,
            dst2src_packets=0,
            src2dst_bytes=6000,
            dst2src_bytes=0,
            bidirectional_syn_packets=100,
            bidirectional_ack_packets=0,
            bidirectional_rst_packets=0,
        )
        h = compute_flow_heuristics(syn_flood)
        self.assertAlmostEqual(h["syn_ack_ratio"], 100.0)
        self.assertAlmostEqual(h["down_up_ratio"], 0.0)
        self.assertAlmostEqual(h["avg_pkt_size"], 60.0)


if __name__ == "__main__":
    unittest.main()
