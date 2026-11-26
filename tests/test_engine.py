"""Unit tests for Stage 1 Fast-Path detector and HybridDetectionEngine."""

import unittest

from src.engine.fast_path import DetectionResult, FastPathDetector
from src.features.schema import FEATURE_NAMES

try:
    import numpy as np  # noqa: F401
    import yaml  # noqa: F401
    from src.config import InferenceConfig
    from src.engine.ml_inference import HybridDetectionEngine

    HAS_ENGINE_DEPS = True
except ImportError:
    HAS_ENGINE_DEPS = False


def _base_features(**overrides: float) -> dict[str, float]:
    feats = {name: 0.0 for name in FEATURE_NAMES}
    feats.update(
        {
            "protocol": 6.0,
            "flow_duration_ms": 250.0,
            "fwd_packets": 10.0,
            "bwd_packets": 8.0,
            "ack_flag_cnt": 16.0,
            "syn_flag_cnt": 2.0,
            "flow_pkts_per_sec": 72.0,
        }
    )
    feats.update(overrides)
    return feats


class TestFastPathDetector(unittest.TestCase):
    def test_benign_flow_returns_none(self) -> None:
        detector = FastPathDetector()
        res = detector.evaluate(
            {"src_ip": "172.28.10.10"},
            _base_features(),
            {"syn_ack_ratio": 0.12, "rst_ratio": 0.0, "down_up_ratio": 0.8},
        )
        self.assertIsNone(res)

    def test_bad_subnet_detected(self) -> None:
        detector = FastPathDetector(bad_subnets=["198.51.100.0/24"])
        res = detector.evaluate(
            {"src_ip": "198.51.100.42"},
            _base_features(),
            {},
        )
        self.assertIsNotNone(res)
        self.assertEqual(res.rule_name, "bad_subnet_match")
        self.assertEqual(res.confidence, 1.0)

    def test_syn_flood_detected(self) -> None:
        detector = FastPathDetector()
        res = detector.evaluate(
            {"src_ip": "172.28.10.10"},
            _base_features(syn_flag_cnt=50.0, ack_flag_cnt=0.0, bwd_packets=0.0),
            {"syn_ack_ratio": 50.0, "rst_ratio": 0.0, "down_up_ratio": 0.0},
        )
        self.assertIsNotNone(res)
        self.assertEqual(res.category, "DoS_DDoS")
        self.assertEqual(res.rule_name, "syn_flood_heuristic")

    def test_half_open_port_scan_detected(self) -> None:
        detector = FastPathDetector()
        res = detector.evaluate(
            {"src_ip": "172.28.10.10"},
            _base_features(
                fwd_packets=1.0,
                bwd_packets=1.0,
                syn_flag_cnt=1.0,
                ack_flag_cnt=0.0,
                rst_flag_cnt=1.0,
                flow_duration_ms=2.0,
            ),
            {"syn_ack_ratio": 1.0, "rst_ratio": 0.5, "down_up_ratio": 1.0},
        )
        self.assertIsNotNone(res)
        self.assertEqual(res.category, "PortScan_Infiltration")
        self.assertEqual(res.rule_name, "tcp_probe_rst")


@unittest.skipUnless(HAS_ENGINE_DEPS, "Requires numpy and pyyaml")
class TestHybridEngine(unittest.TestCase):
    def test_falls_through_stages_when_no_models_loaded(self) -> None:
        cfg = InferenceConfig(
            enable_fast_path=True,
            enable_supervised=False,
            enable_unsupervised=False,
        )
        engine = HybridDetectionEngine(cfg)
        res = engine.evaluate(
            {"src_ip": "172.28.10.10"},
            _base_features(),
            {"syn_ack_ratio": 0.1, "rst_ratio": 0.0, "down_up_ratio": 0.8},
        )
        self.assertFalse(res.is_threat)
        self.assertEqual(res.stage, "benign")

    def test_supervised_and_anomaly_stages_invoked(self) -> None:
        class _FakeSupervised:
            def predict(self, _tensor: object) -> DetectionResult:
                return DetectionResult(
                    is_threat=True,
                    stage="supervised",
                    category="BruteForce",
                    confidence=0.92,
                    rule_name="lgbm_onnx",
                )

        cfg = InferenceConfig(
            enable_fast_path=True,
            enable_supervised=True,
            enable_unsupervised=False,
        )
        engine = HybridDetectionEngine(cfg, supervised=_FakeSupervised())
        res = engine.evaluate(
            {"src_ip": "172.28.10.10"},
            _base_features(),
            {"syn_ack_ratio": 0.1, "rst_ratio": 0.0, "down_up_ratio": 0.8},
        )
        self.assertTrue(res.is_threat)
        self.assertEqual(res.stage, "supervised")
        self.assertEqual(res.category, "BruteForce")


if __name__ == "__main__":
    unittest.main()
