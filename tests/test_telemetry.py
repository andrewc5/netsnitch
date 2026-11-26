"""Unit tests for ECS alert logging and Prometheus metrics."""

import json
import unittest

from src.engine.fast_path import DetectionResult

try:
    import yaml  # noqa: F401
    from src.response.nftables import BlockAction
    from src.telemetry.ecs_logger import ECSLogger

    HAS_ECS_DEPS = True
except ImportError:
    HAS_ECS_DEPS = False

try:
    from prometheus_client import CollectorRegistry
    from src.telemetry.metrics import MetricsExporter

    HAS_PROM = True
except ImportError:
    HAS_PROM = False


@unittest.skipUnless(HAS_ECS_DEPS, "Requires pyyaml")
class TestECSLogger(unittest.TestCase):
    def test_format_ecs_event(self) -> None:
        ecs = ECSLogger(log_format="ecs")
        meta = {
            "src_ip": "172.28.10.10",
            "src_port": 55555,
            "dst_ip": "172.28.20.10",
            "dst_port": 80,
            "protocol": 6,
            "application_name": "HTTP",
        }
        result = DetectionResult(
            is_threat=True,
            stage="fast_path",
            category="DoS_DDoS",
            confidence=0.95,
            rule_name="syn_flood_heuristic",
            reason="SYN flood",
        )
        action = BlockAction(
            ip="172.28.10.10",
            blocked=True,
            dry_run=False,
            whitelisted=False,
            ttl_seconds=300,
        )
        line = ecs.log_detection(meta, result, action)
        parsed = json.loads(line)

        self.assertEqual(parsed["ecs"]["version"], "8.11.0")
        self.assertEqual(parsed["event"]["action"], "blocked")
        self.assertEqual(parsed["source"]["ip"], "172.28.10.10")
        self.assertEqual(parsed["destination"]["port"], 80)
        self.assertEqual(parsed["network"]["transport"], "tcp")
        self.assertEqual(parsed["rule"]["category"], "DoS_DDoS")
        self.assertTrue(parsed["netsnitch"]["blocked"])


@unittest.skipUnless(HAS_PROM, "Requires prometheus_client")
class TestMetricsExporter(unittest.TestCase):
    def test_record_flow_updates_counters(self) -> None:
        reg = CollectorRegistry()
        exporter = MetricsExporter(registry=reg)
        exporter.record_flow(
            is_threat=True,
            stage="supervised",
            category="DoS_DDoS",
            latency_seconds=0.002,
            blocked=True,
            active_block_count=1,
        )
        self.assertEqual(exporter.flows_processed._value.get(), 1.0)
        self.assertEqual(exporter.ips_blocked._value.get(), 1.0)
        self.assertEqual(exporter.active_blocks._value.get(), 1.0)


if __name__ == "__main__":
    unittest.main()
