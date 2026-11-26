"""Unit tests for the packet ingester and Redis Streams producer."""

import json
import unittest
from types import SimpleNamespace
from typing import Any

from src.features.schema import NUM_FEATURES

try:
    import yaml  # noqa: F401
    from src.config import NetSnitchConfig
    from src.ingester.capture import FlowIngester, FlowStreamProducer

    HAS_CONFIG_DEPS = True
except ImportError:
    HAS_CONFIG_DEPS = False


class _FakeRedis:
    """Minimal in-memory Redis Streams stub for unit testing."""

    def __init__(self) -> None:
        self.entries: list[tuple[str, dict[str, Any], int | None, bool]] = []

    def xadd(
        self,
        name: str,
        fields: dict[str, Any],
        maxlen: int | None = None,
        approximate: bool = True,
    ) -> str:
        self.entries.append((name, fields, maxlen, approximate))
        return f"1700000000000-{len(self.entries) - 1}"


@unittest.skipUnless(HAS_CONFIG_DEPS, "Requires pyyaml")
class TestFlowIngester(unittest.TestCase):
    def test_process_flow_publishes_to_redis_stream(self) -> None:
        fake_redis = _FakeRedis()
        config = NetSnitchConfig()
        producer = FlowStreamProducer(
            redis_url="redis://unused",
            stream_key="netsnitch:flows",
            max_stream_len=5000,
            redis_client=fake_redis,
        )
        seen: list[tuple[dict, dict, dict]] = []
        ingester = FlowIngester(
            config=config,
            producer=producer,
            on_flow=lambda m, f, h: seen.append((m, f, h)),
        )

        mock_flow = SimpleNamespace(
            src_ip="172.28.10.10",
            dst_ip="172.28.20.10",
            src_port=44444,
            dst_port=80,
            protocol=6,
            bidirectional_duration_ms=50.0,
            bidirectional_first_seen_ms=1000,
            bidirectional_last_seen_ms=1050,
            application_name="HTTP",
            requested_server_name="victim",
            src2dst_packets=3,
            dst2src_packets=2,
            src2dst_bytes=300,
            dst2src_bytes=500,
            src2dst_max_ps=120,
            src2dst_min_ps=60,
            src2dst_mean_ps=100.0,
            dst2src_max_ps=300,
            dst2src_mean_ps=250.0,
            bidirectional_mean_piat_ms=12.5,
            bidirectional_stddev_piat_ms=4.0,
            bidirectional_max_piat_ms=20.0,
            bidirectional_syn_packets=1,
            bidirectional_ack_packets=4,
            bidirectional_rst_packets=0,
            bidirectional_fin_packets=2,
        )

        entry_id = ingester.process_flow(mock_flow)

        self.assertEqual(entry_id, "1700000000000-0")
        self.assertEqual(ingester.flows_processed, 1)
        self.assertEqual(ingester.flows_published, 1)
        self.assertEqual(len(seen), 1)
        self.assertEqual(len(fake_redis.entries), 1)

        stream_name, fields, maxlen, approx = fake_redis.entries[0]
        self.assertEqual(stream_name, "netsnitch:flows")
        self.assertEqual(maxlen, 5000)
        self.assertTrue(approx)
        self.assertEqual(fields["src_ip"], "172.28.10.10")
        self.assertEqual(fields["dst_ip"], "172.28.20.10")

        vector = json.loads(fields["vector"])
        self.assertEqual(len(vector), NUM_FEATURES)
        self.assertAlmostEqual(vector[0], 6.0)
        self.assertAlmostEqual(vector[1], 50.0)


if __name__ == "__main__":
    unittest.main()
