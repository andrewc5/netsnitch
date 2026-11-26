"""Prometheus metrics exporter for NetSnitch."""

from __future__ import annotations

import logging

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, start_http_server

logger = logging.getLogger("netsnitch.telemetry")


class MetricsExporter:
    """Tracks flow, detection, mitigation, and latency metrics for Prometheus."""

    def __init__(self, registry: CollectorRegistry | None = None) -> None:
        kwargs = {"registry": registry} if registry is not None else {}

        self.flows_processed = Counter(
            "netsnitch_flows_processed_total",
            "Total network flows evaluated by the detection engine",
            **kwargs,
        )
        self.threats_detected = Counter(
            "netsnitch_threats_detected_total",
            "Total threats detected, labeled by detection stage and category",
            ["stage", "category"],
            **kwargs,
        )
        self.ips_blocked = Counter(
            "netsnitch_ips_blocked_total",
            "Total IP addresses blocked via nftables",
            **kwargs,
        )
        self.inference_latency = Histogram(
            "netsnitch_inference_latency_seconds",
            "Time spent evaluating a single flow across the detection pipeline",
            buckets=(0.0001, 0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1),
            **kwargs,
        )
        self.active_blocks = Gauge(
            "netsnitch_active_blocks",
            "Current number of unexpired IP blocks in nftables",
            **kwargs,
        )
        self._server_started = False

    def start_server(self, port: int = 9090) -> None:
        """Start the Prometheus HTTP metrics endpoint if not already running."""
        if self._server_started:
            return
        start_http_server(port)
        self._server_started = True
        logger.info("Prometheus metrics server listening on :%d", port)

    def record_flow(
        self,
        *,
        is_threat: bool,
        stage: str,
        category: str,
        latency_seconds: float,
        blocked: bool = False,
        active_block_count: int = 0,
    ) -> None:
        """Update counters, histogram, and gauge for a single evaluated flow."""
        self.flows_processed.inc()
        self.inference_latency.observe(max(0.0, latency_seconds))
        if is_threat:
            self.threats_detected.labels(stage=stage, category=category).inc()
        if blocked:
            self.ips_blocked.inc()
        self.active_blocks.set(active_block_count)
