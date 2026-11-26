"""Live packet capture, stateful flow aggregation, and Redis Streams publishing.

Uses NFStream (C-backed libpcap) to track bidirectional flows and publishes
canonical 20-feature vectors plus behavioural heuristics to a Redis Stream.
"""

from __future__ import annotations

import json
import logging
import threading
from collections.abc import Callable
from typing import Any

from src.config import NetSnitchConfig
from src.features.payload_heuristics import compute_flow_heuristics
from src.features.temporal import (
    extract_flow_features,
    extract_flow_metadata,
    features_to_vector,
)

logger = logging.getLogger("netsnitch.ingester")


class FlowStreamProducer:
    """Publishes extracted flow vectors and metadata to a Redis Stream."""

    def __init__(
        self,
        redis_url: str,
        stream_key: str = "netsnitch:flows",
        max_stream_len: int = 100_000,
        redis_client: Any | None = None,
    ) -> None:
        self.stream_key = stream_key
        self.max_stream_len = max_stream_len
        if redis_client is not None:
            self._client = redis_client
        else:
            import redis

            self._client = redis.from_url(redis_url, decode_responses=True)

    def publish_flow(
        self,
        metadata: dict[str, Any],
        features: dict[str, float],
        heuristics: dict[str, float],
    ) -> str:
        """Write a single flow record to the Redis Stream and return its entry ID."""
        payload = {
            "src_ip": str(metadata["src_ip"]),
            "dst_ip": str(metadata["dst_ip"]),
            "src_port": str(metadata["src_port"]),
            "dst_port": str(metadata["dst_port"]),
            "protocol": str(metadata["protocol"]),
            "first_seen_ms": str(metadata["first_seen_ms"]),
            "last_seen_ms": str(metadata["last_seen_ms"]),
            "application_name": str(metadata["application_name"]),
            "sni": str(metadata["sni"]),
            "vector": json.dumps(features_to_vector(features)),
            "heuristics": json.dumps(heuristics),
        }
        entry_id = self._client.xadd(
            self.stream_key,
            payload,
            maxlen=self.max_stream_len,
            approximate=True,
        )
        return str(entry_id)


class FlowIngester:
    """Captures packets via NFStream and streams extracted flows to Redis."""

    def __init__(
        self,
        config: NetSnitchConfig,
        producer: FlowStreamProducer | None = None,
        on_flow: Callable[[dict[str, Any], dict[str, float], dict[str, float]], None]
        | None = None,
    ) -> None:
        self.config = config
        self.producer = producer or FlowStreamProducer(
            redis_url=config.redis.url,
            stream_key=config.redis.stream_key,
            max_stream_len=config.redis.max_stream_len,
        )
        self.on_flow = on_flow
        self._stop_event = threading.Event()
        self.flows_processed = 0
        self.flows_published = 0

    def process_flow(self, flow: Any) -> str:
        """Extract features/heuristics from one NFlow and publish to Redis."""
        metadata = extract_flow_metadata(flow)
        features = extract_flow_features(flow)
        heuristics = compute_flow_heuristics(flow)

        entry_id = self.producer.publish_flow(metadata, features, heuristics)
        self.flows_processed += 1
        self.flows_published += 1

        if self.on_flow is not None:
            self.on_flow(metadata, features, heuristics)

        logger.debug(
            "Flow published id=%s %s:%s -> %s:%s proto=%s pkts=%.0f bytes=%.0f",
            entry_id,
            metadata["src_ip"],
            metadata["src_port"],
            metadata["dst_ip"],
            metadata["dst_port"],
            metadata["protocol"],
            features["fwd_packets"] + features["bwd_packets"],
            features["fwd_bytes"] + features["bwd_bytes"],
        )
        return entry_id

    def stop(self) -> None:
        """Signal the capture loop to stop."""
        self._stop_event.set()

    def run(self, source: str | None = None) -> int:
        """Start NFStream capture on an interface or PCAP file until stopped."""
        from nfstream import NFStreamer

        capture_source = source or self.config.sensor.interface
        logger.info(
            "Starting NFStream capture on source=%s (idle=%ss, active=%ss, bpf=%r)",
            capture_source,
            self.config.sensor.flow_idle_timeout,
            self.config.sensor.flow_active_timeout,
            self.config.sensor.bpf_filter,
        )

        streamer_kwargs: dict[str, Any] = {
            "source": capture_source,
            "promiscuous_mode": True,
            "statistical_analysis": True,
            "idle_timeout": self.config.sensor.flow_idle_timeout,
            "active_timeout": self.config.sensor.flow_active_timeout,
            # Use IP-level byte accounting (matches CICFlowMeter behaviour)
            "accounting_mode": 1,
        }
        if self.config.sensor.bpf_filter:
            streamer_kwargs["bpf_filter"] = self.config.sensor.bpf_filter

        streamer = NFStreamer(**streamer_kwargs)

        for flow in streamer:
            if self._stop_event.is_set():
                break
            try:
                self.process_flow(flow)
            except Exception:
                logger.exception("Failed to process/publish flow")

        logger.info(
            "Capture stopped (processed=%d, published=%d)",
            self.flows_processed,
            self.flows_published,
        )
        return self.flows_published
