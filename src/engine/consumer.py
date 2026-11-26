"""Redis Streams consumer that drives detection, mitigation, and telemetry."""

from __future__ import annotations

import json
import logging
import threading
import time
from typing import Any

from src.config import NetSnitchConfig
from src.engine.fast_path import DetectionResult
from src.engine.ml_inference import HybridDetectionEngine
from src.response.nftables import NftablesBlocker
from src.telemetry.ecs_logger import ECSLogger
from src.telemetry.metrics import MetricsExporter

logger = logging.getLogger("netsnitch.consumer")


class FlowConsumer:
    """Consumes flow vectors from Redis Streams and runs the IPS pipeline."""

    GROUP_NAME = "netsnitch-engine"
    CONSUMER_NAME = "sensor-worker-1"

    def __init__(
        self,
        config: NetSnitchConfig,
        engine: HybridDetectionEngine,
        blocker: NftablesBlocker,
        ecs_logger: ECSLogger,
        metrics: MetricsExporter,
        redis_client: Any | None = None,
    ) -> None:
        self.config = config
        self.engine = engine
        self.blocker = blocker
        self.ecs_logger = ecs_logger
        self.metrics = metrics
        self._stop_event = threading.Event()
        self.processed_count = 0

        if redis_client is not None:
            self._client = redis_client
        else:
            import redis

            self._client = redis.from_url(config.redis.url, decode_responses=True)

    def ensure_group(self) -> None:
        """Create the Redis Stream consumer group if it does not already exist."""
        try:
            self._client.xgroup_create(
                name=self.config.redis.stream_key,
                groupname=self.GROUP_NAME,
                id="0",
                mkstream=True,
            )
            logger.info(
                "Created Redis consumer group %s on %s",
                self.GROUP_NAME,
                self.config.redis.stream_key,
            )
        except Exception as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    def process_entry(self, entry_id: str, fields: dict[str, Any]) -> DetectionResult:
        """Evaluate one Redis Stream message through detection, mitigation, and telemetry."""
        t0 = time.perf_counter()

        metadata = {
            "src_ip": fields.get("src_ip", ""),
            "dst_ip": fields.get("dst_ip", ""),
            "src_port": int(fields.get("src_port", 0) or 0),
            "dst_port": int(fields.get("dst_port", 0) or 0),
            "protocol": int(fields.get("protocol", 0) or 0),
            "first_seen_ms": int(fields.get("first_seen_ms", 0) or 0),
            "last_seen_ms": int(fields.get("last_seen_ms", 0) or 0),
            "application_name": fields.get("application_name", "Unknown"),
            "sni": fields.get("sni", ""),
        }
        vector = json.loads(fields["vector"])
        heuristics = json.loads(fields.get("heuristics", "{}"))

        result = self.engine.evaluate(metadata, vector, heuristics)
        latency = time.perf_counter() - t0

        block_action = None
        if (
            result.is_threat
            and result.confidence >= self.config.inference.confidence_threshold
        ):
            src_ip = str(metadata["src_ip"])
            block_action = self.blocker.block_ip(src_ip, reason=result.reason)

        if result.is_threat:
            self.ecs_logger.log_detection(metadata, result, block_action)

        self.metrics.record_flow(
            is_threat=result.is_threat,
            stage=result.stage,
            category=result.category,
            latency_seconds=latency,
            blocked=bool(block_action and block_action.blocked),
            active_block_count=self.blocker.active_block_count(),
        )

        self.processed_count += 1
        return result

    def stop(self) -> None:
        self._stop_event.set()

    def run(self, block_ms: int = 1000) -> None:
        """Continuously read and process flows from Redis Streams until stopped."""
        self.ensure_group()
        stream_key = self.config.redis.stream_key
        logger.info("Detection consumer listening on stream %s", stream_key)

        while not self._stop_event.is_set():
            try:
                messages = self._client.xreadgroup(
                    groupname=self.GROUP_NAME,
                    consumername=self.CONSUMER_NAME,
                    streams={stream_key: ">"},
                    count=32,
                    block=block_ms,
                )
            except Exception:
                if self._stop_event.is_set():
                    break
                logger.exception("Redis XREADGROUP error; retrying...")
                time.sleep(1.0)
                continue

            if not messages:
                continue

            for _stream, entries in messages:
                for entry_id, fields in entries:
                    try:
                        self.process_entry(entry_id, fields)
                    except Exception:
                        logger.exception("Error evaluating stream entry %s", entry_id)
                    finally:
                        try:
                            self._client.xack(stream_key, self.GROUP_NAME, entry_id)
                        except Exception:
                            logger.exception("Failed to XACK %s", entry_id)
