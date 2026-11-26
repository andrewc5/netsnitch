"""Elastic Common Schema (ECS) structured alert logger."""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from src.engine.fast_path import DetectionResult
from src.response.nftables import BlockAction

_PROTO_NAMES = {
    1: "icmp",
    6: "tcp",
    17: "udp",
}


class ECSLogger:
    """Emits detection events as ECS-compliant JSON or human-readable logs."""

    def __init__(
        self,
        log_format: str = "ecs",
        logger_name: str = "netsnitch.alerts",
    ) -> None:
        self.log_format = log_format.lower()
        self._logger = logging.getLogger(logger_name)

    def format_ecs_event(
        self,
        metadata: Mapping[str, Any],
        result: DetectionResult,
        block_action: BlockAction | None = None,
    ) -> dict[str, Any]:
        """Build an ECS-compliant event dictionary."""
        proto_num = int(metadata.get("protocol", 0) or 0)
        transport = _PROTO_NAMES.get(proto_num, str(proto_num))

        action = "alert"
        if block_action is not None:
            if block_action.blocked:
                action = "blocked"
            elif block_action.dry_run and not block_action.whitelisted:
                action = "would_block"

        return {
            "@timestamp": datetime.now(timezone.utc).isoformat(),
            "ecs": {"version": "8.11.0"},
            "event": {
                "kind": "alert",
                "category": ["network", "intrusion_detection"],
                "type": ["denied" if action == "blocked" else "info"],
                "action": action,
                "severity": int(round(result.confidence * 100)),
            },
            "source": {
                "ip": metadata.get("src_ip", ""),
                "port": int(metadata.get("src_port", 0) or 0),
            },
            "destination": {
                "ip": metadata.get("dst_ip", ""),
                "port": int(metadata.get("dst_port", 0) or 0),
            },
            "network": {
                "transport": transport,
                "protocol": str(metadata.get("application_name", "Unknown")).lower(),
            },
            "rule": {
                "name": result.rule_name or result.stage,
                "category": result.category,
            },
            "netsnitch": {
                "stage": result.stage,
                "confidence": round(result.confidence, 4),
                "reason": result.reason,
                "blocked": block_action.blocked if block_action else False,
            },
        }

    def log_detection(
        self,
        metadata: Mapping[str, Any],
        result: DetectionResult,
        block_action: BlockAction | None = None,
    ) -> str:
        """Log a threat detection and return the formatted log line."""
        if self.log_format == "ecs":
            line = json.dumps(self.format_ecs_event(metadata, result, block_action))
        else:
            line = (
                f"[{result.stage.upper()}] {result.category} "
                f"conf={result.confidence:.2f} "
                f"{metadata.get('src_ip')}:{metadata.get('src_port')} -> "
                f"{metadata.get('dst_ip')}:{metadata.get('dst_port')} "
                f"({result.reason})"
            )

        self._logger.warning("%s", line)
        return line
