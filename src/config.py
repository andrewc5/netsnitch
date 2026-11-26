"""Configuration loader for NetSnitch.

Loads defaults from configs/netsnitch.yaml and applies environment variable
overrides set by Docker Compose and scripts/sensor-entrypoint.sh.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG_PATH = Path("configs/netsnitch.yaml")


@dataclass
class SensorConfig:
    mode: str = "inline"
    interface: str = "eth0"
    bpf_filter: str = ""
    flow_idle_timeout: int = 15
    flow_active_timeout: int = 60


@dataclass
class RedisConfig:
    url: str = "redis://redis:6379/0"
    stream_key: str = "netsnitch:flows"
    max_stream_len: int = 100_000


@dataclass
class NetSnitchConfig:
    sensor: SensorConfig = field(default_factory=SensorConfig)
    redis: RedisConfig = field(default_factory=RedisConfig)
    log_level: str = "INFO"
    raw: dict[str, Any] = field(default_factory=dict)


def load_config(path: Path | str | None = None) -> NetSnitchConfig:
    """Load YAML configuration and apply environment variable overrides."""
    cfg_path = Path(path or os.environ.get("NETSNITCH_CONFIG", DEFAULT_CONFIG_PATH))

    raw: dict[str, Any] = {}
    if cfg_path.exists():
        with cfg_path.open("r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}

    sensor_raw = raw.get("sensor", {})
    redis_raw = raw.get("redis", {})
    telemetry_raw = raw.get("telemetry", {})

    # Resolve interface: env var overrides "auto" or YAML value
    iface = sensor_raw.get("interface", "auto")
    env_iface = os.environ.get("NETSNITCH_INTERFACE")
    if env_iface:
        iface = env_iface
    elif iface == "auto":
        iface = "eth0"

    sensor = SensorConfig(
        mode=str(sensor_raw.get("mode", "inline")),
        interface=str(iface),
        bpf_filter=str(sensor_raw.get("bpf_filter", "") or ""),
        flow_idle_timeout=int(sensor_raw.get("flow_idle_timeout", 15)),
        flow_active_timeout=int(sensor_raw.get("flow_active_timeout", 60)),
    )

    redis_url = os.environ.get("NETSNITCH_REDIS_URL") or str(
        redis_raw.get("url", "redis://redis:6379/0")
    )
    redis_cfg = RedisConfig(
        url=redis_url,
        stream_key=str(redis_raw.get("stream_key", "netsnitch:flows")),
        max_stream_len=int(redis_raw.get("max_stream_len", 100_000)),
    )

    log_level = os.environ.get("NETSNITCH_LOG_LEVEL") or str(
        telemetry_raw.get("log_level", "INFO")
    )

    return NetSnitchConfig(
        sensor=sensor,
        redis=redis_cfg,
        log_level=log_level.upper(),
        raw=raw,
    )
