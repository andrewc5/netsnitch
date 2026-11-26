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
class InferenceConfig:
    enable_fast_path: bool = True
    enable_supervised: bool = True
    enable_unsupervised: bool = True
    supervised_model: str = "ml_pipeline/models/supervised_flow.onnx"
    anomaly_model: str = "ml_pipeline/models/anomaly_flow.onnx"
    confidence_threshold: float = 0.85


@dataclass
class ResponseConfig:
    enable_blocking: bool = False
    block_duration: int = 300
    whitelist: tuple[str, ...] = (
        "127.0.0.1",
        "172.28.10.2",
        "172.28.20.0/24",
        "172.28.30.0/24",
    )


@dataclass
class TelemetryConfig:
    prometheus_port: int = 9090
    log_format: str = "ecs"
    log_level: str = "INFO"


@dataclass
class NetSnitchConfig:
    sensor: SensorConfig = field(default_factory=SensorConfig)
    redis: RedisConfig = field(default_factory=RedisConfig)
    inference: InferenceConfig = field(default_factory=InferenceConfig)
    response: ResponseConfig = field(default_factory=ResponseConfig)
    telemetry: TelemetryConfig = field(default_factory=TelemetryConfig)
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
    inf_raw = raw.get("inference", {})
    resp_raw = raw.get("response", {})
    tel_raw = raw.get("telemetry", {})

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

    inference = InferenceConfig(
        enable_fast_path=bool(inf_raw.get("enable_fast_path", True)),
        enable_supervised=bool(inf_raw.get("enable_supervised", True)),
        enable_unsupervised=bool(inf_raw.get("enable_unsupervised", True)),
        supervised_model=str(
            inf_raw.get("supervised_model", "ml_pipeline/models/supervised_flow.onnx")
        ),
        anomaly_model=str(
            inf_raw.get("anomaly_model", "ml_pipeline/models/anomaly_flow.onnx")
        ),
        confidence_threshold=float(inf_raw.get("confidence_threshold", 0.85)),
    )

    env_blocking = os.environ.get("NETSNITCH_ENABLE_BLOCKING")
    enable_blocking = (
        env_blocking.strip().lower() in {"1", "true", "yes"}
        if env_blocking is not None
        else bool(resp_raw.get("enable_blocking", False))
    )
    whitelist_raw = resp_raw.get(
        "whitelist",
        ["127.0.0.1", "172.28.10.2", "172.28.20.0/24", "172.28.30.0/24"],
    )
    response = ResponseConfig(
        enable_blocking=enable_blocking,
        block_duration=int(resp_raw.get("block_duration", 300)),
        whitelist=tuple(str(item) for item in whitelist_raw),
    )

    log_level = (
        os.environ.get("NETSNITCH_LOG_LEVEL")
        or str(tel_raw.get("log_level", "INFO"))
    ).upper()
    telemetry = TelemetryConfig(
        prometheus_port=int(tel_raw.get("prometheus_port", 9090)),
        log_format=str(tel_raw.get("log_format", "ecs")).lower(),
        log_level=log_level,
    )

    return NetSnitchConfig(
        sensor=sensor,
        redis=redis_cfg,
        inference=inference,
        response=response,
        telemetry=telemetry,
        log_level=log_level,
        raw=raw,
    )
