"""NetSnitch — Main entry point.

Validates runtime dependencies and gateway configuration, starts the Prometheus
metrics server, launches the Redis Streams detection/mitigation consumer, and
runs the NFStream packet ingester.
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import threading

from src.config import load_config
from src.engine.consumer import FlowConsumer
from src.engine.ml_inference import HybridDetectionEngine
from src.ingester.capture import FlowIngester
from src.response.nftables import NftablesBlocker
from src.telemetry.ecs_logger import ECSLogger
from src.telemetry.metrics import MetricsExporter

BANNER = r"""
 _   _       _    ____        _  _        _
| \ | | ___ | |_ / ___| _ __ (_)| |_  ___| |__
|  \| |/ _ \| __|\___ \| '_ \| || __|/ __| '_ \
| |\  |  __/| |_  ___) | | | | || |_| (__| | | |
|_| \_|\___| \__||____/|_| |_|_| \__|\___|_| |_|

  Hybrid ML Intrusion Detection System
"""


def check_dependencies() -> list[tuple[str, str, bool]]:
    """Validate that all required packages are importable."""
    results = []
    deps = [
        ("nfstream", "NFStream"),
        ("onnxruntime", "ONNX Runtime"),
        ("redis", "Redis Client"),
        ("prometheus_client", "Prometheus Client"),
        ("numpy", "NumPy"),
        ("polars", "Polars"),
    ]
    for module_name, display_name in deps:
        try:
            mod = __import__(module_name)
            ver = getattr(mod, "__version__", None)
            if ver is None:
                from importlib.metadata import version as _v

                ver = _v(module_name)
            results.append((display_name, ver, True))
        except ImportError as exc:
            results.append((display_name, str(exc), False))
    return results


def check_redis(redis_url: str) -> bool:
    """Verify Redis connectivity."""
    try:
        import redis

        client = redis.from_url(redis_url)
        client.ping()
        return True
    except Exception:
        return False


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="NetSnitch inline IDS/IPS sensor")
    parser.add_argument(
        "--source",
        default=None,
        help="Optional PCAP file or interface override (defaults to config/env).",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Run startup checks and exit without starting packet capture.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    config = load_config()

    logging.basicConfig(
        level=getattr(logging, config.log_level, logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    logger = logging.getLogger("netsnitch.main")

    print(BANNER)

    # ── Dependency check ──
    print("Dependency Check:")
    results = check_dependencies()
    all_ok = True
    for name, info, ok in results:
        icon = "✓" if ok else "✗"
        print(f"  {icon} {name:<20s} {info}")
        if not ok:
            all_ok = False
    print()

    # ── Redis check ──
    if check_redis(config.redis.url):
        print(f"✓ Redis connected  ({config.redis.url})")
    else:
        print(f"✗ Redis unreachable ({config.redis.url})")
        all_ok = False

    # ── Gateway / interface check ──
    wan = os.environ.get("NETSNITCH_WAN_IFACE", "?")
    lan = os.environ.get("NETSNITCH_LAN_IFACE", "?")
    print(f"✓ Gateway interfaces: WAN={wan}  LAN={lan}")
    print(f"✓ Capture source:     {args.source or config.sensor.interface}")
    print(f"✓ Redis stream:       {config.redis.stream_key}")
    print(f"✓ Active blocking:    {config.response.enable_blocking}")
    print(f"✓ Prometheus port:    {config.telemetry.prometheus_port}")

    try:
        with open("/proc/sys/net/ipv4/ip_forward") as fh:
            forwarding = fh.read().strip() == "1"
    except OSError:
        forwarding = False
    if forwarding:
        print("✓ IP forwarding:      enabled (inline mode)")
    else:
        print("✗ IP forwarding:      disabled (traffic will not be routed)")
        all_ok = False

    print(f"✓ Log level:          {config.log_level}")
    print()

    if args.check_only:
        sys.exit(0 if all_ok else 1)

    if not all_ok:
        logger.error("Startup checks failed; cannot start pipeline.")
        sys.exit(1)

    # ── Telemetry & IPS pipeline ──
    metrics = MetricsExporter()
    metrics.start_server(port=config.telemetry.prometheus_port)

    ecs_logger = ECSLogger(log_format=config.telemetry.log_format)
    blocker = NftablesBlocker(config=config.response)
    engine = HybridDetectionEngine(config=config.inference)
    consumer = FlowConsumer(
        config=config,
        engine=engine,
        blocker=blocker,
        ecs_logger=ecs_logger,
        metrics=metrics,
    )

    consumer_thread = threading.Thread(
        target=consumer.run, name="detection-consumer", daemon=True
    )
    consumer_thread.start()

    ingester = FlowIngester(config=config)

    def _handle_signal(signum: int, _frame: object) -> None:
        logger.info("Received signal %s, shutting down NetSnitch...", signum)
        ingester.stop()
        consumer.stop()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    try:
        ingester.run(source=args.source)
    except KeyboardInterrupt:
        ingester.stop()
    finally:
        consumer.stop()
        consumer_thread.join(timeout=3.0)


if __name__ == "__main__":
    main()
