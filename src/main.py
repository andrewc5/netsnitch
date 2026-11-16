"""NetSnitch — Main entry point.

In testbed mode, validates dependencies and Redis connectivity,
then waits for module implementation.
"""

import os
import sys
import time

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


def main() -> None:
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
    redis_url = os.environ.get("NETSNITCH_REDIS_URL", "redis://localhost:6379/0")
    if check_redis(redis_url):
        print(f"✓ Redis connected  ({redis_url})")
    else:
        print(f"✗ Redis unreachable ({redis_url})")
        all_ok = False

    # ── Gateway / interface check ──
    wan = os.environ.get("NETSNITCH_WAN_IFACE", "?")
    lan = os.environ.get("NETSNITCH_LAN_IFACE", "?")
    iface = os.environ.get("NETSNITCH_INTERFACE", "?")
    print(f"✓ Gateway interfaces: WAN={wan}  LAN={lan}")
    print(f"✓ Capture interface:  {iface}")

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

    log_level = os.environ.get("NETSNITCH_LOG_LEVEL", "INFO")
    print(f"✓ Log level:          {log_level}")
    print()

    if not all_ok:
        print("⚠ Some checks failed. Review the output above.")
        print()

    print("Testbed ready. Waiting for module implementation...")
    print("Press Ctrl+C to exit.\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nShutting down.")
        sys.exit(0)


if __name__ == "__main__":
    main()
