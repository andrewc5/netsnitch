"""Dynamic nftables firewall driver for inline IP mitigation.

Maintains a dedicated `inet netsnitch` table with a timeout-enabled IPv4 set
hooked into the Linux kernel `forward` path, so blocked attacker IPs are
dropped at the gateway before reaching protected hosts.
"""

from __future__ import annotations

import ipaddress
import logging
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from src.config import ResponseConfig

logger = logging.getLogger("netsnitch.response")

CmdRunner = Callable[[list[str]], subprocess.CompletedProcess[str]]


def _default_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=True)


@dataclass(frozen=True)
class BlockAction:
    ip: str
    blocked: bool
    dry_run: bool
    whitelisted: bool
    ttl_seconds: int
    reason: str = ""


class NftablesBlocker:
    """Manages dynamic nftables IP set entries with automatic TTL expiration."""

    TABLE = "netsnitch"
    CHAIN = "forward_filter"
    SET_NAME = "blocked_ipv4"

    def __init__(
        self,
        config: ResponseConfig,
        cmd_runner: CmdRunner | None = None,
    ) -> None:
        self.config = config
        self._run = cmd_runner or _default_runner
        self._whitelist = [
            ipaddress.ip_network(entry, strict=False) for entry in config.whitelist
        ]
        # Tracks ip -> expiry monotonic timestamp for active block counting
        self._active_blocks: dict[str, float] = {}
        self._initialized = False

    def is_whitelisted(self, ip_str: str) -> bool:
        """Return True if the IP is invalid or falls within any whitelisted CIDR."""
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return True
        if addr.version != 4:
            return True
        return any(addr in net for net in self._whitelist)

    def ensure_table(self) -> None:
        """Idempotently create the `inet netsnitch` table, set, and forward chain."""
        if not self.config.enable_blocking or self._initialized:
            return

        # Create table, timeout set, and forward-hook chain via nft -f -
        ruleset = (
            f"table inet {self.TABLE} {{\n"
            f"    set {self.SET_NAME} {{\n"
            f"        type ipv4_addr\n"
            f"        flags timeout\n"
            f"    }}\n"
            f"    chain {self.CHAIN} {{\n"
            f"        type filter hook forward priority filter; policy accept;\n"
            f"        ip saddr @{self.SET_NAME} counter drop\n"
            f"    }}\n"
            f"}}\n"
        )
        subprocess.run(
            ["nft", "-f", "-"],
            input=ruleset,
            capture_output=True,
            text=True,
            check=True,
        )
        self._initialized = True
        logger.info("Initialized nftables table inet/%s (%s)", self.TABLE, self.CHAIN)

    def block_ip(self, ip_str: str, reason: str = "") -> BlockAction:
        """Block an IPv4 address for `block_duration` seconds."""
        if self.is_whitelisted(ip_str):
            logger.debug("Skipping block for whitelisted/invalid IP %s", ip_str)
            return BlockAction(
                ip=ip_str,
                blocked=False,
                dry_run=not self.config.enable_blocking,
                whitelisted=True,
                ttl_seconds=0,
                reason="whitelisted",
            )

        ttl = max(1, int(self.config.block_duration))

        if not self.config.enable_blocking:
            logger.info(
                "[DRY-RUN] Would block %s for %ds (%s)", ip_str, ttl, reason
            )
            return BlockAction(
                ip=ip_str,
                blocked=False,
                dry_run=True,
                whitelisted=False,
                ttl_seconds=ttl,
                reason=reason,
            )

        self.ensure_table()
        cmd = [
            "nft",
            "add",
            "element",
            "inet",
            self.TABLE,
            self.SET_NAME,
            f"{{ {ip_str} timeout {ttl}s }}",
        ]
        self._run(cmd)
        self._active_blocks[ip_str] = time.monotonic() + ttl
        logger.warning("Blocked %s via nftables for %ds (%s)", ip_str, ttl, reason)

        return BlockAction(
            ip=ip_str,
            blocked=True,
            dry_run=False,
            whitelisted=False,
            ttl_seconds=ttl,
            reason=reason,
        )

    def active_block_count(self) -> int:
        """Return the number of currently unexpired blocked IPs."""
        now = time.monotonic()
        expired = [ip for ip, exp in self._active_blocks.items() if exp <= now]
        for ip in expired:
            del self._active_blocks[ip]
        return len(self._active_blocks)
