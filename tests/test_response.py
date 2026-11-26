"""Unit tests for the nftables active response driver."""

import subprocess
import unittest

try:
    import yaml  # noqa: F401
    from src.config import ResponseConfig
    from src.response.nftables import NftablesBlocker

    HAS_CONFIG = True
except ImportError:
    HAS_CONFIG = False


@unittest.skipUnless(HAS_CONFIG, "Requires pyyaml")
class TestNftablesBlocker(unittest.TestCase):
    def test_whitelist_never_blocked(self) -> None:
        calls: list[list[str]] = []
        cfg = ResponseConfig(
            enable_blocking=True,
            block_duration=300,
            whitelist=("127.0.0.1", "172.28.20.0/24"),
        )
        blocker = NftablesBlocker(
            cfg,
            cmd_runner=lambda cmd: calls.append(cmd)
            or subprocess.CompletedProcess(cmd, 0),
        )
        blocker._initialized = True

        res_loopback = blocker.block_ip("127.0.0.1", reason="test")
        res_victim = blocker.block_ip("172.28.20.10", reason="test")
        self.assertTrue(res_loopback.whitelisted)
        self.assertFalse(res_loopback.blocked)
        self.assertTrue(res_victim.whitelisted)
        self.assertFalse(res_victim.blocked)
        self.assertEqual(calls, [])

    def test_dry_run_does_not_run_nft(self) -> None:
        calls: list[list[str]] = []
        cfg = ResponseConfig(enable_blocking=False, block_duration=120)
        blocker = NftablesBlocker(
            cfg,
            cmd_runner=lambda cmd: calls.append(cmd)
            or subprocess.CompletedProcess(cmd, 0),
        )

        res = blocker.block_ip("172.28.10.10", reason="syn_flood")
        self.assertFalse(res.blocked)
        self.assertTrue(res.dry_run)
        self.assertFalse(res.whitelisted)
        self.assertEqual(res.ttl_seconds, 120)
        self.assertEqual(calls, [])

    def test_active_block_runs_nft_element_add(self) -> None:
        calls: list[list[str]] = []
        cfg = ResponseConfig(
            enable_blocking=True,
            block_duration=300,
            whitelist=("127.0.0.1", "172.28.20.0/24"),
        )
        blocker = NftablesBlocker(
            cfg,
            cmd_runner=lambda cmd: calls.append(cmd)
            or subprocess.CompletedProcess(cmd, 0),
        )
        blocker._initialized = True

        res = blocker.block_ip("172.28.10.10", reason="DoS_DDoS")
        self.assertTrue(res.blocked)
        self.assertFalse(res.dry_run)
        self.assertEqual(blocker.active_block_count(), 1)
        self.assertEqual(len(calls), 1)
        self.assertEqual(
            calls[0],
            [
                "nft",
                "add",
                "element",
                "inet",
                "netsnitch",
                "blocked_ipv4",
                "{ 172.28.10.10 timeout 300s }",
            ],
        )


if __name__ == "__main__":
    unittest.main()
