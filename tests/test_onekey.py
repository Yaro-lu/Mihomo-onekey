#!/usr/bin/env python3
"""Unit tests for Mihomo-onekey v2 rendering, QUIC normalization, and WAL backup/restore drill."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import tarfile
import tempfile
import unittest
from pathlib import Path

from remote import build_deploy_bundle, verify_backup_archive
from scripts.remote_apply import sqlite_online_backup
from vpn_onekey.render import (
    build_mihomo_config,
    normalize_quic_params,
    render_fail2ban_sshd,
    render_journald,
    render_nftables,
    render_sysctl,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestOnekey(unittest.TestCase):
    def setUp(self) -> None:
        self.node_cfg = json.loads((REPO_ROOT / "config" / "node.example.json").read_text(encoding="utf-8"))
        self.inventory = json.loads((REPO_ROOT / "config" / "inventory.example.json").read_text(encoding="utf-8"))
        self.base_yaml = (REPO_ROOT / "templates" / "clash" / "clash-base.yaml").read_text(encoding="utf-8")

    def test_nftables_excludes_loopback_panel_port(self) -> None:
        nft = render_nftables(self.node_cfg)
        self.assertIn("policy drop;", nft)
        self.assertIn("22, 443, 49925", nft)
        self.assertNotIn("49258", nft)
        self.assertIn("udp dport { 443, 8443 } accept", nft)

    def test_nftables_includes_panel_only_when_public(self) -> None:
        cfg = json.loads(json.dumps(self.node_cfg))
        cfg["panel"]["web_listen"] = ""
        nft = render_nftables(cfg)
        self.assertIn("49258", nft)

    def test_quic_window_field_normalization(self) -> None:
        legacy = {
            "congestion": "bbr",
            "initConnReceiveWindow": 20971520,
            "maxConnReceiveWindow": 33554432,
            "initStreamReceiveWindow": 8388608,
        }
        fixed = normalize_quic_params(legacy)
        self.assertNotIn("initConnReceiveWindow", fixed)
        self.assertNotIn("maxConnReceiveWindow", fixed)
        self.assertEqual(fixed["initConnectionReceiveWindow"], 20971520)
        self.assertEqual(fixed["maxConnectionReceiveWindow"], 33554432)
        self.assertEqual(fixed["initStreamReceiveWindow"], 8388608)

    def test_os_baseline_renderers(self) -> None:
        sysctl = render_sysctl(self.node_cfg)
        self.assertIn("net.netfilter.nf_conntrack_max = 65536", sysctl)
        self.assertIn("net.ipv4.tcp_congestion_control = bbr", sysctl)

        jd = render_journald(self.node_cfg)
        self.assertIn("SystemMaxUse=80M", jd)

        f2b = render_fail2ban_sshd(self.node_cfg)
        self.assertIn("maxretry = 3", f2b)
        self.assertIn("bantime = 24h", f2b)

    def test_deploy_bundle_permissions_and_normalization(self) -> None:
        cfg = json.loads(json.dumps(self.node_cfg))
        cfg["protocols"]["hysteria2"]["quic_params"] = {
            "initConnReceiveWindow": 20971520,
            "maxConnReceiveWindow": 33554432,
        }
        bundle = build_deploy_bundle(cfg)
        self.assertEqual(bundle["files"]["/etc/systemd/system/vpn-firewall.service"]["mode"], "0644")
        self.assertEqual(bundle["files"]["/etc/modules-load.d/nf_conntrack.conf"]["mode"], "0644")
        self.assertEqual(bundle["files"]["/etc/nftables-vpn.conf"]["mode"], "0600")
        qp = bundle["config"]["protocols"]["hysteria2"]["quic_params"]
        self.assertEqual(qp["initConnectionReceiveWindow"], 20971520)
        self.assertEqual(qp["maxConnectionReceiveWindow"], 33554432)

    def test_mihomo_aggregated_subscription(self) -> None:
        rendered = build_mihomo_config(self.inventory, self.base_yaml)
        self.assertIn("name: SG1-VLESS-IPv4", rendered)
        self.assertIn("name: SG1-VLESS-IPv6", rendered)
        self.assertIn("name: SG1-HY2-IPv4", rendered)
        self.assertIn("name: SG1-HY2-IPv6", rendered)
        self.assertIn("name: 10X-V-HOME", rendered)
        self.assertIn("name: 10X-H-HOME", rendered)
        self.assertIn("name: 10X-VLESS", rendered)
        self.assertIn("name: 10X-HY2", rendered)
        self.assertIn("DOMAIN,sg1.example.com,DIRECT", rendered)
        # HY2 nodes must not inject fixed up/down when server uses BBR
        self.assertNotIn("    up:", rendered)
        self.assertNotIn("    down:", rendered)

    def test_sqlite_wal_online_backup_and_restore_drill(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            live_db = tmp_path / "live.db"
            conn = sqlite3.connect(live_db)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("CREATE TABLE inbounds (id INTEGER PRIMARY KEY, remark TEXT)")
            conn.execute("CREATE TABLE settings (id INTEGER PRIMARY KEY, key TEXT, value TEXT)")
            conn.execute("INSERT INTO inbounds (remark) VALUES ('SG1-VLESS'), ('SG1-HY2')")
            conn.execute("INSERT INTO settings (key, value) VALUES ('webListen', '127.0.0.1')")
            conn.commit()
            # Keep connection open so data remains in WAL file during online backup
            stage_db = tmp_path / "x-ui.db"
            sqlite_online_backup(str(live_db), str(stage_db))
            conn.close()

            archive = tmp_path / "backup.tar.gz"
            with tarfile.open(archive, "w:gz") as tf:
                tf.add(stage_db, arcname="x-ui.db")
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            Path(f"{archive}.sha256").write_text(f"{digest}  backup.tar.gz\n", encoding="utf-8")

            report = verify_backup_archive(archive)
            self.assertTrue(report["sha256_verified"])
            self.assertEqual(report["sqlite_integrity"], "ok")
            self.assertEqual(report["inbounds_count"], 2)
            self.assertEqual(report["settings_count"], 1)


if __name__ == "__main__":
    unittest.main()
