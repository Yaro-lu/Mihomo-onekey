#!/usr/bin/env python3
"""Read-only server auditor executed over SSH to verify production VPN health & security."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import sys
from typing import Any


def cmd_out(cmd: list[str]) -> tuple[int, str]:
    try:
        res = subprocess.run(cmd, text=True, capture_output=True, timeout=15)
        return res.returncode, (res.stdout + res.stderr).strip()
    except Exception as exc:
        return 1, str(exc)


def check_all() -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def record(name: str, ok: bool, detail: str, severity: str = "error") -> None:
        checks.append({"name": name, "ok": ok, "severity": severity, "detail": detail})

    # 1. Core services
    for svc in ("x-ui", "ssh", "fail2ban", "vpn-firewall", "vpn-egress-fq", "vpn-backup.timer"):
        rc, out = cmd_out(["systemctl", "is-active", svc])
        record(f"service:{svc}", rc == 0 and out == "active", out)

    # 2. Panel must NOT listen on wildcard
    rc, ss_out = cmd_out(["ss", "-tulnp"])
    panel_public = bool(re.search(r"LISTEN\s+\d+\s+\d+\s+(?:0\.0\.0\.0|\*|\[::\]):49258\b", ss_out))
    panel_loopback = bool(re.search(r"LISTEN\s+\d+\s+\d+\s+127\.0\.0\.1:49258\b", ss_out))
    record(
        "panel_loopback_only",
        panel_loopback and not panel_public,
        "127.0.0.1:49258 only" if (panel_loopback and not panel_public) else "Panel exposed or down",
    )

    # 3. nftables vpn_guard active and 49258 not allowed
    rc, nft_out = cmd_out(["nft", "list", "table", "inet", "vpn_guard"])
    has_drop = "policy drop;" in nft_out
    panel_in_nft = "49258" in nft_out
    record("firewall_vpn_guard", rc == 0 and has_drop and not panel_in_nft, "policy drop, 49258 closed" if (rc == 0 and has_drop and not panel_in_nft) else nft_out[:120])

    # 4. BBR + FQ + conntrack + UDP rmem_max
    _, cc = cmd_out(["sysctl", "-n", "net.ipv4.tcp_congestion_control"])
    _, qdisc = cmd_out(["sysctl", "-n", "net.core.default_qdisc"])
    _, rmem = cmd_out(["sysctl", "-n", "net.core.rmem_max"])
    _, ctmax = cmd_out(["sysctl", "-n", "net.netfilter.nf_conntrack_max"])
    record("kernel_bbr_fq", cc == "bbr" and qdisc == "fq", f"cc={cc} qdisc={qdisc}")
    record("kernel_udp_buf_16m", rmem.isdigit() and int(rmem) >= 16777216, f"rmem_max={rmem}")
    record("kernel_conntrack_max", ctmax.isdigit() and int(ctmax) >= 32768, f"nf_conntrack_max={ctmax}")

    # 5. Xray config test + parsed QUIC receive window assertion
    xray_bin = "/usr/local/x-ui/bin/xray-linux-amd64"
    xray_cfg = "/usr/local/x-ui/bin/config.json"
    if os.path.exists(xray_bin) and os.path.exists(xray_cfg):
        raw_cfg = open(xray_cfg, encoding="utf-8").read()
        has_legacy_quic = (
            "initConnReceiveWindow" in raw_cfg
            or "maxConnReceiveWindow" in raw_cfg
        )
        rc_t, out_t = cmd_out([xray_bin, "run", "-test", "-c", xray_cfg])
        record("xray_config_test", rc_t == 0, "Configuration OK" if rc_t == 0 else out_t[-160:])
        rc_d, out_d = cmd_out([xray_bin, "run", "-dump", "-c", xray_cfg])
        mismatch = False
        try:
            parsed_cfg = json.loads(raw_cfg)
            for ib in parsed_cfg.get("inbounds", []):
                if ib.get("protocol") != "hysteria":
                    continue
                qp = ib.get("streamSettings", {}).get("finalmask", {}).get("quicParams", {})
                for field in ("initConnectionReceiveWindow", "maxConnectionReceiveWindow"):
                    wanted = int(qp.get(field, 0) or 0)
                    if wanted > 0 and f'"{field}": {wanted}' not in out_d:
                        mismatch = True
        except Exception:
            mismatch = True
        ok_quic = rc_d == 0 and not has_legacy_quic and not mismatch
        detail_quic = (
            "No legacy QUIC keys; parsed windows match config (0=adaptive)"
            if ok_quic
            else f"legacy_keys={has_legacy_quic} dump_mismatch={mismatch}"
        )
        record("xray_hy2_quic_windows_parsed", ok_quic, detail_quic)

    # 6. SQLite DB integrity, token hygiene, rate limit
    db_path = "/etc/x-ui/x-ui.db"
    if os.path.exists(db_path):
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=15)
        try:
            ic = conn.execute("PRAGMA integrity_check").fetchone()[0]
            jm = conn.execute("PRAGMA journal_mode").fetchone()[0]
            s = dict(conn.execute("SELECT key, value FROM settings WHERE key IN ('webListen','subRateLimitEnable')").fetchall())
            active_install = conn.execute("SELECT COUNT(*) FROM api_tokens WHERE name='install' AND enabled=1").fetchone()[0]
            record("sqlite_integrity", ic == "ok", f"integrity={ic} journal_mode={jm}")
            record("xui_sub_rate_limit", s.get("subRateLimitEnable") == "true", f"subRateLimitEnable={s.get('subRateLimitEnable')}")
            record("xui_install_token_disabled", active_install == 0, f"enabled_install_tokens={active_install}")
        finally:
            conn.close()

    # 7. Fail2Ban effective policy
    _, mr = cmd_out(["fail2ban-client", "get", "sshd", "maxretry"])
    _, bt = cmd_out(["fail2ban-client", "get", "sshd", "bantime"])
    record("fail2ban_sshd_policy", mr == "3" and bt.isdigit() and int(bt) >= 3600, f"maxretry={mr} bantime={bt}s")

    # 8. journald effective cap (single value)
    _, jd = cmd_out(["systemd-analyze", "cat-config", "systemd/journald.conf"])
    caps = re.findall(r"^SystemMaxUse=(\S+)$", jd, re.M)
    record("journald_single_cap", len(caps) == 1, f"SystemMaxUse entries={caps}")

    # 9. apt-daily-upgrade.timer not masked
    rc_a, out_a = cmd_out(["systemctl", "is-enabled", "apt-daily-upgrade.timer"])
    record("apt_auto_security_timer", rc_a == 0 and out_a == "enabled", out_a, severity="warning")

    # 10. TLS certificate validity (>14 days remaining)
    cert_path = "/etc/ssl/3xui/fullchain.pem"
    if os.path.exists(cert_path):
        rc_c, _ = cmd_out(["openssl", "x509", "-in", cert_path, "-noout", "-checkend", str(14 * 86400)])
        _, enddate = cmd_out(["openssl", "x509", "-in", cert_path, "-noout", "-enddate"])
        record("tls_cert_valid_14d", rc_c == 0, enddate)

    # 11. Backups present
    bkp_dir = "/var/backups/x-ui"
    backups = sorted(f for f in os.listdir(bkp_dir) if f.endswith(".tar.gz")) if os.path.isdir(bkp_dir) else []
    record("consistent_backups_present", len(backups) > 0, f"count={len(backups)} latest={backups[-1] if backups else 'none'}")

    # 12. Reboot-required advisory
    reboot_req = os.path.exists("/var/run/reboot-required")
    record("reboot_not_pending", not reboot_req, "reboot required after package update" if reboot_req else "no reboot pending", severity="warning")

    failed_errors = [c for c in checks if not c["ok"] and c["severity"] == "error"]
    return {
        "ok": len(failed_errors) == 0,
        "total": len(checks),
        "failed_errors": len(failed_errors),
        "checks": checks,
    }


def main() -> None:
    report = check_all()
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if not report["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
