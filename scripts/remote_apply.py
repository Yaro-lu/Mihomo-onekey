#!/usr/bin/env python3
"""Remote idempotent reconciliation script executed on Debian 12/13 VPS.

Features:
- Takes a pre-change SQLite WAL online backup before mutating state
- Verifies SSH AllowTcpForwarding before binding panel to 127.0.0.1
- Reconciles OS baseline (sysctl, journald, Fail2Ban, nftables, BBR+FQ, daily WAL backup, apt timers)
- Reconciles 3x-ui settings & normalizes HY2 QUIC window fields for Xray 26.x+
- Validates with `xray run -test` and `xray run -dump` assertions, rolling back on failure
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


def run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, text=True, capture_output=True, check=check)


def sqlite_online_backup(src_path: str, dst_path: str) -> None:
    src = sqlite3.connect(f"file:{src_path}?mode=ro", uri=True, timeout=30)
    dst = sqlite3.connect(dst_path)
    try:
        with dst:
            src.backup(dst)
        res = dst.execute("PRAGMA integrity_check").fetchone()
        if not res or res[0] != "ok":
            raise RuntimeError(f"SQLite integrity_check failed: {res}")
    finally:
        src.close()
        dst.close()


def write_file(path: str, content: str, mode: int = 0o644) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    os.chmod(p, mode)


def check_ssh_forwarding_safe(web_listen: str) -> None:
    if web_listen not in ("127.0.0.1", "::1", "localhost"):
        return
    res = run(["sshd", "-T"], check=True)
    fwd = ""
    for line in res.stdout.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[0].lower() == "allowtcpforwarding":
            fwd = parts[1].lower()
            break
    if fwd not in ("yes", "local"):
        raise RuntimeError(
            f"Refusing to bind panel to {web_listen}: sshd AllowTcpForwarding={fwd!r}"
        )


def apply_bundle(bundle: dict[str, Any], dry_run: bool = False) -> None:
    cfg = bundle["config"]
    files: dict[str, dict[str, Any]] = bundle["files"]
    panel = cfg.get("panel", {})
    web_listen = str(panel.get("web_listen", "127.0.0.1")).strip()

    check_ssh_forwarding_safe(web_listen)

    db_path = "/etc/x-ui/x-ui.db"
    rollback_db = None
    if os.path.exists(db_path):
        os.makedirs("/var/backups/x-ui", mode=0o700, exist_ok=True)
        fd, rollback_db = tempfile.mkstemp(prefix="rollback-", suffix=".db", dir="/var/backups/x-ui")
        os.close(fd)
        os.chmod(rollback_db, 0o600)
        sqlite_online_backup(db_path, rollback_db)
        print(f"Pre-change SQLite snapshot created: {rollback_db}")

    if dry_run:
        print("DRY-RUN: preflight checks and backup verification passed; no changes applied.")
        if rollback_db and os.path.exists(rollback_db):
            os.remove(rollback_db)
        return

    try:
        # 1. Remove known conflicting legacy drop-ins before writing authoritative files
        for legacy in (
            "/etc/systemd/journald.conf.d/99-size.conf",
            "/etc/fail2ban/jail.d/99-sshd-hardening.local",
            "/etc/fail2ban/jail.d/vpn-sshd.local",
        ):
            if os.path.exists(legacy):
                os.remove(legacy)

        # 2. Write OS baseline files with explicit permissions
        for target_path, meta in files.items():
            write_file(target_path, meta["content"], int(meta["mode"], 8))

        # 3. Apply sysctl, journald, systemd units, firewall, FQ, Fail2Ban, backup timer
        run(["sysctl", "-p", "/etc/sysctl.d/99-vpn.conf"])
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "restart", "systemd-journald"])
        run(["systemctl", "enable", "--now", "vpn-egress-fq.service"])
        run(["/usr/local/sbin/vpn-egress-fq"])
        run(["systemctl", "enable", "--now", "vpn-firewall.service"])
        run(["/usr/local/sbin/vpn-firewall"])
        run(["systemctl", "enable", "--now", "vpn-backup.timer"])

        if cfg.get("os_baseline", {}).get("enable_unattended_upgrades", True):
            for unit in (
                "apt-daily.service",
                "apt-daily-upgrade.service",
                "apt-daily.timer",
                "apt-daily-upgrade.timer",
            ):
                run(["systemctl", "unmask", unit], check=False)
            run(["systemctl", "enable", "--now", "apt-daily.timer", "apt-daily-upgrade.timer"], check=False)

        if shutil.which("fail2ban-client"):
            run(["systemctl", "restart", "fail2ban"])

        # 4. Declaratively reconcile 3x-ui database if present
        if os.path.exists(db_path):
            reconcile_xui_db(db_path, cfg)
            run(["systemctl", "restart", "x-ui"])
            verify_xray_parsed_config()

        print("Reconciliation completed and verified successfully.")
        if rollback_db and os.path.exists(rollback_db):
            os.remove(rollback_db)
    except Exception as exc:
        print(f"ERROR during reconciliation: {exc}", file=sys.stderr)
        if rollback_db and os.path.exists(rollback_db) and os.path.exists(db_path):
            print("Rolling back x-ui.db from pre-change snapshot...", file=sys.stderr)
            run(["systemctl", "stop", "x-ui"], check=False)
            for suffix in ("", "-wal", "-shm"):
                p = db_path + suffix
                if os.path.exists(p):
                    os.remove(p)
            shutil.copy2(rollback_db, db_path)
            os.chmod(db_path, 0o600)
            run(["systemctl", "start", "x-ui"], check=False)
            print("Rollback applied.", file=sys.stderr)
        raise


def reconcile_xui_db(db_path: str, cfg: dict[str, Any]) -> None:
    panel = cfg.get("panel", {})
    hy2_qp_cfg = cfg.get("protocols", {}).get("hysteria2", {}).get("quic_params", {})
    egress = cfg.get("egress", {})

    conn = sqlite3.connect(db_path, timeout=30)
    try:
        cur = conn.cursor()

        def upsert_setting(k: str, v: str) -> None:
            row = cur.execute("SELECT id FROM settings WHERE key=?", (k,)).fetchone()
            if row:
                cur.execute("UPDATE settings SET value=? WHERE key=?", (v, k))
            else:
                cur.execute("INSERT INTO settings (key, value) VALUES (?, ?)", (k, v))

        upsert_setting("webListen", str(panel.get("web_listen", "127.0.0.1")))
        upsert_setting(
            "subRateLimitEnable",
            "true" if panel.get("sub_rate_limit_enable", True) else "false",
        )
        upsert_setting("subRateLimit", str(int(panel.get("sub_rate_limit", 60))))

        if panel.get("disable_install_api_token", True):
            cur.execute("UPDATE api_tokens SET enabled=0 WHERE name='install'")

        # Normalize HY2 QUIC receive window field names on all hysteria inbounds
        for inbound_id, raw_ss in cur.execute(
            "SELECT id, stream_settings FROM inbounds WHERE protocol='hysteria'"
        ).fetchall():
            if not raw_ss:
                continue
            ss = json.loads(raw_ss)
            qp = ss.get("finalmask", {}).get("quicParams")
            if isinstance(qp, dict):
                if "initConnReceiveWindow" in qp:
                    qp["initConnectionReceiveWindow"] = qp.pop("initConnReceiveWindow")
                if "maxConnReceiveWindow" in qp:
                    qp["maxConnectionReceiveWindow"] = qp.pop("maxConnReceiveWindow")
                for k, v in hy2_qp_cfg.items():
                    qp[k] = v
                cur.execute(
                    "UPDATE inbounds SET stream_settings=? WHERE id=?",
                    (json.dumps(ss, separators=(",", ":")), inbound_id),
                )

        # Ensure pinned IPv4 domains in xrayTemplateConfig if gemini_v4 rule exists
        pinned = egress.get("ipv4_pinned_domains", [])
        row = cur.execute("SELECT value FROM settings WHERE key='xrayTemplateConfig'").fetchone()
        if row and pinned:
            tpl = json.loads(row[0])
            for rule in tpl.get("routing", {}).get("rules", []):
                if rule.get("outboundTag") == "gemini_v4" and isinstance(rule.get("domain"), list):
                    for dom in pinned:
                        if dom not in rule["domain"]:
                            rule["domain"].append(dom)
            cur.execute(
                "UPDATE settings SET value=? WHERE key='xrayTemplateConfig'",
                (json.dumps(tpl, ensure_ascii=False),),
            )

        conn.commit()
    finally:
        conn.close()


def verify_xray_parsed_config() -> None:
    xray_bin = "/usr/local/x-ui/bin/xray-linux-amd64"
    xray_cfg = "/usr/local/x-ui/bin/config.json"
    if not (os.path.exists(xray_bin) and os.path.exists(xray_cfg)):
        return
    raw_cfg = Path(xray_cfg).read_text(encoding="utf-8")
    if "initConnReceiveWindow" in raw_cfg or "maxConnReceiveWindow" in raw_cfg:
        raise RuntimeError(
            "config.json still contains deprecated shortened QUIC keys (initConnReceiveWindow/maxConnReceiveWindow)!"
        )
    run([xray_bin, "run", "-test", "-c", xray_cfg], check=True)
    dump = run([xray_bin, "run", "-dump", "-c", xray_cfg], check=True).stdout
    parsed_cfg = json.loads(raw_cfg)
    for ib in parsed_cfg.get("inbounds", []):
        if ib.get("protocol") != "hysteria":
            continue
        qp = ib.get("streamSettings", {}).get("finalmask", {}).get("quicParams", {})
        for field in ("initConnectionReceiveWindow", "maxConnectionReceiveWindow"):
            wanted = int(qp.get(field, 0) or 0)
            if wanted > 0 and f'"{field}": {wanted}' not in dump:
                raise RuntimeError(f"Xray run -dump did not reflect {field}={wanted}!")


def main() -> None:
    parser = argparse.ArgumentParser(description="Apply VPN node baseline & 3x-ui reconciliation.")
    parser.add_argument("--bundle", required=True, help="Path to rendered JSON bundle")
    parser.add_argument("--dry-run", action="store_true", help="Validate without modifying system")
    args = parser.parse_args()

    bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
    apply_bundle(bundle, dry_run=args.dry_run)


if __name__ == "__main__":
    main()
