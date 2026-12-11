#!/usr/bin/env python3
"""Cross-platform (Windows/macOS/Linux) controller for reproducible VPN node operations.

Subcommands:
  verify         Run read-only production health & security audit on target host
  backup         Trigger SQLite WAL online backup on host, download & verify SHA256 locally
  restore-drill  Verify backup archive SHA256, extract to temp dir, and run SQLite integrity_check
  deploy         Idempotently reconcile OS baseline & 3x-ui config with preflight & rollback
  build-sub      Render multi-node aggregated Mihomo/Clash YAML from local inventory
  tunnel         Open local SSH tunnel to loopback-only 3x-ui panel (127.0.0.1:49258)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from vpn_onekey.render import (
    build_mihomo_config,
    normalize_quic_params,
    render_fail2ban_sshd,
    render_journald,
    render_nftables,
    render_sysctl,
)

REPO_ROOT = Path(__file__).resolve().parent


def _ssh_base_cmd(args: argparse.Namespace) -> tuple[list[str], list[str], str]:
    """Return (ssh_cmd_prefix, scp_cmd_prefix, target_spec)."""
    ssh_opts = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=15"]
    scp_opts = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=15"]
    if getattr(args, "port", None):
        ssh_opts.extend(["-p", str(args.port)])
        scp_opts.extend(["-P", str(args.port)])
    if getattr(args, "key", None):
        ssh_opts.extend(["-i", str(args.key), "-o", "IdentitiesOnly=yes"])
        scp_opts.extend(["-i", str(args.key), "-o", "IdentitiesOnly=yes"])

    target = args.target
    if getattr(args, "user", None) and "@" not in target:
        target = f"{args.user}@{target}"
    return ["ssh", *ssh_opts], ["scp", *scp_opts], target


def cmd_verify(args: argparse.Namespace) -> int:
    ssh_cmd, _, target = _ssh_base_cmd(args)
    script = (REPO_ROOT / "scripts" / "remote_verify.py").read_text(encoding="utf-8")
    proc = subprocess.run(
        [*ssh_cmd, target, "python3 -"],
        input=script,
        text=True,
        capture_output=True,
    )
    if proc.stdout:
        print(proc.stdout.strip())
    if proc.stderr:
        print(proc.stderr.strip(), file=sys.stderr)
    return proc.returncode


def cmd_backup(args: argparse.Namespace) -> int:
    ssh_cmd, scp_cmd, target = _ssh_base_cmd(args)
    out_dir = Path(args.output).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    # Trigger remote consistent WAL backup
    run_bkp = subprocess.run(
        [*ssh_cmd, target, "/usr/local/sbin/vpn-backup && ls -1t /var/backups/x-ui/vpn-backup-*.tar.gz | head -n 1"],
        text=True,
        capture_output=True,
    )
    if run_bkp.returncode != 0:
        print(run_bkp.stdout, run_bkp.stderr, file=sys.stderr)
        return run_bkp.returncode

    lines = [l.strip() for l in run_bkp.stdout.splitlines() if l.strip()]
    remote_archive = lines[-1]
    remote_sha = f"{remote_archive}.sha256"
    local_archive = out_dir / Path(remote_archive).name
    local_sha = out_dir / Path(remote_sha).name

    subprocess.run([*scp_cmd, f"{target}:{remote_archive}", str(local_archive)], check=True)
    subprocess.run([*scp_cmd, f"{target}:{remote_sha}", str(local_sha)], check=True)

    if os.name == "posix":
        os.chmod(local_archive, 0o600)
        os.chmod(local_sha, 0o600)

    expected = local_sha.read_text(encoding="utf-8").strip().split()[0]
    actual = hashlib.sha256(local_archive.read_bytes()).hexdigest()
    if expected != actual:
        raise SystemExit(f"SHA256 mismatch! expected={expected} actual={actual}")

    print(f"Downloaded & verified off-host backup: {local_archive} (sha256={actual[:16]}...)")
    return 0


def verify_backup_archive(archive_path: Path) -> dict[str, Any]:
    """Verify archive SHA256 (if sidecar exists), extract to temp dir, check SQLite DB."""
    sha_file = Path(f"{archive_path}.sha256")
    sha_actual = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    sha_verified = False
    if sha_file.exists():
        sha_expected = sha_file.read_text(encoding="utf-8").strip().split()[0]
        if sha_expected != sha_actual:
            raise ValueError(f"SHA256 mismatch: expected {sha_expected}, got {sha_actual}")
        sha_verified = True

    with tempfile.TemporaryDirectory(prefix="restore-drill-") as tmp:
        with tarfile.open(archive_path, "r:gz") as tf:
            tf.extractall(tmp, filter="data")
        db_file = Path(tmp) / "x-ui.db"
        if not db_file.exists():
            raise FileNotFoundError("x-ui.db not found inside backup archive")
        conn = sqlite3.connect(f"file:{db_file}?mode=ro", uri=True)
        try:
            ic = conn.execute("PRAGMA integrity_check").fetchone()[0]
            if ic != "ok":
                raise RuntimeError(f"PRAGMA integrity_check failed: {ic}")
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            inbounds = conn.execute("SELECT COUNT(*) FROM inbounds").fetchone()[0] if "inbounds" in tables else 0
            settings = conn.execute("SELECT COUNT(*) FROM settings").fetchone()[0] if "settings" in tables else 0
        finally:
            conn.close()
        return {
            "archive": str(archive_path),
            "sha256": sha_actual,
            "sha256_verified": sha_verified,
            "sqlite_integrity": "ok",
            "inbounds_count": inbounds,
            "settings_count": settings,
        }


def cmd_restore_drill(args: argparse.Namespace) -> int:
    result = verify_backup_archive(Path(args.archive).resolve())
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


def build_deploy_bundle(cfg: dict[str, Any]) -> dict[str, Any]:
    cfg_copy = json.loads(json.dumps(cfg))
    hy2 = cfg_copy.get("protocols", {}).get("hysteria2", {})
    if isinstance(hy2.get("quic_params"), dict):
        hy2["quic_params"] = normalize_quic_params(hy2["quic_params"])

    tpl_os = REPO_ROOT / "templates" / "os"
    files = {
        "/etc/nftables-vpn.conf": {"content": render_nftables(cfg_copy), "mode": "0600"},
        "/etc/modules-load.d/nf_conntrack.conf": {"content": (tpl_os / "nf_conntrack.conf").read_text(encoding="utf-8"), "mode": "0644"},
        "/etc/sysctl.d/99-vpn.conf": {"content": render_sysctl(cfg_copy), "mode": "0644"},
        "/etc/systemd/journald.conf.d/99-size-limit.conf": {"content": render_journald(cfg_copy), "mode": "0644"},
        "/etc/fail2ban/jail.d/99-vpn-sshd.local": {"content": render_fail2ban_sshd(cfg_copy), "mode": "0644"},
        "/usr/local/sbin/vpn-firewall": {"content": (tpl_os / "vpn-firewall").read_text(encoding="utf-8"), "mode": "0755"},
        "/etc/systemd/system/vpn-firewall.service": {"content": (tpl_os / "vpn-firewall.service").read_text(encoding="utf-8"), "mode": "0644"},
        "/usr/local/sbin/vpn-egress-fq": {"content": (tpl_os / "vpn-egress-fq").read_text(encoding="utf-8"), "mode": "0755"},
        "/etc/systemd/system/vpn-egress-fq.service": {"content": (tpl_os / "vpn-egress-fq.service").read_text(encoding="utf-8"), "mode": "0644"},
        "/usr/local/sbin/vpn-backup": {"content": (tpl_os / "vpn-backup").read_text(encoding="utf-8"), "mode": "0700"},
        "/etc/systemd/system/vpn-backup.service": {"content": (tpl_os / "vpn-backup.service").read_text(encoding="utf-8"), "mode": "0644"},
        "/etc/systemd/system/vpn-backup.timer": {"content": (tpl_os / "vpn-backup.timer").read_text(encoding="utf-8"), "mode": "0644"},
    }
    return {"config": cfg_copy, "files": files}


def cmd_deploy(args: argparse.Namespace) -> int:
    ssh_cmd, scp_cmd, target = _ssh_base_cmd(args)
    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    bundle = build_deploy_bundle(cfg)

    with tempfile.TemporaryDirectory(prefix="mihomo-deploy-") as tmp:
        bundle_local = Path(tmp) / "bundle.json"
        bundle_local.write_text(json.dumps(bundle, ensure_ascii=False), encoding="utf-8")
        apply_local = REPO_ROOT / "scripts" / "remote_apply.py"

        remote_tmp = subprocess.check_output(
            [*ssh_cmd, target, "mktemp -d /tmp/mihomo-onekey.XXXXXX"], text=True
        ).strip()
        try:
            subprocess.run([*scp_cmd, str(bundle_local), f"{target}:{remote_tmp}/bundle.json"], check=True)
            subprocess.run([*scp_cmd, str(apply_local), f"{target}:{remote_tmp}/remote_apply.py"], check=True)
            dry_flag = "--dry-run" if args.dry_run else ""
            res = subprocess.run(
                [*ssh_cmd, target, f"python3 {remote_tmp}/remote_apply.py --bundle {remote_tmp}/bundle.json {dry_flag}"],
                text=True,
            )
            if res.returncode != 0:
                return res.returncode
        finally:
            subprocess.run([*ssh_cmd, target, f"rm -rf {remote_tmp}"], check=False)

    if not args.dry_run:
        print("=== Running post-deploy verification ===")
        return cmd_verify(args)
    return 0


def cmd_build_sub(args: argparse.Namespace) -> int:
    inventory = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
    base_yaml = (REPO_ROOT / "templates" / "clash" / "clash-base.yaml").read_text(encoding="utf-8")
    rendered = build_mihomo_config(inventory, base_yaml)
    out_path = Path(args.output).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(rendered, encoding="utf-8")
    if os.name == "posix":
        os.chmod(out_path, 0o600)
    print(f"Generated aggregated Mihomo config: {out_path} ({len(rendered)} bytes)")
    return 0


def cmd_tunnel(args: argparse.Namespace) -> int:
    ssh_cmd, _, target = _ssh_base_cmd(args)
    local_port = int(args.local_port)
    remote_port = int(args.remote_port)
    print(f"Opening SSH tunnel: https://127.0.0.1:{local_port} -> {target} 127.0.0.1:{remote_port} (Ctrl+C to close)")
    return subprocess.call([*ssh_cmd, "-N", "-L", f"127.0.0.1:{local_port}:127.0.0.1:{remote_port}", target])


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Mihomo-onekey v2 cross-platform VPN controller")
    sub = p.add_subparsers(dest="command", required=True)

    def add_ssh_args(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--target", required=True, help="SSH host alias or user@ip")
        sp.add_argument("--port", type=int, help="SSH port (optional if in ~/.ssh/config)")
        sp.add_argument("--user", help="SSH username (optional if in ~/.ssh/config)")
        sp.add_argument("--key", help="SSH private key path (optional if in ~/.ssh/config)")

    sp_ver = sub.add_parser("verify", help="Read-only health & security audit")
    add_ssh_args(sp_ver)
    sp_ver.set_defaults(func=cmd_verify)

    sp_bkp = sub.add_parser("backup", help="Trigger SQLite WAL backup and pull off-host copy")
    add_ssh_args(sp_bkp)
    sp_bkp.add_argument("--output", default="out/backups", help="Local output directory (gitignored)")
    sp_bkp.set_defaults(func=cmd_backup)

    sp_drill = sub.add_parser("restore-drill", help="Verify backup archive SHA256 and SQLite integrity")
    sp_drill.add_argument("--archive", required=True, help="Path to backup .tar.gz archive")
    sp_drill.set_defaults(func=cmd_restore_drill)

    sp_dep = sub.add_parser("deploy", help="Declaratively reconcile OS baseline and 3x-ui config")
    add_ssh_args(sp_dep)
    sp_dep.add_argument("--config", required=True, help="Path to local node JSON config")
    sp_dep.add_argument("--dry-run", action="store_true", help="Preflight checks only, no changes")
    sp_dep.set_defaults(func=cmd_deploy)

    sp_sub = sub.add_parser("build-sub", help="Build aggregated multi-node Mihomo YAML")
    sp_sub.add_argument("--inventory", required=True, help="Path to local inventory JSON")
    sp_sub.add_argument("--output", default="out/Mihomo.yaml", help="Output YAML path (gitignored)")
    sp_sub.set_defaults(func=cmd_build_sub)

    sp_tun = sub.add_parser("tunnel", help="Open local SSH tunnel to loopback-only 3x-ui panel")
    add_ssh_args(sp_tun)
    sp_tun.add_argument("--local-port", type=int, default=49258)
    sp_tun.add_argument("--remote-port", type=int, default=49258)
    sp_tun.set_defaults(func=cmd_tunnel)

    return p


def main() -> None:
    if not shutil.which("ssh"):
        print("Warning: OpenSSH client (ssh) not found in PATH.", file=sys.stderr)
    parser = build_parser()
    args = parser.parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
