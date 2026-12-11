#!/usr/bin/env python3
"""Strict secret & real-IP scanner for publishable repository files."""

from __future__ import annotations

import ipaddress
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SECRET_PATTERNS = [
    ("private_key", r"-----BEGIN (?:RSA |EC |OPENSSH |AGE )?PRIVATE KEY-----"),
    ("github_pat", r"\b(?:ghp|gho|github_pat)_[A-Za-z0-9_]{20,}\b"),
    ("ak_token", r"\bak_[A-Za-z0-9]{24,}\b"),
    ("cf_token_assign", r"CF_(?:Token|Key)\s*=\s*['\"]?[A-Za-z0-9_-]{20,}"),
    ("uuid", r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b"),
    ("secret_sub_url", r"https?://[^\s/\"']+/(?:sub/)?[a-f0-9]{24,}(?:[?\"'\s]|$)"),
]

# Allowed public IPs in templates/docs (well-known public DNS resolvers only)
ALLOWED_PUBLIC_IPS = {
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "223.5.5.5",
    "1.12.12.12",
}

# Documentation ranges per RFC 5737 & RFC 3849
DOC_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("2001:db8::/32"),
]

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
FORBIDDEN_EXTS = {".db", ".db-wal", ".db-shm", ".pem", ".key", ".tar.gz"}


def is_safe_ip(ip_str: str) -> bool:
    if ip_str in ALLOWED_PUBLIC_IPS:
        return True
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified:
        return True
    return any(ip in net for net in DOC_NETS)


def main() -> None:
    names = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
        cwd=ROOT,
        text=True,
    ).splitlines()

    violations: list[str] = []
    for name in names:
        path = ROOT / name
        if not path.is_file() or name == "tests/check_secrets.py":
            continue
        if any(name.endswith(ext) for ext in FORBIDDEN_EXTS):
            violations.append(f"{name}: forbidden binary/secret artifact extension")
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        for label, pat in SECRET_PATTERNS:
            if re.search(pat, text, re.I):
                violations.append(f"{name}: matched {label}")

        for match in IPV4_RE.findall(text):
            if not is_safe_ip(match):
                violations.append(f"{name}: non-documentation public IPv4 found")
                break

    if violations:
        raise SystemExit("Secret/PII scan FAILED:\n  - " + "\n  - ".join(violations))
    print(f"Secret/PII scan passed across {len(names)} publishable files.")


if __name__ == "__main__":
    main()
