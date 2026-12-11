"""Pure rendering helpers for OS baseline configs, Xray QUIC params, and Mihomo subscriptions."""

from __future__ import annotations

from typing import Any

# Xray 26.x+ requires full names (initConnectionReceiveWindow / maxConnectionReceiveWindow).
QUIC_LEGACY_KEY_MAP = {
    "initConnReceiveWindow": "initConnectionReceiveWindow",
    "maxConnReceiveWindow": "maxConnectionReceiveWindow",
}


def normalize_quic_params(quic_params: dict[str, Any]) -> dict[str, Any]:
    """Normalize legacy shortened QUIC receive window keys to Xray 26.x canonical names."""
    out: dict[str, Any] = {}
    for key, val in quic_params.items():
        canonical = QUIC_LEGACY_KEY_MAP.get(key, key)
        if canonical not in out or key == canonical:
            out[canonical] = val
    return out


def render_nftables(cfg: dict[str, Any]) -> str:
    """Render /etc/nftables-vpn.conf; omits panel port when web_listen is loopback."""
    ssh_port = int(cfg.get("ssh", {}).get("port", 22))
    panel = cfg.get("panel", {})
    web_listen = str(panel.get("web_listen", "127.0.0.1")).strip()
    web_port = int(panel.get("web_port", 49258))
    sub_port = int(panel.get("sub_port", 49925))

    protocols = cfg.get("protocols", {})
    tcp_ports = [ssh_port]
    if protocols.get("vless_reality", {}).get("enabled", True):
        tcp_ports.append(int(protocols["vless_reality"].get("port", 443)))
    if sub_port > 0:
        tcp_ports.append(sub_port)
    if web_listen not in ("127.0.0.1", "::1", "localhost") and web_port > 0:
        tcp_ports.append(web_port)

    udp_ports: list[int] = []
    if protocols.get("hysteria2", {}).get("enabled", True):
        udp_ports.append(int(protocols["hysteria2"].get("port", 8443)))
        for extra_p in protocols["hysteria2"].get("extra_udp_ports", []):
            udp_ports.append(int(extra_p))

    tcp_list = ", ".join(str(p) for p in sorted(set(tcp_ports)))
    lines = [
        "table inet vpn_guard {",
        "    chain input {",
        "        type filter hook input priority 0; policy drop;",
        '        iifname "lo" accept',
        "        ct state invalid drop",
        "        ct state established,related accept",
        "        meta l4proto { icmp, ipv6-icmp } accept",
        f"        tcp dport {{ {tcp_list} }} accept",
    ]
    if udp_ports:
        udp_list = ", ".join(str(p) for p in sorted(set(udp_ports)))
        lines.append(f"        udp dport {{ {udp_list} }} accept")
    lines.extend(["    }", "}", ""])
    return "\n".join(lines)


def render_sysctl(cfg: dict[str, Any]) -> str:
    """Render unified /etc/sysctl.d/99-vpn.conf."""
    conntrack = int(cfg.get("os_baseline", {}).get("nf_conntrack_max", 65536))
    return "\n".join(
        [
            "# Unified VPN kernel network tuning (BBR + FQ + UDP/TCP buffers + conntrack)",
            "net.core.default_qdisc = fq",
            "net.ipv4.tcp_congestion_control = bbr",
            "net.core.rmem_max = 16777216",
            "net.core.wmem_max = 16777216",
            "net.ipv4.tcp_rmem = 4096 131072 16777216",
            "net.ipv4.tcp_wmem = 4096 65536 16777216",
            "net.ipv4.tcp_mtu_probing = 1",
            "net.ipv4.tcp_slow_start_after_idle = 0",
            "net.ipv4.tcp_notsent_lowat = 131072",
            "net.ipv4.tcp_fastopen = 3",
            "net.core.netdev_max_backlog = 4096",
            "net.mptcp.enabled = 0",
            f"net.netfilter.nf_conntrack_max = {conntrack}",
            "",
        ]
    )


def render_journald(cfg: dict[str, Any]) -> str:
    """Render single authoritative /etc/systemd/journald.conf.d/99-size-limit.conf."""
    osb = cfg.get("os_baseline", {})
    max_use = osb.get("journald_max_use", "80M")
    keep_free = osb.get("journald_keep_free", "500M")
    retention = osb.get("journald_max_retention", "14day")
    return "\n".join(
        [
            "[Journal]",
            f"SystemMaxUse={max_use}",
            f"SystemKeepFree={keep_free}",
            f"MaxRetentionSec={retention}",
            "",
        ]
    )


def render_fail2ban_sshd(cfg: dict[str, Any]) -> str:
    """Render single authoritative /etc/fail2ban/jail.d/99-vpn-sshd.local."""
    ssh_port = int(cfg.get("ssh", {}).get("port", 22))
    osb = cfg.get("os_baseline", {})
    maxretry = int(osb.get("fail2ban_maxretry", 3))
    findtime = str(osb.get("fail2ban_findtime", "1h"))
    bantime = str(osb.get("fail2ban_bantime", "24h"))
    ignoreip = osb.get("fail2ban_ignoreip", ["127.0.0.1/8", "::1"])
    ignore_str = " ".join(str(x) for x in ignoreip)
    return "\n".join(
        [
            "[sshd]",
            "enabled = true",
            "backend = systemd",
            "journalmatch = _SYSTEMD_UNIT=ssh.service",
            f"port = {ssh_port}",
            f"maxretry = {maxretry}",
            f"findtime = {findtime}",
            f"bantime = {bantime}",
            f"ignoreip = {ignore_str}",
            'banaction = nftables-multiport[blocktype="ct state new drop"]',
            "",
        ]
    )


def _yaml_scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    text = str(value)
    if text == "" or any(ch in text for ch in (":", "#", "{", "}", "[", "]", ",", '"', "'", "\n")):
        escaped = text.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return text


def _render_proxy_block(proxy: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    first = True
    for k, v in proxy.items():
        prefix = "  - " if first else "    "
        first = False
        if isinstance(v, dict):
            lines.append(f"{prefix}{k}:")
            for sk, sv in v.items():
                lines.append(f"      {sk}: {_yaml_scalar(sv)}")
        elif isinstance(v, list):
            lines.append(f"{prefix}{k}:")
            for item in v:
                lines.append(f"      - {_yaml_scalar(item)}")
        else:
            lines.append(f"{prefix}{k}: {_yaml_scalar(v)}")
    return lines


def build_mihomo_config(inventory: dict[str, Any], base_yaml: str) -> str:
    """Build an aggregated multi-node Mihomo/Clash YAML independent of panel software."""
    proxies: list[dict[str, Any]] = []
    main_selector_members: list[str] = []
    fallback_groups: list[tuple[str, str]] = []
    seen_fallback: set[str] = set()
    direct_domains: list[str] = []
    direct_v4: list[str] = []
    direct_v6: list[str] = []

    for extra_ip in inventory.get("direct_extra_ips", []):
        if ":" in extra_ip:
            direct_v6.append(extra_ip)
        else:
            direct_v4.append(extra_ip)

    for node in inventory.get("nodes", []):
        node_name = str(node["name"]).strip()
        ipv4 = str(node.get("ipv4", "")).strip()
        ipv6 = str(node.get("ipv6", "")).strip()
        domain = str(node.get("domain", "")).strip()
        ipv6_domain = str(node.get("ipv6_domain", "")).strip()

        if domain:
            direct_domains.append(domain)
        if ipv4:
            direct_v4.append(f"{ipv4}/32" if "/" not in ipv4 else ipv4)
        if ipv6:
            direct_v6.append(f"{ipv6}/128" if "/" not in ipv6 else ipv6)

        vless = node.get("vless", {})
        if vless.get("enabled"):
            def _make_vless(pname: str, server: str, port: int) -> dict[str, Any]:
                return {
                    "name": pname,
                    "type": "vless",
                    "server": server,
                    "port": int(port),
                    "uuid": vless["uuid"],
                    "network": "tcp",
                    "tls": True,
                    "udp": True,
                    "flow": vless.get("flow", "xtls-rprx-vision"),
                    "servername": vless.get("servername", "www.cloudflare.com"),
                    "client-fingerprint": vless.get("fingerprint", "chrome"),
                    "reality-opts": {
                        "public-key": vless["public_key"],
                        "short-id": vless["short_id"],
                        "support-x25519mlkem768": bool(vless.get("support_x25519mlkem768", True)),
                    },
                }

            if ipv4:
                n = f"{node_name}-VLESS-IPv4"
                proxies.append(_make_vless(n, ipv4, vless.get("port", 443)))
                main_selector_members.append(n)
            if ipv6_domain or ipv6:
                n = f"{node_name}-VLESS-IPv6"
                proxies.append(_make_vless(n, ipv6_domain or ipv6, vless.get("port", 443)))
                main_selector_members.append(n)

        hy2 = node.get("hysteria2", {})
        if hy2.get("enabled"):
            sni = hy2.get("sni") or domain

            def _make_hy2(pname: str, server: str, port: int) -> dict[str, Any]:
                # Deliberately omit up/down so Mihomo uses BBR matching Xray native Hysteria2.
                return {
                    "name": pname,
                    "type": "hysteria2",
                    "server": server,
                    "port": int(port),
                    "password": hy2["password"],
                    "sni": sni,
                    "alpn": ["h3"],
                    "udp": True,
                }

            if ipv4:
                n = f"{node_name}-HY2-IPv4"
                proxies.append(_make_hy2(n, ipv4, hy2.get("port", 8443)))
                main_selector_members.append(n)
            if ipv6_domain or ipv6:
                n = f"{node_name}-HY2-IPv6"
                proxies.append(_make_hy2(n, ipv6_domain or ipv6, hy2.get("port", 8443)))
                main_selector_members.append(n)

        for relay in node.get("relays", []):
            prefix = str(relay.get("group_prefix", f"{node_name}-RELAY")).strip()
            label = str(relay["label"]).strip()
            addr = str(relay["address"]).strip()
            if addr and f"{addr}/32" not in direct_v4 and ":" not in addr:
                direct_v4.append(f"{addr}/32")

            if vless.get("enabled") and relay.get("vless_port"):
                rname = f"{prefix}-V-{label}"
                proxies.append(_make_vless(rname, addr, relay["vless_port"]))
                gname = f"{prefix}-VLESS"
                if gname not in seen_fallback:
                    seen_fallback.add(gname)
                    fallback_groups.append((gname, f"{prefix}-V-"))
                    main_selector_members.append(gname)

            if hy2.get("enabled") and relay.get("hy2_port"):
                rname = f"{prefix}-H-{label}"
                proxies.append(_make_hy2(rname, addr, relay["hy2_port"]))
                gname = f"{prefix}-HY2"
                if gname not in seen_fallback:
                    seen_fallback.add(gname)
                    fallback_groups.append((gname, f"{prefix}-H-"))
                    main_selector_members.append(gname)

    out_lines = [base_yaml.rstrip()]
    # Append per-node domains to nameserver-policy for direct CN DNS resolution
    for dom in dict.fromkeys(direct_domains):
        out_lines.extend(
            [
                f'    "{dom}":',
                "      - https://223.5.5.5/dns-query",
                "      - https://1.12.12.12/dns-query",
                f'    "+.{dom}":',
                "      - https://223.5.5.5/dns-query",
                "      - https://1.12.12.12/dns-query",
            ]
        )

    out_lines.append("")
    out_lines.append("proxies:")
    for proxy in proxies:
        out_lines.extend(_render_proxy_block(proxy))

    out_lines.extend(
        [
            "",
            "proxy-groups:",
            "  - name: 节点",
            "    type: select",
            "    proxies:",
        ]
    )
    for member in main_selector_members:
        out_lines.append(f"      - {_yaml_scalar(member)}")

    for gname, flt in fallback_groups:
        out_lines.extend(
            [
                "",
                f"  - name: {_yaml_scalar(gname)}",
                "    type: fallback",
                "    hidden: true",
                "    include-all: true",
                f'    filter: "{flt}"',
                "    url: https://1.1.1.1/cdn-cgi/trace",
                "    interval: 120",
                "    timeout: 4000",
                "    lazy: true",
                "    max-failed-times: 1",
                '    expected-status: "200-399"',
            ]
        )

    out_lines.extend(["", "rules:"])
    for dom in dict.fromkeys(direct_domains):
        out_lines.append(f"  - DOMAIN,{dom},DIRECT")
        out_lines.append(f"  - DOMAIN-SUFFIX,{dom},DIRECT")
    for ip4 in dict.fromkeys(direct_v4):
        out_lines.append(f"  - IP-CIDR,{ip4},DIRECT,no-resolve")
    for ip6 in dict.fromkeys(direct_v6):
        out_lines.append(f"  - IP-CIDR6,{ip6},DIRECT,no-resolve")

    out_lines.extend(
        [
            "  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
            "  - GEOSITE,private,DIRECT",
            "  - GEOIP,private,DIRECT,no-resolve",
            "  - DOMAIN-SUFFIX,bilibili.com,DIRECT",
            "  - DOMAIN-SUFFIX,biliapi.com,DIRECT",
            "  - DOMAIN-SUFFIX,biliapi.net,DIRECT",
            "  - DOMAIN-SUFFIX,bilivideo.com,DIRECT",
            "  - DOMAIN-SUFFIX,bilivideo.cn,DIRECT",
            "  - DOMAIN-SUFFIX,iqiyi.com,DIRECT",
            "  - DOMAIN-SUFFIX,steamcontent.com,DIRECT",
            "  - DOMAIN-SUFFIX,updates.cdn-apple.com,DIRECT",
            "  - DOMAIN-SUFFIX,appldnld.apple.com,DIRECT",
            "  - DOMAIN-SUFFIX,swcdn.apple.com,DIRECT",
            "  - GEOSITE,cn,DIRECT",
            "  - GEOIP,CN,DIRECT,no-resolve",
            "  - MATCH,节点",
            "",
        ]
    )
    return "\n".join(out_lines)
