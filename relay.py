#!/usr/bin/env python3
"""Attach verified AKCDN forwarding records to an existing server subscription."""
import argparse
from copy import deepcopy
import datetime
import ipaddress
import json
import os
from pathlib import Path
import shutil
from urllib.parse import urlsplit
import yaml
from stack import atomic


def build(profile, manifest, target):
    if manifest['target_ipv4'] != target:
        raise ValueError('转发清单目标与当前 VPN 服务器不一致')
    result = deepcopy(profile)
    originals = [p for p in profile['proxies'] if p.get('server') == target]
    templates = {p['type']: p for p in originals}
    if set(templates) != {'hysteria2', 'vless'}:
        raise ValueError('当前订阅缺少 IPv4 HY2/VLESS 原始节点')
    label = manifest.get('group_label', '中转-IPv4')
    groups = {'udp': 'HY2-' + label, 'tcp': 'VLESS-' + label}
    providers = {'udp': 'HY2入口集合', 'tcp': 'VLESS入口集合'}
    payload = {'udp': [], 'tcp': []}
    occupied = set()
    controls = []
    for row in manifest['rules']:
        if row['target_ipv4'] != target or row['protocol'] not in {'udp', 'tcp'}:
            raise ValueError('转发记录目标或协议不正确')
        transport = row['protocol']
        expected = 8443 if transport == 'udp' else 443
        if int(row['target_port']) != expected:
            raise ValueError('原生 UDP HY2 必须转发到 8443，TCP VLESS 必须转发到 443')
        port = int(row['listen_port'])
        if not 1 <= port <= 65535:
            raise ValueError('入口端口无效')
        key = transport, row['label']
        if key in occupied:
            raise ValueError('同一客户端存在重复协议记录')
        occupied.add(key)
        source = ipaddress.ip_network(row['source_ipv4'], strict=False)
        if source.version != 4 or source.prefixlen != 32:
            raise ValueError('转发白名单必须是单个 IPv4 /32')
        node = deepcopy(templates['hysteria2' if transport == 'udp' else 'vless'])
        node.update(name=('备用-HY2-' if transport == 'udp' else '备用-VLESS-') + row['label'],
                    server=row['entry_host'], port=port)
        if transport == 'tcp':
            node['smux'] = {'enabled': True, 'protocol': 'h2mux', 'max-connections': 1,
                            'min-streams': 1, 'padding': False}
        payload[transport].append(node)
        entry = row['entry_host']
        try:
            ip = ipaddress.ip_address(entry)
            control = f"{'IP-CIDR6' if ip.version == 6 else 'IP-CIDR'},{ip}/{128 if ip.version == 6 else 32},DIRECT,no-resolve"
        except ValueError:
            control = 'DOMAIN,' + entry + ',DIRECT'
        if control not in controls:
            controls.append(control)
    if not all(payload.values()):
        raise ValueError('至少需要一条 UDP 和一条 TCP 转发')
    compatible = deepcopy(templates['hysteria2'])
    compatible.update(name='备用-HY2-TCP兼容', server=target, port=8443, **{'dialer-proxy': groups['tcp']})
    payload['udp'].insert(1, compatible)
    health = {'enable': True, 'url': 'https://1.1.1.1/cdn-cgi/trace', 'interval': 30,
              'timeout': 5000, 'lazy': False, 'expected-status': '200-399'}
    result.setdefault('proxy-providers', {})
    for transport in ['udp', 'tcp']:
        result['proxy-providers'][providers[transport]] = {
            'type': 'inline', 'payload': payload[transport], 'health-check': dict(health)}
    managed_names = set(groups.values())
    selectors = result['proxy-groups']
    root = next(g for g in selectors if g['name'] == '节点')
    root['proxies'] = [n for n in root['proxies'] if n not in managed_names] + list(groups.values())
    selectors[:] = [g for g in selectors if g['name'] not in managed_names]
    for transport in ['udp', 'tcp']:
        selectors.append({'name': groups[transport], 'type': 'fallback', 'hidden': True,
            'use': [providers[transport]], 'url': health['url'],
            'interval': 15 if transport == 'tcp' else 30, 'timeout': 5000,
            'lazy': False, 'max-failed-times': 1, 'expected-status': '200-399'})
    result['rules'] = controls + [r for r in result['rules'] if r not in controls]
    if 'x-routing-original-control' in result:
        result['x-routing-original-control'] = controls + [r for r in result['x-routing-original-control'] if r not in controls]
    return result


def apply(manifest, root=Path('/etc/vpn-subscription')):
    settings = json.loads((root / 'routing-settings.json').read_text(encoding='utf-8'))
    target = urlsplit(settings['subscription_url']).hostname
    path = root / 'base.yaml'
    profile = yaml.safe_load(path.read_text(encoding='utf-8'))
    result = build(profile, manifest, target)
    folder = Path('/var/backups/mihomo-onekey') / datetime.datetime.now(datetime.timezone.utc).strftime('relay-%Y%m%dT%H%M%S%fZ')
    folder.mkdir(parents=True, mode=0o700)
    shutil.copy2(path, folder / 'base.yaml')
    atomic(path.resolve(), yaml.safe_dump(result, allow_unicode=True, sort_keys=False), 0o644)
    # Existing backend reads base.yaml on every request; no VPN service restart is needed.
    return {'ok': True, 'backup': str(folder), 'visible_choices': next(
        g['proxies'] for g in result['proxy-groups'] if g['name'] == '节点')}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--manifest', type=Path, required=True)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit('订阅发布需要 root')
    print(json.dumps(apply(json.loads(args.manifest.read_text(encoding='utf-8'))), ensure_ascii=False))
