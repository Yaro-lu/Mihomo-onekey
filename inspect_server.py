#!/usr/bin/env python3
"""Read-only deployment inspection; optional explicit private backup."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile

UNITS = ['xray', 'hysteria2', 'vpn-vless-mux', 'nginx', 'vpn-subscription',
         'vpn-firewall', 'vpn-certbot.timer', 'vpn-routing-refresh.timer']


def command(args):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=15)
        return {'exit': p.returncode, 'stdout': p.stdout.strip(), 'stderr': p.stderr.strip()}
    except (OSError, subprocess.TimeoutExpired) as error:
        return {'error': type(error).__name__}


def inspect():
    result = {'checked_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'hostname': command(['hostname'])['stdout'],
        'os_release': Path('/etc/os-release').read_text(),
        'services': command(['systemctl', 'show', *UNITS,
            '--property=Id,ActiveState,UnitFileState,ExecMainStatus']),
        'timers': command(['systemctl', 'list-timers', '--all', '--no-pager']),
        'listeners': command(['ss', '-lntu']),
        'host_key': command(['ssh-keygen', '-l', '-f', '/etc/ssh/ssh_host_ed25519_key.pub', '-E', 'sha256'])}
    for name, args in {'xray': ['/usr/local/bin/xray', 'version'],
                       'hysteria': ['/usr/local/bin/hysteria', 'version'],
                       'sing-box': ['/usr/local/bin/sing-box', 'version']}.items():
        result[name] = command(args)
    path = Path('/etc/vpn-subscription/base.yaml')
    if path.exists():
        import yaml
        raw = path.read_bytes()
        profile = yaml.safe_load(raw)
        result['subscription'] = {'sha256': hashlib.sha256(raw).hexdigest(),
            'mode': profile.get('mode'), 'rules': len(profile.get('rules', [])),
            'rule_providers': {n: {'interval': p.get('interval'), 'behavior': p.get('behavior')}
                for n, p in profile.get('rule-providers', {}).items()},
            'direct_node_count': len(profile.get('proxies', [])),
            'relay_candidates': {n: len(p.get('payload', []))
                for n, p in profile.get('proxy-providers', {}).items()},
            'visible_choices': next((g.get('proxies') for g in profile.get('proxy-groups', [])
                                     if g.get('name') == '节点'), None)}
    h = Path('/etc/hysteria/config.json')
    if h.exists():
        profile = json.loads(h.read_text())
        result['hysteria_settings'] = {k: profile.get(k) for k in [
            'listen', 'bandwidth', 'ignoreClientBandwidth', 'congestion', 'quic']}
    status = Path('/etc/vpn-subscription/routing-status.json')
    if status.exists():
        result['last_rule_refresh'] = json.loads(status.read_text(encoding='utf-8'))
    return result


def backup(output):
    if os.geteuid() != 0:
        raise ValueError('备份需要 root 读取证书和密钥')
    paths = ['/etc/xray', '/etc/hysteria', '/etc/vpn-vless-mux', '/etc/vpn-subscription',
        '/etc/mihomo-onekey', '/etc/letsencrypt', '/etc/nginx/sites-available/vpn-subscription',
        '/usr/local/lib/vpn-subscription', '/etc/nftables-vpn.conf',
        '/etc/sysctl.d/99-vpn.conf', '/etc/sysctl.d/90-hysteria-udp.conf',
        '/usr/local/sbin/vpn-firewall', '/usr/local/sbin/vpn-egress-fq']
    paths += [str(p) for p in Path('/etc/systemd/system').glob('vpn-*')]
    paths += [str(p) for p in Path('/etc/systemd/system').glob('xray*')]
    paths += [str(p) for p in Path('/etc/systemd/system').glob('hysteria*')]
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, 'wb') as stream, tarfile.open(fileobj=stream, mode='w:gz', dereference=False) as packed:
        for name in sorted(set(paths)):
            path = Path(name)
            if path.exists() or path.is_symlink():
                packed.add(path, arcname=name.lstrip('/'))
    return {'backup_file': str(output), 'bytes': output.stat().st_size,
            'contains_private_credentials': True}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--backup', type=Path)
    args = parser.parse_args()
    result = backup(args.backup) if args.backup else inspect()
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
