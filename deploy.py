#!/usr/bin/env python3
"""Fresh Debian 13 installation. Existing servers use inspect_server.py instead."""
import argparse
from copy import deepcopy
import datetime
import gzip
import grp
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import time
import urllib.request
import yaml

from stack import ROOT, UNITS, artifacts, atomic, new_secrets, parse_reality_keys, render, validate_settings

STATE = Path('/etc/mihomo-onekey')
MANAGED = ['/etc/xray', '/etc/hysteria', '/etc/vpn-vless-mux', '/etc/vpn-subscription',
    '/etc/mihomo-onekey', '/usr/local/lib/vpn-subscription',
    '/etc/nginx/sites-available/vpn-subscription', '/etc/nginx/sites-enabled/vpn-subscription',
    '/etc/nginx/sites-enabled/default', '/etc/nftables-vpn.conf',
    '/etc/sysctl.d/99-vpn.conf', '/etc/sysctl.d/90-hysteria-udp.conf',
    '/usr/local/sbin/vpn-firewall', '/usr/local/sbin/vpn-egress-fq',
    '/usr/local/bin/xray', '/usr/local/bin/hysteria', '/usr/local/bin/sing-box',
    '/etc/letsencrypt/renewal-hooks/deploy/reload-vpn-nginx',
    *['/etc/systemd/system/' + n for n in [
        'xray.service', 'xray.service.d', 'hysteria2.service', 'vpn-vless-mux.service',
        'vpn-subscription.service', 'vpn-routing-refresh.service', 'vpn-routing-refresh.timer',
        'vpn-certbot.service', 'vpn-certbot.timer', 'vpn-firewall.service', 'vpn-egress-fq.service']]]


def run(args, timeout=120, check=True):
    result = subprocess.run([str(x) for x in args], capture_output=True, text=True, timeout=timeout)
    if check and result.returncode:
        log = Path('/var/log/mihomo-onekey-install.log')
        with log.open('a', encoding='utf-8') as output:
            output.write(json.dumps({'command': [str(x) for x in args], 'stdout': result.stdout,
                                     'stderr': result.stderr}, ensure_ascii=False) + '\n')
        log.chmod(0o600)
        raise RuntimeError('命令失败：' + str(args[0]) + '；详情保存在 root 私有日志 ' + str(log))
    return result


def json_file(path, value, mode=0o600):
    atomic(path, json.dumps(value, ensure_ascii=False, indent=2) + '\n', mode)


def preflight(settings, test):
    if os.geteuid() != 0:
        raise ValueError('安装需要 root')
    release = dict(line.split('=', 1) for line in Path('/etc/os-release').read_text().splitlines() if '=' in line)
    if release.get('ID', '').strip('"') != 'debian' or release.get('VERSION_ID', '').strip('"') != '13':
        raise ValueError('自动安装只支持 Debian 13')
    arch = run(['dpkg', '--print-architecture']).stdout.strip()
    if arch not in {'amd64', 'arm64'}:
        raise ValueError('仅支持 amd64 或 arm64')
    if not test and not Path('/run/systemd/system').exists():
        raise ValueError('需要使用 systemd 的完整 VPS')
    connection = os.environ.get('SSH_CONNECTION', '').split()
    if not test and len(connection) == 4 and int(connection[3]) != settings['ssh_port']:
        raise ValueError('配置的 SSH 端口与当前会话不同，禁止应用防火墙')
    if not test and settings.get('ipv6'):
        addresses = json.loads(run(['ip', '-j', '-6', 'address', 'show']).stdout)
        local = {str(ipaddress.ip_address(a['local'])) for item in addresses
                 for a in item.get('addr_info', []) if a.get('family') == 'inet6'}
        if str(ipaddress.ip_address(settings['ipv6'])) not in local:
            raise ValueError('提供的 IPv6 尚未配置在目标 VPS 的网卡上')
    if not (STATE / 'installed.json').exists():
        for path in ['/etc/xray/config.json', '/etc/hysteria/config.json', '/etc/vpn-subscription/base.yaml']:
            if Path(path).exists():
                raise ValueError('检测到已有 VPN。请使用接管流程，禁止全新安装覆盖：' + path)
        for port in [443, 8443, 18081, 19443]:
            with socket.socket() as sock:
                try:
                    sock.bind(('0.0.0.0', port))
                except OSError:
                    raise ValueError(f'端口 {port}/TCP 已占用，未修改现有服务') from None
        for path in Path('/etc/nginx/sites-enabled').glob('*'):
            if path.name != 'default':
                raise ValueError('服务器存在其他 Nginx 站点，禁止自动覆盖')
    return arch


def snapshot():
    directory = Path('/var/backups/mihomo-onekey')
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    folder = directory / stamp
    folder.mkdir(mode=0o700)
    present = [p for p in MANAGED if Path(p).exists() or Path(p).is_symlink()]
    with tarfile.open(folder / 'before.tar.gz', 'w:gz', dereference=False) as packed:
        for name in present:
            packed.add(name, arcname=name.lstrip('/'))
    json_file(folder / 'manifest.json', {'present': present, 'managed': MANAGED})
    return folder


def restore(folder):
    manifest = json.loads((folder / 'manifest.json').read_text())
    for name in sorted(manifest['managed'], key=len, reverse=True):
        p = Path(name)
        if p.is_symlink() or p.is_file():
            p.unlink()
        elif p.is_dir():
            shutil.rmtree(p)
    with tarfile.open(folder / 'before.tar.gz') as packed:
        # Archive is created locally from the explicit path allowlist above.
        packed.extractall('/', filter='fully_trusted')


def users():
    for name in ['xray', 'vpnsub']:
        try:
            pwd.getpwnam(name)
        except KeyError:
            run(['useradd', '--system', '--no-create-home', '--shell', '/usr/sbin/nologin', name])


def service_permissions():
    for directory, group in [('/etc/xray', 'xray'), ('/etc/hysteria', 'xray'),
                             ('/etc/vpn-vless-mux', 'vpnsub'), ('/etc/vpn-subscription', 'vpnsub')]:
        path = Path(directory)
        os.chown(path, 0, grp.getgrnam(group).gr_gid)
        path.chmod(0o750)
    for name, group in [('/etc/xray/config.json', 'xray'), ('/etc/hysteria/config.json', 'xray'),
        ('/etc/hysteria/server.crt', 'xray'), ('/etc/hysteria/server.key', 'xray'),
        ('/etc/vpn-vless-mux/config.json', 'vpnsub')]:
        os.chown(name, 0, grp.getgrnam(group).gr_gid)
        Path(name).chmod(0o640)


def certificate(settings, bootstrap_http, test):
    site = Path('/etc/nginx/sites-available/vpn-subscription')
    atomic(site, bootstrap_http, 0o644)
    Path('/etc/nginx/sites-enabled/default').unlink(missing_ok=True)
    linked = Path('/etc/nginx/sites-enabled/vpn-subscription')
    if not linked.exists():
        linked.symlink_to(site)
    Path('/var/www/vpn-acme').mkdir(parents=True, exist_ok=True)
    destination = Path('/etc/letsencrypt/live') / settings['ipv4']
    if test:
        destination.mkdir(parents=True, exist_ok=True)
        run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
            '-nodes', '-days', '2', '-subj', '/CN=vpn-test', '-addext',
            'subjectAltName=IP:' + settings['ipv4'], '-addext', 'basicConstraints=critical,CA:TRUE',
            '-keyout', destination / 'privkey.pem', '-out', destination / 'fullchain.pem'])
        shutil.copy2(destination / 'fullchain.pem', '/usr/local/share/ca-certificates/vpn-test.crt')
        run(['update-ca-certificates'])
    else:
        run(['nginx', '-t'])
        run(['systemctl', 'enable', '--now', 'nginx'])
        run(['systemctl', 'reload', 'nginx'])
        if not Path('/opt/vpn-certbot/bin/certbot').exists():
            run(['python3', '-m', 'venv', '/opt/vpn-certbot'])
        run(['/opt/vpn-certbot/bin/python', '-m', 'pip', 'install', '--disable-pip-version-check',
             '-r', ROOT / 'requirements-certbot.txt'], timeout=300)
        run(['/opt/vpn-certbot/bin/certbot', 'certonly', '--webroot', '-w', '/var/www/vpn-acme',
             '--ip-address', settings['ipv4'], '--preferred-profile', 'shortlived',
             '--cert-name', settings['ipv4'], '--email', settings['acme_email'],
             '--non-interactive', '--agree-tos', '--keep-until-expiring'], timeout=240)


def validate_binaries():
    run(['/usr/local/bin/xray', 'run', '-test', '-config', '/etc/xray/config.json'])
    run(['/usr/local/bin/sing-box', 'check', '-c', '/etc/vpn-vless-mux/config.json'])
    config = json.loads(Path('/etc/hysteria/config.json').read_text())
    config['listen'] = '127.0.0.1:0'
    candidate = STATE / 'hysteria-check.json'
    json_file(candidate, config)
    with (STATE / 'hysteria-check.log').open('w') as log:
        proc = subprocess.Popen(['/usr/local/bin/hysteria', 'server', '-c', str(candidate)],
                                stdout=log, stderr=subprocess.STDOUT)
        try:
            time.sleep(.6)
            if proc.poll() is not None:
                raise RuntimeError('Hysteria 配置启动检查失败')
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)
            candidate.unlink(missing_ok=True)
    run(['nginx', '-t'])
    for user, filename in [('xray', '/etc/hysteria/server.key'),
                            ('xray', '/etc/xray/config.json'), ('vpnsub', '/etc/vpn-vless-mux/config.json')]:
        run(['runuser', '-u', user, '--', 'test', '-r', filename])


def health():
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for attempt in range(60):
        try:
            with opener.open('http://127.0.0.1:18081/subscription', timeout=3) as response:
                profile = yaml.safe_load(response.read())
            if len(profile.get('rule-providers', {})) == 7:
                break
        except OSError:
            pass
        time.sleep(.2)
    else:
        raise RuntimeError('订阅服务健康检查失败')
    providers = {}
    for name in profile['rule-providers']:
        with opener.open('http://127.0.0.1:18081/subscription?rules=' + name, timeout=5) as response:
            body = response.read()
        providers[name] = len(body)
        if not body:
            raise RuntimeError('规则集为空：' + name)
    return {'rules': len(profile['rules']), 'providers': providers}


def install(settings, test=False):
    settings = validate_settings(settings, test)
    arch = preflight(settings, test)
    if (STATE / 'installed.json').exists():
        previous = json.loads((STATE / 'installed.json').read_text())
        if previous['settings'] != settings or previous['test_mode'] != test:
            raise ValueError('已有部署参数不同。请接管检查，禁止隐式更换 IP 或密钥')
        return {'ok': True, 'already_installed': True, 'health': health()}
    binaries = artifacts(arch, ROOT / '.cache' / arch)
    backup = snapshot()
    processes = []
    try:
        users()
        STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
        for name, source in binaries.items():
            shutil.copy2(source, '/usr/local/bin/' + name)
        credentials = new_secrets()
        key_output = run(['/usr/local/bin/xray', 'x25519']).stdout
        private, public = parse_reality_keys(key_output)
        credentials['reality_private_key'] = private
        credentials['reality_public_key'] = public
        Path('/etc/hysteria').mkdir(exist_ok=True)
        run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
            '-nodes', '-days', '3650', '-subj', '/CN=vpn.internal', '-addext',
            'subjectAltName=DNS:vpn.internal', '-keyout', '/etc/hysteria/server.key',
            '-out', '/etc/hysteria/server.crt'])
        rendered = render(settings, credentials, Path('/etc/hysteria/server.crt').read_text())
        for key, path in [('xray', '/etc/xray/config.json'), ('hysteria', '/etc/hysteria/config.json'),
                          ('mux', '/etc/vpn-vless-mux/config.json')]:
            json_file(path, rendered[key])
        json_file(STATE / 'secrets.json', credentials)
        for name in ['routing.py', 'clients.py', 'update_routing.py', 'server.py']:
            atomic('/usr/local/lib/vpn-subscription/' + name, (ROOT / 'routing' / name).read_text(encoding='utf-8'), 0o644)
        base = Path('/etc/vpn-subscription')
        atomic(base / 'base.yaml', yaml.safe_dump(rendered['profile'], allow_unicode=True, sort_keys=False), 0o644)
        json_file(base / 'reference-rules.json', json.loads(gzip.decompress(
            (ROOT / 'data/reference-rules.json.gz').read_bytes()).decode('utf-8')))
        json_file(base / 'routing-settings.json', {'subscription_url': rendered['subscription_url'],
            'community_project': 'MetaCubeX/meta-rules-dat', 'interval_seconds': 21600})
        service_permissions()
        certificate(settings, rendered['http_bootstrap'], test)
        atomic('/etc/nginx/sites-available/vpn-subscription', rendered['nginx'], 0o644)
        atomic('/etc/nftables-vpn.conf', rendered['firewall'], 0o644)
        for file in (ROOT / 'config').glob('*.service'):
            atomic('/etc/systemd/system/' + file.name, file.read_text(), 0o644)
        for file in (ROOT / 'config').glob('*.timer'):
            atomic('/etc/systemd/system/' + file.name, file.read_text(), 0o644)
        for name in ['vpn-firewall', 'vpn-egress-fq']:
            atomic('/usr/local/sbin/' + name, (ROOT / 'config' / name).read_text(), 0o755)
        atomic('/etc/systemd/system/xray.service.d/mux.conf',
               '[Unit]\nWants=vpn-vless-mux.service\nAfter=vpn-vless-mux.service\n', 0o644)
        atomic('/etc/letsencrypt/renewal-hooks/deploy/reload-vpn-nginx',
               '#!/bin/sh\nset -eu\n/usr/sbin/nginx -t\n/bin/systemctl reload nginx\n', 0o755)
        atomic('/etc/sysctl.d/99-vpn.conf',
               'net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\nnet.mptcp.enabled = 0\n', 0o644)
        atomic('/etc/sysctl.d/90-hysteria-udp.conf',
               'net.core.rmem_max = 16777216\nnet.core.wmem_max = 16777216\n', 0o644)
        command = ['python3', '/usr/local/lib/vpn-subscription/update_routing.py']
        cache = ROOT / '.cache/community'
        if cache.exists() and len(list(cache.glob('*.list'))) == 7:
            command += ['--sources', cache]
        run(command, timeout=180)
        validate_binaries()
        units = list(Path('/etc/systemd/system').glob('vpn-*.service')) + list(Path('/etc/systemd/system').glob('vpn-*.timer'))
        run(['systemd-analyze', 'verify', *units], check=not test)
        if test:
            commands = [['/usr/local/bin/sing-box', 'run', '-c', '/etc/vpn-vless-mux/config.json'],
                ['/usr/local/bin/xray', 'run', '-config', '/etc/xray/config.json'],
                ['/usr/local/bin/hysteria', 'server', '-c', '/etc/hysteria/config.json'],
                ['python3', '/usr/local/lib/vpn-subscription/server.py'], ['nginx', '-g', 'daemon off;']]
            for index, cmd in enumerate(commands):
                log = (STATE / f'test-service-{index}.log').open('w')
                processes.append(subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log,
                                                  stderr=subprocess.STDOUT, start_new_session=True))
                log.close()
        else:
            run(['systemctl', 'daemon-reload'])
            run(['sysctl', '-p', '/etc/sysctl.d/99-vpn.conf'], check=False)
            run(['sysctl', '-p', '/etc/sysctl.d/90-hysteria-udp.conf'], check=False)
            run(['systemctl', 'enable', '--now', 'vpn-egress-fq'], check=False)
            for unit in UNITS:
                run(['systemctl', 'enable', '--now', unit])
            run(['systemctl', 'reload', 'nginx'])
            run(['systemctl', 'enable', '--now', 'vpn-firewall'])
            run(['systemctl', 'enable', '--now', 'vpn-certbot.timer', 'vpn-routing-refresh.timer'])
            for unit in UNITS + ['vpn-firewall']:
                run(['systemctl', 'is-active', '--quiet', unit])
        result = health()
        json_file(STATE / 'installed.json', {'settings': settings, 'test_mode': test,
            'installed_at': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'backup': str(backup)})
        out = Path('/root/vpn-output')
        out.mkdir(mode=0o700, exist_ok=True)
        atomic(out / 'subscription-url.txt', rendered['subscription_url'] + '\n')
        shutil.copy2('/etc/vpn-subscription/base.yaml', out / 'Mihomo.yaml')
        (out / 'Mihomo.yaml').chmod(0o600)
        return {'ok': True, 'already_installed': False, 'health': result,
                'output_directory': str(out), 'backup_directory': str(backup)}
    except Exception:
        for proc in processes:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)
        if not test:
            for unit in UNITS[:-1] + ['vpn-firewall', 'vpn-egress-fq', 'vpn-certbot.timer', 'vpn-routing-refresh.timer']:
                run(['systemctl', 'disable', '--now', unit], check=False)
            run(['nft', 'delete', 'table', 'inet', 'vpn_guard'], check=False)
        restore(backup)
        if not test:
            run(['systemctl', 'daemon-reload'], check=False)
            run(['systemctl', 'reload', 'nginx'], check=False)
        raise


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=['plan', 'install', 'check'])
    parser.add_argument('--config', type=Path)
    parser.add_argument('--test-mode', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.command == 'check':
        print(json.dumps(health(), ensure_ascii=False))
        return
    if args.config is None:
        parser.error('plan/install 需要 --config settings.local.json')
    settings = validate_settings(json.loads(args.config.read_text(encoding='utf-8')), args.test_mode)
    if args.command == 'plan':
        print(json.dumps({'settings': settings, 'versions': json.loads((ROOT / 'versions.lock.json').read_text()),
            'ports': {'ssh': settings['ssh_port'], 'http_acme': 80, 'vless_tcp': 443,
                      'hy2_udp': 8443, 'hy2_udp_alias': 443, 'https_subscription_tcp': 8443},
            'rule_update_hours': 6}, ensure_ascii=False, indent=2))
    else:
        print(json.dumps(install(settings, args.test_mode), ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
