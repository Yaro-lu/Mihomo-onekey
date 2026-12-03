"""Reproducible rendering and verified binary acquisition for the VPN stack."""
from copy import deepcopy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import tarfile
import urllib.request
import uuid
import zipfile

ROOT = Path(__file__).resolve().parent
UNITS = ['vpn-vless-mux', 'xray', 'hysteria2', 'vpn-subscription', 'nginx']


def validate_settings(settings, test=False):
    result = deepcopy(settings)
    v4 = ipaddress.ip_address(result['ipv4'])
    if v4.version != 4 or (not test and not v4.is_global):
        raise ValueError('ipv4 必须是新 VPS 的公网 IPv4')
    if result.get('ipv6'):
        v6 = ipaddress.ip_address(result['ipv6'])
        if v6.version != 6 or (not test and not v6.is_global):
            raise ValueError('ipv6 必须是新 VPS 的公网 IPv6，或设为 null')
    port = int(result.get('ssh_port', 22))
    if not 1 <= port <= 65535 or port in {80, 443, 8443, 19443, 18081}:
        raise ValueError('SSH 端口无效或与 VPN 端口冲突')
    result['ssh_port'] = port
    sni = result.setdefault('reality_server_name', 'www.cloudflare.com')
    if not re.fullmatch(r'[A-Za-z0-9.-]+', sni) or '..' in sni:
        raise ValueError('REALITY SNI 必须是有效域名')
    if not test and not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', result.get('acme_email', '')):
        raise ValueError('需要 acme_email，用于自动申请订阅 HTTPS 证书')
    return result


def new_secrets():
    return {'vless_uuid': str(uuid.uuid4()), 'mux_uuid': str(uuid.uuid4()),
            'hy2_password': secrets.token_urlsafe(32), 'short_id': secrets.token_hex(8),
            'subscription_token': secrets.token_hex(24)}


def parse_reality_keys(text):
    values = dict(re.findall(r'(?m)^([^:\n]+):\s*(\S+)', text))
    private = values.get('PrivateKey')
    public = values.get('PublicKey') or values.get('Password (PublicKey)') or values.get('Password')
    if not private or not public:
        raise ValueError('无法解析 REALITY 密钥输出，未发布任何配置')
    return private, public


def atomic(path, text, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name('.' + path.name + '.new')
    with temporary.open('w', encoding='utf-8') as output:
        output.write(text)
        output.flush()
        os.fsync(output.fileno())
    temporary.chmod(mode)
    os.replace(temporary, path)


def artifacts(arch, directory):
    lock = json.loads((ROOT / 'versions.lock.json').read_text())
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    result = {}
    for name, package in lock.items():
        info = package['artifacts'][arch]
        archive = directory / (name + '-' + Path(info['url']).name)
        def valid():
            return archive.exists() and hashlib.sha256(archive.read_bytes()).hexdigest() == info['sha256']
        if not valid():
            candidate = archive.with_suffix(archive.suffix + '.part')
            try:
                request = urllib.request.Request(info['url'], headers={'User-Agent': 'Mihomo-onekey'})
                with opener.open(request, timeout=90) as source, candidate.open('wb') as output:
                    while block := source.read(1024 * 1024):
                        output.write(block)
                if hashlib.sha256(candidate.read_bytes()).hexdigest() != info['sha256']:
                    raise ValueError('下载文件 SHA256 不匹配：' + name)
                candidate.replace(archive)
            finally:
                candidate.unlink(missing_ok=True)
        target = directory / name
        if name == 'xray':
            with zipfile.ZipFile(archive) as zipped:
                target.write_bytes(zipped.read('xray'))
        elif name == 'sing-box':
            with tarfile.open(archive) as packed:
                matches = [m for m in packed.getmembers() if m.isfile() and Path(m.name).name == 'sing-box']
                if len(matches) != 1:
                    raise ValueError('sing-box 发布包内容不符合预期')
                with packed.extractfile(matches[0]) as source:
                    target.write_bytes(source.read())
        else:
            target.write_bytes(archive.read_bytes())
        target.chmod(0o755)
        result[name] = target
    return result


def render(settings, credentials, certificate_pem):
    s, c = settings, credentials
    sni = s['reality_server_name']
    xray = {'log': {'loglevel': 'warning'}, 'inbounds': [{
        'listen': '::' if s.get('ipv6') else '0.0.0.0', 'port': 443, 'protocol': 'vless',
        'settings': {'clients': [{'id': c['vless_uuid'], 'flow': 'xtls-rprx-vision'}], 'decryption': 'none'},
        'streamSettings': {'network': 'raw', 'security': 'reality', 'realitySettings': {
            'show': False, 'target': sni + ':443', 'xver': 0, 'serverNames': [sni],
            'privateKey': c['reality_private_key'], 'shortIds': [c['short_id']]}}}],
        'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}, {'tag': 'sing-mux-local',
            'protocol': 'vless', 'settings': {'vnext': [{'address': '127.0.0.1', 'port': 19443,
                'users': [{'id': c['mux_uuid'], 'encryption': 'none'}]}]},
            'streamSettings': {'network': 'raw', 'security': 'none'}}],
        'routing': {'rules': [{'type': 'field', 'domain': ['full:sp.mux.sing-box.arpa'],
                               'outboundTag': 'sing-mux-local'}]}}
    hy2 = {'listen': ':8443', 'tls': {'cert': '/etc/hysteria/server.crt', 'key': '/etc/hysteria/server.key'},
        'auth': {'type': 'password', 'password': c['hy2_password']},
        'quic': {'initStreamReceiveWindow': 8388608, 'maxStreamReceiveWindow': 16777216,
                 'initConnReceiveWindow': 20971520, 'maxConnReceiveWindow': 33554432,
                 'disablePathMTUDiscovery': True},
        'outbounds': [{'name': 'direct', 'type': 'direct', 'direct': {'mode': 'auto'}}],
        'ignoreClientBandwidth': True, 'congestion': {'type': 'bbr'}}
    mux = {'log': {'level': 'warn', 'timestamp': True},
        'dns': {'servers': [{'type': 'local', 'tag': 'system'}]},
        'route': {'final': 'direct', 'default_domain_resolver': {'server': 'system', 'strategy': 'ipv4_only'}},
        'inbounds': [{'type': 'vless', 'tag': 'mux-local', 'listen': '127.0.0.1', 'listen_port': 19443,
            'users': [{'uuid': c['mux_uuid'], 'name': 'mux'}], 'multiplex': {'enabled': True, 'padding': False},
            'tcp_keep_alive': '15s', 'tcp_keep_alive_interval': '15s'}],
        'outbounds': [{'type': 'direct', 'tag': 'direct'}]}
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate_pem)).hexdigest()
    nodes = []
    for kind, address in [('IPv4', s['ipv4']), ('IPv6', s.get('ipv6'))]:
        if not address:
            continue
        nodes.extend([{'name': 'HY2-直连-' + kind, 'type': 'hysteria2', 'server': address,
            'port': 8443, 'password': c['hy2_password'], 'sni': 'vpn.internal',
            'skip-cert-verify': False, 'fingerprint': fingerprint},
            {'name': 'VLESS-直连-' + kind, 'type': 'vless', 'server': address, 'port': 443,
             'uuid': c['vless_uuid'], 'network': 'tcp', 'tls': True, 'udp': True,
             'flow': 'xtls-rprx-vision', 'servername': sni, 'client-fingerprint': 'chrome',
             'reality-opts': {'public-key': c['reality_public_key'], 'short-id': c['short_id']}}])
    # Keep the existing presentation: HY2 IPv4/IPv6 followed by VLESS IPv4/IPv6.
    nodes.sort(key=lambda n: (n['type'] != 'hysteria2', ':' in n['server']))
    rules = [f"IP-CIDR,{s['ipv4']}/32,DIRECT,no-resolve"]
    if s.get('ipv6'):
        rules.append(f"IP-CIDR6,{s['ipv6']}/128,DIRECT,no-resolve")
    rules += ['DOMAIN-SUFFIX,local,DIRECT', 'DOMAIN-SUFFIX,lan,DIRECT',
              'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve', 'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
              'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve', 'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve',
              'IP-CIDR,169.254.0.0/16,DIRECT,no-resolve', 'IP-CIDR6,::1/128,DIRECT,no-resolve',
              'IP-CIDR6,fc00::/7,DIRECT,no-resolve', 'IP-CIDR6,fe80::/10,DIRECT,no-resolve', 'MATCH,节点']
    local_dns = ['https://dns.alidns.com/dns-query', 'https://doh.pub/dns-query']
    profile = {'mixed-port': 7890, 'allow-lan': False, 'mode': 'rule', 'ipv6': bool(s.get('ipv6')),
        'log-level': 'warning', 'dns': {'enable': True, 'enhanced-mode': 'fake-ip',
            'fake-ip-range': '198.18.0.1/16', 'default-nameserver': ['223.5.5.5', '119.29.29.29'],
            'nameserver': ['https://1.1.1.1/dns-query#节点', 'https://8.8.8.8/dns-query#节点'],
            'proxy-server-nameserver': local_dns, 'direct-nameserver': local_dns,
            'nameserver-policy': {'+.cn': local_dns, '+.local': ['223.5.5.5'], '+.lan': ['223.5.5.5']}},
        'proxies': nodes, 'proxy-providers': {},
        'proxy-groups': [{'name': '节点', 'type': 'select', 'proxies': [n['name'] for n in nodes]}],
        'rules': rules}
    token = c['subscription_token']
    cert = f"/etc/letsencrypt/live/{s['ipv4']}"
    url = f"https://{s['ipv4']}:8443/{token}"
    six = '    listen [::]:80;\n' if s.get('ipv6') else ''
    six_tls = '    listen [::]:8443 ssl;\n' if s.get('ipv6') else ''
    http = ('server {\n    listen 80;\n' + six + f"    server_name {s['ipv4']};\n"
        '    access_log off;\n    location ^~ /.well-known/acme-challenge/ { root /var/www/vpn-acme; }\n'
        '    location / { return 404; }\n}\n')
    nginx = http + ('server {\n    listen 8443 ssl;\n' + six_tls + f"    server_name {s['ipv4']};\n"
        f'    ssl_certificate {cert}/fullchain.pem;\n    ssl_certificate_key {cert}/privkey.pem;\n'
        '    ssl_protocols TLSv1.2 TLSv1.3;\n    access_log off;\n'
        '    error_log /var/log/nginx/vpn-error.log crit;\n'
        '    location = /client-public-ip { default_type text/plain; return 200 "$remote_addr\\n"; }\n'
        f'    location = /{token} {{ proxy_pass http://127.0.0.1:18081/subscription; }}\n'
        f'    location = /sub/{token}.yaml {{ proxy_pass http://127.0.0.1:18081/company; }}\n'
        '    location / { return 404; }\n}\n')
    firewall = ('table inet vpn_guard {\n'
        '    chain hy2_udp443_alias { type nat hook prerouting priority dstnat; policy accept;\n'
        '        udp dport 443 counter redirect to :8443\n    }\n'
        '    chain input { type filter hook input priority 0; policy drop;\n'
        '        iifname "lo" accept\n        ct state invalid drop\n'
        '        ct state established,related accept\n        meta l4proto { icmp, ipv6-icmp } accept\n'
        f"        tcp dport {{ {s['ssh_port']}, 80, 443, 8443 }} accept\n"
        '        udp dport 8443 accept\n    }\n}\n')
    return {'xray': xray, 'hysteria': hy2, 'mux': mux, 'profile': profile,
            'nginx': nginx, 'http_bootstrap': http, 'firewall': firewall, 'subscription_url': url}
