#!/usr/bin/env python3
"""Fresh Debian container: real binaries, TLS, rule fetches and TCP/UDP relay traffic."""
from copy import deepcopy
import hashlib
import http.server
import json
from pathlib import Path
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import yaml
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from deploy import STATE, install, run
from relay import build
from stack import render


class Echo(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'VPN_OK\n'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class TCPRelay(socketserver.BaseRequestHandler):
    def handle(self):
        import select
        with socket.create_connection(('127.0.0.1', 443), timeout=5) as upstream:
            sockets = [self.request, upstream]
            while True:
                readable, _, _ = select.select(sockets, [], [], 20)
                if not readable:
                    return
                for source in readable:
                    block = source.recv(65536)
                    if not block:
                        return
                    (upstream if source is self.request else self.request).sendall(block)


class UDPRelay:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('127.0.0.1', 14444))
        self.clients = {}
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                block, address = self.sock.recvfrom(65535)
                if address not in self.clients:
                    upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    upstream.connect(('127.0.0.1', 8443))
                    self.clients[address] = upstream
                    threading.Thread(target=self.back, args=(address, upstream), daemon=True).start()
                self.clients[address].send(block)
            except OSError:
                return

    def back(self, address, upstream):
        while True:
            try:
                self.sock.sendto(upstream.recv(65535), address)
            except OSError:
                return


def main():
    settings = {'ipv4': '127.0.0.1', 'ipv6': None, 'ssh_port': 22,
                'acme_email': 'test@example.com', 'reality_server_name': 'www.cloudflare.com'}
    def local_reality_target(*args, **kwargs):
        rendered = render(*args, **kwargs)
        rendered['xray']['inbounds'][0]['streamSettings']['realitySettings']['target'] = '127.0.0.1:8443'
        return rendered
    # Exercise REALITY against the container's real TLS server; an unrelated
    # public site's reachability must not decide a loopback transport test.
    with patch('deploy.render', local_reality_target):
        installed = install(settings, test=True)
    assert installed['ok']
    secret_hash = hashlib.sha256((STATE / 'secrets.json').read_bytes()).hexdigest()
    assert install(settings, test=True)['already_installed']
    assert hashlib.sha256((STATE / 'secrets.json').read_bytes()).hexdigest() == secret_hash
    run(['nft', '-c', '-f', '/etc/nftables-vpn.conf'])
    profile = yaml.safe_load(Path('/etc/vpn-subscription/base.yaml').read_text(encoding='utf-8'))
    credentials = json.loads((STATE / 'secrets.json').read_text())
    subscription_url = f"https://127.0.0.1:8443/{credentials['subscription_token']}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(subscription_url, timeout=10) as response:
        assert response.headers.get('profile-update-interval') == '6'
        assert yaml.safe_load(response.read())['rule-providers'] == profile['rule-providers']
    # One URL must deliver a complete, self-contained profile to both apps.
    for ua, expected in [('FlClash/0.9', 'mihomo'), ('Shadowrocket/2.2', 'shadowrocket')]:
        req = urllib.request.Request(subscription_url, headers={'User-Agent': ua})
        with opener.open(req, timeout=10) as response:
            assert response.headers['X-WAP-Client'] == expected
            exported = yaml.safe_load(response.read())
        assert exported['dns']['enable'] and exported['rules'][-1] == 'MATCH,节点'
        assert 'tun' not in exported
        for provider in exported['rule-providers'].values():
            with opener.open(provider['url'], timeout=10) as response:
                assert response.read()
    echo = http.server.ThreadingHTTPServer(('127.0.0.1', 18090), Echo)
    threading.Thread(target=echo.serve_forever, daemon=True).start()
    tcp = socketserver.ThreadingTCPServer(('127.0.0.1', 14443), TCPRelay)
    tcp.daemon_threads = True
    threading.Thread(target=tcp.serve_forever, daemon=True).start()
    udp = UDPRelay()
    manifest = {'target_ipv4': '127.0.0.1', 'group_label': '测试中转', 'rules': [
        {'id': 1, 'label': '本地', 'protocol': 'udp', 'entry_host': '127.0.0.1',
         'listen_port': 14444, 'source_ipv4': '127.0.0.1/32', 'target_ipv4': '127.0.0.1', 'target_port': 8443},
        {'id': 2, 'label': '本地', 'protocol': 'tcp', 'entry_host': '127.0.0.1',
         'listen_port': 14443, 'source_ipv4': '127.0.0.1/32', 'target_ipv4': '127.0.0.1', 'target_port': 443}]}
    client = build(profile, manifest, '127.0.0.1')
    compatible = deepcopy(client['proxy-providers']['HY2入口集合']['payload'][1])
    compatible['name'] = 'TEST-HY2-TCP'
    client['proxies'].append(compatible)
    client['proxy-groups'][0]['proxies'].append(compatible['name'])
    client.update({'mixed-port': 17890, 'external-controller': '127.0.0.1:19090',
                   'secret': '', 'tun': {'enable': False}, 'log-level': 'info',
                   'rules': ['MATCH,节点']})
    directory = Path('/tmp/mihomo-client-test')
    directory.mkdir()
    filename = directory / 'config.yaml'
    filename.write_text(yaml.safe_dump(client, allow_unicode=True, sort_keys=False), encoding='utf-8')
    filename.chmod(0o600)
    binary = ROOT / '.cache/mihomo'
    if not binary.exists():
        run(['python3', ROOT / 'tests/get_mihomo.py'], timeout=180)
    with (STATE / 'test-mihomo.log').open('w') as log:
        core = subprocess.Popen([str(binary), '-d', str(directory), '-f', str(filename)],
                                stdout=log, stderr=subprocess.STDOUT)
        try:
            def api(path, payload=None):
                raw = None if payload is None else json.dumps(payload).encode()
                req = urllib.request.Request('http://127.0.0.1:19090' + path, data=raw,
                    method='GET' if raw is None else 'PUT', headers={'Content-Type': 'application/json'})
                with opener.open(req, timeout=20) as response:
                    value = response.read()
                return json.loads(value) if value else None
            for _ in range(300):
                try:
                    loaded = api('/providers/rules')['providers']
                    if len(loaded) == 7 and all(v.get('ruleCount', 0) > 0 for v in loaded.values()):
                        break
                except OSError:
                    pass
                if core.poll() is not None:
                    raise RuntimeError('测试客户端启动失败')
                time.sleep(.1)
            else:
                raise RuntimeError('7 个规则集未全部加载')
            results = []
            for choice in ['HY2-直连-IPv4', 'VLESS-直连-IPv4', 'HY2-测试中转', 'VLESS-测试中转', 'TEST-HY2-TCP']:
                api('/proxies/' + urllib.parse.quote('节点', safe=''), {'name': choice})
                response = run(['curl', '--proxy', 'http://127.0.0.1:17890', '--noproxy', '',
                    '--connect-timeout', '10', '--max-time', '20', '-fsS', 'http://127.0.0.1:18090/'])
                if response.stdout != 'VPN_OK\n':
                    raise RuntimeError('传输验证失败：' + choice)
                results.append({'path': choice, 'ok': True})
            old = loaded['meta-cn'].get('updatedAt')
            api('/providers/rules/meta-cn', {})
            assert api('/providers/rules')['providers']['meta-cn'].get('updatedAt') != old
            original = Path('/etc/vpn-subscription/base.yaml').read_bytes()
            bad = Path('/tmp/invalid-community')
            bad.mkdir()
            for name in loaded:
                (bad / (name + '.list')).write_text('<html>unavailable</html>')
            failed = run(['python3', '/usr/local/lib/vpn-subscription/update_routing.py', '--sources', bad], check=False)
            assert failed.returncode != 0
            assert Path('/etc/vpn-subscription/base.yaml').read_bytes() == original
            report = {'fresh_install': True, 'repeat_install_preserves_credentials': True,
                'https_subscription_verified': True, 'loaded_rule_providers': {
                    n: v['ruleCount'] for n, v in loaded.items()}, 'transfers': results,
                'provider_refresh_verified': True, 'failed_refresh_preserves_profile': True,
                'public_acme_issuance': 'requires a real public VPS; not attempted in the container',
                'akcdn_account_provisioning': 'mock-tested; real account credentials are required'}
            (ROOT / '.cache/integration-report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2))
            print(json.dumps(report, ensure_ascii=False, indent=2))
        finally:
            core.terminate()
            core.wait(timeout=10)
            tcp.shutdown()
            echo.shutdown()
            udp.sock.close()


if __name__ == '__main__':
    main()
