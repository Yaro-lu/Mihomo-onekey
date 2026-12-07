from copy import deepcopy
from http.server import ThreadingHTTPServer
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, ProxyHandler, build_opener
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'routing'))
from clients import client_profile, classical_list, dns_policy, POLICY_EXCEPTIONS
import server


def fixture():
    node = {'name': 'VLESS-直连-IPv4', 'type': 'vless', 'server': '203.0.113.1',
            'port': 443, 'uuid': 'TEST-UUID', 'tls': True, 'servername': 'example.com',
            'flow': 'xtls-rprx-vision', 'reality-opts': {'public-key': 'TEST-PUBLIC', 'short-id': 'abcd'}}
    mux = {**deepcopy(node), 'name': 'VLESS-多路加速-IPv4', 'smux': {'enabled': True, 'protocol': 'yamux'}}
    hy2 = {'name': 'HY2-直连-IPv6', 'type': 'hysteria2', 'server': '2001:db8::1',
           'port': 8443, 'password': 'TEST-PASSWORD', 'sni': 'vpn.internal',
           'skip-cert-verify': False, 'fingerprint': 'ab' * 32}
    relay = {**deepcopy(mux), 'name': '入口', 'server': 'relay.example.com'}
    return {'proxies': [node, mux, hy2], 'dns': dns_policy(), 'tun': {'enable': True, 'auto-route': True},
            'external-controller': '127.0.0.1:9090', 'secret': 'TEST-CONTROLLER',
            'proxy-providers': {'paid': {'type': 'inline', 'payload': [relay]}},
            'proxy-groups': [{'name': '节点', 'type': 'select', 'proxies': ['自动选择', node['name'], mux['name'], hy2['name'], '香港10X']},
                             {'name': '自动选择', 'type': 'fallback', 'proxies': [node['name'], mux['name'], hy2['name'], '香港10X'], 'interval': 30},
                             {'name': '香港10X', 'type': 'fallback', 'use': ['paid']}],
            'rules': ['RULE-SET,meta-cn,DIRECT', 'MATCH,节点'],
            'rule-providers': {'meta-cn': {'type': 'http', 'behavior': 'domain', 'format': 'text',
                                          'url': 'https://example.com/sub?rules=meta-cn', 'interval': 21600}}}


class ClientTests(unittest.TestCase):
    def test_platform_exports_preserve_credentials_and_isolate_paid(self):
        original = fixture(); saved = deepcopy(original)
        pc = client_profile(original)
        mobile = client_profile(original, 'shadowrocket')
        self.assertEqual(original, saved)
        self.assertTrue(pc['proxies'][1]['smux']['enabled'])
        self.assertNotIn('proxy-providers', mobile)
        self.assertFalse(any(n.get('smux') or n.get('dialer-proxy') for n in mobile['proxies']))
        self.assertEqual(mobile['proxies'][1], original['proxies'][2])
        self.assertEqual(mobile['proxies'][0]['reality-opts'], original['proxies'][0]['reality-opts'])
        for p in [pc, mobile]:
            auto = next(g for g in p['proxy-groups'] if g['name'] == '自动选择')
            self.assertFalse(any('10X' in n for n in auto['proxies']))
            self.assertEqual(auto['interval'], 900)
            self.assertTrue(auto['lazy'])
            self.assertNotIn('tun', p)
            self.assertNotIn('secret', p)
        paid = next(g for g in mobile['proxy-groups'] if g['name'] == '香港10X')
        self.assertEqual(paid['type'], 'select')
        self.assertNotIn('interval', paid)

    def test_multiplex_only_endpoint_is_not_silently_downgraded(self):
        p = fixture(); p['proxy-providers']['paid']['payload'][0]['uuid'] = 'DIFFERENT-ACCOUNT'
        with self.assertRaises(ValueError):client_profile(p, 'shadowrocket')

    def test_classical_rules_keep_domain_boundaries_and_ip_families(self):
        self.assertEqual(classical_list('# comment\n+.example.com\napi.example.org\n', 'domain'),
                         'DOMAIN-SUFFIX,example.com\nDOMAIN,api.example.org\n')
        self.assertEqual(classical_list('192.0.2.0/24\n2001:db8::/32\n', 'ipcidr'),
                         'IP-CIDR,192.0.2.0/24\nIP-CIDR6,2001:db8::/32\n')

    def test_dns_locality_and_no_plaintext_public_fallback(self):
        dns = dns_policy()
        self.assertEqual(dns['nameserver-policy']['+.local'], ['system'])
        self.assertTrue(dns['direct-nameserver-follow-policy'])
        self.assertNotIn('fallback', dns)
        for key in ['nameserver', 'direct-nameserver', 'proxy-server-nameserver', 'default-nameserver']:
            self.assertTrue(all(v.startswith('https://') for v in dns[key]))
        self.assertTrue(all(v.endswith('#节点') for v in dns['nameserver']))
        self.assertIn('DOMAIN-SUFFIX,bilibili.com,DIRECT', POLICY_EXCEPTIONS)
        self.assertIn('DOMAIN-SUFFIX,ap.spotify.com,节点', POLICY_EXCEPTIONS)


class ServingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name); generation = root / 'generation'; generation.mkdir()
        (root / 'routing-current').symlink_to(generation, target_is_directory=True)
        self.profile = generation / 'base.yaml'
        self.profile.write_text(yaml.safe_dump(fixture(), allow_unicode=True))
        (root / 'base.yaml').symlink_to('routing-current/base.yaml')
        (generation / 'meta-cn.list').write_text('+.example.cn\nexact.example.cn\n')
        setting = patch.object(server, 'ROOT', root); setting.start(); self.addCleanup(setting.stop)
        self.http = ThreadingHTTPServer(('127.0.0.1', 0), server.Handler)
        thread = threading.Thread(target=self.http.serve_forever, daemon=True); thread.start()
        self.addCleanup(self.http.server_close); self.addCleanup(self.http.shutdown)
        self.url = f'http://127.0.0.1:{self.http.server_port}/subscription'
        self.opener = build_opener(ProxyHandler({}))

    def get(self, tail='', ua='FlClash', method='GET'):
        return self.opener.open(Request(self.url + tail, headers={'User-Agent': ua}, method=method))

    def test_same_url_negotiation_head_and_explicit_override(self):
        for ua, kind in [('FlClash/0.9', 'mihomo'), ('Shadowrocket/2.2', 'shadowrocket')]:
            with self.get(ua=ua) as r:
                self.assertEqual(r.headers['X-WAP-Client'], kind)
                self.assertEqual(r.headers['Vary'], 'User-Agent')
                self.assertTrue(yaml.safe_load(r.read())['dns']['enable'])
        with self.get('?client=shadowrocket', ua='curl') as r:
            self.assertEqual(r.headers['X-WAP-Client'], 'shadowrocket')
        with self.get(method='HEAD') as r:self.assertEqual(r.read(), b'')

    def test_rule_format_and_invalid_queries(self):
        with self.get('?rules=meta-cn&format=classical', ua='Shadowrocket') as r:
            self.assertEqual(r.read(), b'DOMAIN-SUFFIX,example.cn\nDOMAIN,exact.example.cn\n')
        for query in ['?rules=../../etc/passwd', '?client=other', '?client=mihomo&client=shadowrocket',
                      '?rules=meta-cn&format=oops', '?format=classical', '?rules=meta-cn&client=mihomo']:
            with self.assertRaises(HTTPError) as error:self.get(query)
            self.assertEqual(error.exception.code, 404)
            error.exception.close()

    def test_relay_edits_invalidate_cache_and_failed_read_is_unavailable(self):
        with self.get() as r:self.assertEqual(yaml.safe_load(r.read())['mode'], 'rule')
        p = fixture(); p['proxies'][0]['port'] = 7443
        self.profile.write_text(yaml.safe_dump(p))
        with self.get() as r:self.assertEqual(yaml.safe_load(r.read())['proxies'][0]['port'], 7443)
        self.profile.unlink()
        with self.assertRaises(HTTPError) as error:self.get()
        self.assertEqual(error.exception.code, 503)
        error.exception.close()
