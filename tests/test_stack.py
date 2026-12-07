from copy import deepcopy
import gzip
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'routing'))
from stack import new_secrets, parse_reality_keys, render, validate_settings
from routing import compile_profile, compact_domains, deduplicate_rules, parse_entries
from relay import build
from akcdn import APIError, expected_rules, provision, source_ipv4, update_whitelist


class FakeAPI:
    def __init__(self, fail_second=False):
        self.rules = []
        self.created, self.deleted = [], []
        self.fail_second = fail_second

    def request(self, method, path, body=None):
        if path == '/nodes/available':
            return [{'id': 5}]
        if path.startswith('/ports/suggest'):
            return {'port': 30000 + len(self.created)}
        if method == 'GET' and path == '/rules':
            return deepcopy(self.rules)
        if method == 'POST' and path == '/rules':
            if self.fail_second and self.created:
                raise APIError('simulated failure')
            result = deepcopy(body)
            result['id'] = 100 + len(self.created)
            self.rules.append(result)
            self.created.append(result['id'])
            return deepcopy(result)
        if method == 'DELETE':
            rule_id = int(path.split('/')[-1])
            self.deleted.append(rule_id)
            self.rules = [r for r in self.rules if r['id'] != rule_id]
            return {}
        if method == 'PUT' and path.endswith('/entry-whitelist'):
            rule_id = int(path.split('/')[2])
            next(r for r in self.rules if r['id'] == rule_id)['entry_whitelist'] = body['entry_whitelist']
            return {'changed': True}
        raise AssertionError((method, path))


class StackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cert = Path(cls.temp.name) / 'cert.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
            'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=vpn.internal',
            '-keyout', str(Path(cls.temp.name) / 'key.pem'), '-out', str(cert)],
            check=True, capture_output=True)
        cls.cert = cert.read_text()

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def settings(self, ipv6=None):
        return validate_settings({'ipv4': '127.0.0.1', 'ipv6': ipv6, 'ssh_port': 2222,
            'reality_server_name': 'www.cloudflare.com', 'acme_email': 'test@example.com'}, test=True)

    def profile(self, ipv6=None):
        secret = new_secrets()
        secret.update(reality_private_key='test-private', reality_public_key='test-public')
        return render(self.settings(ipv6), secret, self.cert)

    def relay_settings(self):
        return {'deployment_tag': 'test-new-vps', 'node_id': 5, 'entry_host': '127.0.0.1',
            'target_ipv4': '127.0.0.1', 'group_label': '测试中转',
            'clients': [{'label': '家庭', 'ipv4': '198.51.100.10'}]}

    def test_fresh_ipv4_and_dual_stack_graphs(self):
        for ipv6, count in [(None, 2), ('::1', 4)]:
            result = self.profile(ipv6)
            self.assertEqual(len(result['profile']['proxies']), count)
            self.assertIn('2222, 80, 443, 8443', result['firewall'])
            self.assertNotIn('tcp dport { 22,', result['firewall'])
            self.assertEqual(result['hysteria']['congestion'], {'type': 'bbr'})
            self.assertTrue(result['hysteria']['ignoreClientBandwidth'])
            self.assertNotIn('bandwidth', result['hysteria'])
            for node in result['profile']['proxies']:
                self.assertNotIn('up', node)
                self.assertNotIn('down', node)
                if node['type'] == 'hysteria2':
                    self.assertFalse(node['skip-cert-verify'])
                    self.assertEqual(len(node['fingerprint']), 64)

    def test_invalid_install_settings_fail_before_changes(self):
        with self.assertRaises(ValueError):
            validate_settings(self.settings())
        for port in [0, 443, 8443, 65536]:
            with self.assertRaises(ValueError):
                validate_settings({**self.settings(), 'ssh_port': port}, test=True)

    def test_each_install_gets_distinct_credentials(self):
        a, b = new_secrets(), new_secrets()
        self.assertTrue(all(a[k] != b[k] for k in a))

    def test_xray_public_key_output_formats(self):
        for field in ['PublicKey', 'Password', 'Password (PublicKey)']:
            self.assertEqual(parse_reality_keys('PrivateKey: test-private\n' + field + ': test-public\n'),
                             ('test-private', 'test-public'))
        with self.assertRaises(ValueError):
            parse_reality_keys('PrivateKey: test-private\nHash32: other\n')

    def test_dedup_keeps_first_policy_and_domain_boundaries(self):
        rules, _ = deduplicate_rules(['DOMAIN-SUFFIX,example.com,DIRECT',
            'DOMAIN-SUFFIX,example.com,节点', 'DOMAIN,a.example.com,节点',
            'DOMAIN,fakeexample.com,节点'])
        self.assertEqual(rules, ['DOMAIN-SUFFIX,example.com,DIRECT', 'DOMAIN,fakeexample.com,节点'])
        self.assertEqual(compact_domains(['+.example.com', 'a.example.com', '+.api.example.com']), ['+.example.com'])

    def test_invalid_community_input_is_rejected(self):
        for body in ['<html>blocked</html>', 'abc.example,节点', 'bad..domain']:
            with self.assertRaises(ValueError):
                parse_entries(body, 'domain', 1)

    def test_complete_compilation_and_repeated_refresh(self):
        reference = json.loads(gzip.decompress((ROOT / 'data/reference-rules.json.gz').read_bytes()))['rules']
        profile = self.profile()['profile']
        sources = {name: '+.test-example.net\n' for name in [
            'meta-private', 'meta-ai-cn', 'meta-ai-global', 'meta-cn', 'meta-proxy']}
        sources.update({'meta-telegramcidr': '91.108.0.0/16\n', 'meta-cncidr': '1.0.1.0/24\n'})
        minima = {name: 1 for name in sources}
        a, lists, stats = compile_profile(profile, reference, sources, 'https://example.com/sub', minima)
        b, again, _ = compile_profile(a, reference, sources, 'https://example.com/sub', minima)
        self.assertEqual(a, b)
        self.assertEqual(lists, again)
        self.assertEqual(stats['replaced_static_china_ip_rules'], 6130)
        self.assertEqual(a['proxies'], profile['proxies'])
        self.assertTrue(all(p['interval'] == 21600 for p in a['rule-providers'].values()))
        self.assertIn('RULE-SET,meta-cncidr,DIRECT,no-resolve', a['rules'])
        self.assertIn('DOMAIN-SUFFIX,bilibili.com,DIRECT', a['rules'])
        self.assertNotIn('DOMAIN-SUFFIX,bilibili.com,节点', a['rules'])
        profile['x-routing-update-proxy'] = '节点'
        via_proxy, _, _ = compile_profile(profile, reference, sources, 'https://example.com/sub', minima)
        self.assertTrue(all(p['proxy'] == '节点' for p in via_proxy['rule-providers'].values()))
        profile['x-routing-update-proxy'] = 'missing-group'
        with self.assertRaises(ValueError):
            compile_profile(profile, reference, sources, 'https://example.com/sub', minima)

    def test_relay_provision_is_idempotent(self):
        api, settings = FakeAPI(), self.relay_settings()
        one = provision(api, settings)
        two = provision(api, settings)
        self.assertEqual(one, two)
        self.assertEqual(len(api.created), 2)
        self.assertEqual(len(api.rules), 2)

    def test_relay_failure_only_rolls_back_new_rules(self):
        api = FakeAPI(fail_second=True)
        api.rules = [{'id': 1, 'name': 'unrelated-user-rule'}]
        with self.assertRaises(APIError):
            provision(api, self.relay_settings())
        self.assertEqual(api.rules, [{'id': 1, 'name': 'unrelated-user-rule'}])
        self.assertEqual(api.deleted, [100])

    def test_conflicting_existing_relay_is_preserved(self):
        api = FakeAPI()
        provision(api, self.relay_settings())
        api.rules[0]['targets'][0]['host'] = '1.2.3.4'
        before = deepcopy(api.rules)
        with self.assertRaises(ValueError):
            provision(api, self.relay_settings())
        self.assertEqual(api.rules, before)

    def test_whitelist_only_changes_requested_ids(self):
        api = FakeAPI()
        provision(api, self.relay_settings())
        result = update_whitelist(api, [100], '198.51.100.30')
        self.assertEqual(result['changed_rule_ids'], [100])
        self.assertEqual(api.rules[1]['entry_whitelist'], '198.51.100.10/32')
        self.assertEqual(update_whitelist(api, [100], '198.51.100.30')['changed_rule_ids'], [])
        before = deepcopy(api.rules)
        with self.assertRaises(ValueError):
            update_whitelist(api, [100, 999], '198.51.100.40')
        self.assertEqual(api.rules, before)
        with self.assertRaises(ValueError):
            source_ipv4('198.51.100.0/24')

    def test_relay_profile_preserves_routing_and_adds_tcp_compatibility(self):
        manifest = provision(FakeAPI(), self.relay_settings())
        original = self.profile()['profile']
        profile = build(original, manifest, '127.0.0.1')
        self.assertEqual(profile['proxies'], original['proxies'])
        self.assertEqual(profile['rules'][-1], original['rules'][-1])
        self.assertEqual(len(profile['proxy-groups'][0]['proxies']), 4)
        udp = profile['proxy-providers']['HY2入口集合']['payload']
        self.assertEqual(udp[1]['name'], '备用-HY2-TCP兼容')
        self.assertEqual(udp[1]['dialer-proxy'], 'VLESS-测试中转')
        tcp = profile['proxy-providers']['VLESS入口集合']['payload']
        self.assertEqual(tcp[0]['smux']['protocol'], 'h2mux')
        self.assertEqual(profile, build(profile, manifest, '127.0.0.1'))
        with self.assertRaises(ValueError):
            build(original, manifest, '8.8.8.8')


if __name__ == '__main__':
    unittest.main()
