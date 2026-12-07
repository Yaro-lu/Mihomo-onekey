from copy import deepcopy
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client_policy'))
from wap_dns import managed_wap_dns


class DNSMergeTests(unittest.TestCase):
    def test_wap_sync_preserves_device_settings_and_restores_other_sources(self):
        base = {'listen': '127.0.0.1:1053', 'ipv6': False,
                'nameserver': ['223.5.5.5'], 'fallback': ['8.8.8.8'],
                'fake-ip-filter': ['+.company.example'],
                'nameserver-policy': {'+.company.example': ['192.168.1.1']}}
        source = {'proxy-groups': [{'name': '节点'}], 'dns': {
            'enable': True, 'ipv6': True, 'nameserver': ['https://1.1.1.1/dns-query#节点'],
            'fake-ip-filter': ['+.local'],
            'nameserver-policy': {'rule-set:meta-cn': ['https://dns.alidns.com/dns-query']}}}
        before = deepcopy(base)
        wap, saved = managed_wap_dns({'dns': base}, source, 'WAP')
        self.assertEqual(base, before)
        self.assertNotIn('fallback', wap)
        self.assertFalse(wap['ipv6'])
        self.assertEqual(wap['listen'], base['listen'])
        self.assertEqual(wap['nameserver'], ['https://1.1.1.1/dns-query#PROXY'])
        self.assertIn('rule-set:WAP::meta-cn', wap['nameserver-policy'])
        self.assertEqual(wap['fake-ip-filter'], ['+.company.example', '+.local'])
        self.assertEqual(managed_wap_dns({'dns': wap}, source, 'WAP', saved)[0], wap)
        for other in ['IBCN', '共享节点', None]:
            self.assertEqual(managed_wap_dns({'dns': wap}, source, other, saved)[0], before)
