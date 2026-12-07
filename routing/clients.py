"""Client exports from one WAP profile. Never mutate the canonical generation."""
from copy import deepcopy
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

DOMESTIC_DNS = ['https://dns.alidns.com/dns-query', 'https://doh.pub/dns-query']
BOOTSTRAP_DNS = ['https://223.5.5.5/dns-query']
FOREIGN_DNS = ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query']
LOCAL_DOMAINS = ['+.lan', '+.local', '+.ts.net', '+.tailscale.com']
POLICY_EXCEPTIONS = [
    *[f'DOMAIN-SUFFIX,{domain},DIRECT' for domain in [
        'bilibili.com', 'biliapi.com', 'biliapi.net', 'bilivideo.com',
        'bilivideo.cn', 'iqiyi.com', 'qiyi.com', 'iqiyipic.com',
        'steamcontent.com', 'updates.cdn-apple.com', 'appldnld.apple.com', 'swcdn.apple.com']],
    'DOMAIN-SUFFIX,ap.spotify.com,节点',
]


def dns_policy(group='节点'):
    remote = [url + '#' + group for url in FOREIGN_DNS]
    return {'enable': True, 'ipv6': True, 'enhanced-mode': 'fake-ip',
            'fake-ip-range': '198.18.0.1/16', 'fake-ip-filter': LOCAL_DOMAINS.copy(),
            'default-nameserver': BOOTSTRAP_DNS.copy(), 'nameserver': remote,
            'proxy-server-nameserver': DOMESTIC_DNS.copy(),
            'direct-nameserver': DOMESTIC_DNS.copy(), 'direct-nameserver-follow-policy': True,
            'nameserver-policy': {
                **{domain: ['system'] for domain in LOCAL_DOMAINS},
                '+.cn': DOMESTIC_DNS.copy(),
                'rule-set:meta-cn': DOMESTIC_DNS.copy(),
                'rule-set:meta-ai-cn': DOMESTIC_DNS.copy(),
                'rule-set:meta-ai-global': remote,
                'rule-set:meta-proxy': remote}}


def paid(name):
    return bool(re.search(r'10(?:\.0+)?\s*[x×]', name, re.I))


def resource_url(url, **parameters):
    parts = urlsplit(url)
    query = dict(parse_qsl(parts.query))
    query.update(parameters)
    return urlunsplit(parts._replace(query=urlencode(query), fragment=''))


def client_profile(profile, client='mihomo'):
    """Shadowrocket's Clash importer gets flat nodes and classical text rulesets.

    Optional multiplexing is omitted in its compatibility export; chained
    transport and four-adapter HY2 pools stay in the Mihomo export only.
    Credentials, TLS verification and REALITY parameters are preserved.
    """
    result = deepcopy(profile)
    # Client applications own TUN, system proxy and their cleanup. The server
    # never installs persistent OS DNS or copies a particular PC's interfaces.
    for key in ['tun', 'interface-name', 'routing-mark', 'external-controller', 'secret']:
        result.pop(key, None)
    result['mode'] = 'rule'
    if not any(g['name'] == '自动选择' for g in result.get('proxy-groups', [])):
        ordinary = [n['name'] for n in result['proxies'] if not paid(n['name']) and not n.get('dialer-proxy')]
        if ordinary:
            result['proxy-groups'].append({'name': '自动选择', 'type': 'fallback', 'proxies': ordinary,
                                          'url': 'https://www.gstatic.com/generate_204', 'timeout': 5000})
            root = next(g for g in result['proxy-groups'] if g['name'] == '节点')
            root['proxies'] = ['自动选择', *root['proxies']]
    for group in result.get('proxy-groups', []):
        if group.get('type') in ['fallback', 'url-test', 'load-balance']:
            group['interval'] = 900 if group['name'] == '自动选择' else 1800
            group['lazy'] = True
        if group['name'] == '自动选择':
            group['proxies'] = [n for n in group.get('proxies', []) if not paid(n)]
    for provider in result.get('proxy-providers', {}).values():
        if 'health-check' in provider:
            provider['health-check'].update(interval=1800, lazy=True)
    if client == 'mihomo':
        return result
    if client != 'shadowrocket':
        raise ValueError('Unsupported client export')

    direct = [n for n in result['proxies'] if not n.get('smux', {}).get('enabled')
              and not n.get('dialer-proxy')]
    if not direct:
        raise ValueError('No compatible direct entries')
    automatic = [n['name'] for n in direct if not paid(n['name'])]
    if not automatic:
        raise ValueError('No ordinary automatic entries')
    # Prefer a broadly reachable TCP entry at first import; never encode the
    # deployment PC's IPv6 health as a choice for every phone/network.
    automatic.sort(key=lambda name: next(
        (n['type'] != 'vless', ':' in n['server'])
        for n in direct if n['name'] == name))
    groups = [{'name': '节点', 'type': 'select', 'proxies': ['自动选择', *automatic]},
              {'name': '自动选择', 'type': 'fallback', 'proxies': automatic,
               'url': 'https://www.gstatic.com/generate_204', 'interval': 900,
               'timeout': 5000, 'lazy': True}]
    providers = result.get('proxy-providers', {})
    for group in result.get('proxy-groups', []):
        if not paid(group['name']):
            continue
        names = []
        for use in group.get('use', []):
            for raw in providers[use].get('payload', []):
                if raw.get('dialer-proxy'):
                    continue
                node = deepcopy(raw)
                if node.get('smux', {}).get('enabled'):
                    # Only remove optional mux when the authenticated endpoint
                    # is the same VLESS/REALITY service as a normal direct node.
                    if not any(all(node.get(k) == n.get(k) for k in
                                   ['type', 'uuid', 'flow', 'reality-opts', 'servername'])
                               for n in direct if n['type'] == 'vless'):
                        raise ValueError('Multiplex-only relay cannot be exported safely')
                    node.pop('smux', None)
                node['name'] = group['name'] + ' / ' + node['name']
                names.append(node['name'])
                direct.append(node)
        if names:
            # No automatic health traffic or random selection of expensive relays.
            groups.append({'name': group['name'], 'type': 'select', 'proxies': names})
            groups[0]['proxies'].append(group['name'])
    result['proxies'], result['proxy-groups'] = direct, groups
    result.pop('proxy-providers', None)
    result.pop('x-routing-original-control', None)
    result.pop('x-routing-update-proxy', None)
    for provider in result.get('rule-providers', {}).values():
        provider['url'] = resource_url(provider['url'], format='classical')
        provider['behavior'] = 'classical'
    # DNS rule-set matching requires domain/ipcidr providers in Mihomo and has
    # differing import semantics in Shadowrocket. Literal domain policies and
    # direct-nameserver still provide the shared domestic/foreign policy.
    result['dns']['nameserver-policy'] = {k: v for k, v in result['dns']['nameserver-policy'].items()
                                         if not k.startswith('rule-set:')}
    return result


def classical_list(body, behavior):
    values = [s.strip() for s in body.splitlines() if s.strip() and not s.lstrip().startswith('#')]
    if behavior == 'domain':
        return ''.join(('DOMAIN-SUFFIX,' + v[2:] if v.startswith('+.') else 'DOMAIN,' + v) + '\n'
                       for v in values)
    if behavior == 'ipcidr':
        return ''.join(('IP-CIDR6,' if ':' in v else 'IP-CIDR,') + v + '\n' for v in values)
    raise ValueError('Unknown rule provider behavior')
