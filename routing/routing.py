"""Compile a fixed reference policy with refreshed MetaCubeX rule lists."""
from collections import Counter
from copy import deepcopy
import ipaddress
import json
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

INTERVAL = 21600
SOURCES = {
    'meta-private': ('geosite/private.list', 'domain', 10),
    'meta-ai-cn': ('geosite/category-ai-cn.list', 'domain', 10),
    'meta-ai-global': ('geosite/category-ai-!cn.list', 'domain', 10),
    'meta-cn': ('geosite/cn.list', 'domain', 1000),
    'meta-proxy': ('geosite/geolocation-!cn.list', 'domain', 500),
    'meta-telegramcidr': ('geoip/telegram.list', 'ipcidr', 1),
    'meta-cncidr': ('geoip/cn.list', 'ipcidr', 1000),
}
UPSTREAM = 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/'
REFERENCE_POLICIES = {'Proxy', 'Netflix', 'Youtube', 'Telegram', 'Bilibili',
                      'Steam', 'GPT', 'Apple', 'Others'}


class Domains:
    def __init__(self):
        self.exact, self.suffix, self.keywords = set(), set(), set()

    def covers(self, value, suffix=False):
        value = value.lower()
        if any(k in value for k in self.keywords):
            return True
        labels = value.split('.')
        if any('.'.join(labels[i:]) in self.suffix for i in range(len(labels))):
            return True
        return not suffix and value in self.exact

    def literal(self, kind, value):
        target = {'DOMAIN': self.exact, 'DOMAIN-SUFFIX': self.suffix,
                  'DOMAIN-KEYWORD': self.keywords}.get(kind)
        if target is not None:
            target.add(value.lower())

    def entry(self, value):
        self.literal('DOMAIN-SUFFIX' if value.startswith('+.') else 'DOMAIN',
                     value.removeprefix('+.'))


def provider_url(subscription_url, name):
    parts = urlsplit(subscription_url)
    query = [(k, v) for k, v in parse_qsl(parts.query) if k != 'rules']
    query.append(('rules', name))
    return urlunsplit(parts._replace(query=urlencode(query), fragment=''))


def reference_with_marker(reference, node):
    """Replace the old bulk China IP table at its original position."""
    rules, removed = [], 0
    i = 0
    while i < len(reference):
        j = i
        while (j < len(reference) and reference[j].startswith('IP-CIDR,')
               and reference[j].endswith(',DIRECT')):
            j += 1
        if j - i >= 100:
            if removed:
                raise ValueError('Multiple ambiguous bulk direct-IP tables')
            removed = j - i
            rules.extend(['RULE-SET,meta-ai-cn,DIRECT',
                          f'RULE-SET,meta-ai-global,{node}',
                          'RULE-SET,meta-cn,DIRECT',
                          f'RULE-SET,meta-telegramcidr,{node},no-resolve',
                          'RULE-SET,meta-cncidr,DIRECT'])
            i = j
            continue
        parts = [s.strip() for s in reference[i].split(',')]
        i += 1
        if parts[0] == 'MATCH':
            continue
        if len(parts) < 3 or parts[0] not in {
                'DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD', 'IP-CIDR', 'IP-CIDR6'}:
            raise ValueError('Unsupported reference rule')
        if parts[2] in REFERENCE_POLICIES:
            parts[2] = node
        elif parts[2] not in {'DIRECT', 'REJECT'}:
            raise ValueError('Unknown reference policy')
        rules.append(','.join(parts))
    if not removed:
        raise ValueError('Expected the reference bulk China IP table')
    return rules, removed


def deduplicate_rules(rules):
    """Keep first-match semantics; never merge across different IP resolve flags."""
    result, seen, networks = [], {}, []
    domains = Domains()
    stats = Counter()
    for raw in rules:
        parts = raw.split(',')
        kind, value, policy = parts[:3]
        options = tuple(parts[3:])
        if kind in {'DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD'}:
            value = value.lower()
        net = None
        if kind in {'IP-CIDR', 'IP-CIDR6'}:
            net = ipaddress.ip_network(value, strict=False)
            value = str(net)
        key = kind, value, options
        if key in seen:
            stats['duplicate_predicates'] += 1
            if seen[key] != policy:
                stats['conflicting_predicates_first_wins'] += 1
            continue
        seen[key] = policy
        if kind in {'DOMAIN', 'DOMAIN-SUFFIX'} and domains.covers(
                value, suffix=kind == 'DOMAIN-SUFFIX'):
            stats['covered_domain_rules'] += 1
            continue
        if net and any(net.version == other.version and flags == options
                       and net.subnet_of(other) for other, flags in networks):
            stats['covered_ip_rules'] += 1
            continue
        parts[1] = value
        result.append(','.join(parts))
        domains.literal(kind, value)
        if net is not None:
            networks.append((net, options))
    return result, dict(stats)


def parse_entries(text, behavior, minimum):
    values = [line.strip() for line in text.splitlines()
              if line.strip() and not line.lstrip().startswith('#')]
    if len(values) < minimum:
        raise ValueError('Rule list unexpectedly small')
    if behavior == 'ipcidr':
        return [str(ipaddress.ip_network(value, strict=False)) for value in values]
    for value in values:
        domain = value.removeprefix('+.')
        if (not domain or len(domain) > 253 or not re.fullmatch(r'[a-zA-Z0-9_.-]+', domain)
                or '..' in domain):
            raise ValueError('Unexpected domain-list syntax')
    return [value.lower() for value in values]


def compact_domains(values):
    matcher, result = Domains(), []
    # Broad suffixes first; a suffix includes its apex domain.
    ordered = sorted(set(values), key=lambda v: (
        not v.startswith('+.'), v.removeprefix('+.').count('.'), v))
    for value in ordered:
        if not matcher.covers(value.removeprefix('+.'), suffix=value.startswith('+.')):
            result.append(value)
            matcher.entry(value)
    return result


def compile_profile(base, reference, source_texts, subscription_url, minima=None):
    if not isinstance(base, dict) or not base.get('proxies'):
        raise ValueError('Expected an existing VPN node profile')
    node = '节点'
    if node not in {g['name'] for g in base.get('proxy-groups', [])}:
        raise ValueError('VPN node selector missing')
    ref_rules, old_ip_count = reference_with_marker(reference, node)
    # Keep the original VPN control/loopback exceptions and node transport definitions.
    control = [r for r in base['rules'] if r.split(',')[0] != 'MATCH'
               and len(r.split(',')) >= 3 and r.split(',')[2] == 'DIRECT'
               and not r.startswith(('RULE-SET,', 'GEOIP,', 'GEOSITE,'))]
    # On subsequent runs the generated reference rules must not become control rules.
    original_control = base.get('x-routing-original-control', control)
    rules, dedup = deduplicate_rules(original_control
        + ['RULE-SET,meta-private,DIRECT'] + ref_rules
        + [f'RULE-SET,meta-proxy,{node}'])
    rules.append(f'MATCH,{node}')
    parsed = {}
    for name, (_, behavior, minimum) in SOURCES.items():
        parsed[name] = parse_entries(source_texts[name], behavior,
                                    (minima or {}).get(name, minimum))
    prepared, details = {}, {}
    earlier = Domains()
    for rule in rules:
        parts = rule.split(',')
        if parts[0] != 'RULE-SET':
            if len(parts) >= 3:
                earlier.literal(parts[0], parts[1])
            continue
        name = parts[1]
        behavior = SOURCES[name][1]
        original = parsed[name]
        if behavior == 'domain':
            compacted = compact_domains(original)
            values = [v for v in compacted if not earlier.covers(
                v.removeprefix('+.'), suffix=v.startswith('+.'))]
            for value in values:
                earlier.entry(value)
        else:
            networks = [ipaddress.ip_network(v) for v in original]
            values = [str(n) for version in (4, 6) for n in ipaddress.collapse_addresses(
                n for n in networks if n.version == version)]
        if not values:
            # Mihomo accepts a comment-only text provider as an empty list.
            body = '# No remaining rules after deduplication.\n'
        else:
            body = '\n'.join(values) + '\n'
        prepared[name] = body
        details[name] = {'upstream_entries': len(original), 'published_entries': len(values),
                         'removed': len(original) - len(values)}
    config = deepcopy(base)
    config['mode'] = 'rule'
    config['x-routing-original-control'] = original_control
    config['rules'] = rules
    config['rule-providers'] = {
        name: {'type': 'http', 'behavior': behavior, 'format': 'text',
               'path': f'./ruleset/sg-{name}.list', 'interval': INTERVAL,
               'proxy': 'DIRECT', 'url': provider_url(subscription_url, name)}
        for name, (_, behavior, _) in SOURCES.items()}
    dns = config.setdefault('dns', {})
    domestic = dns.get('direct-nameserver', ['https://dns.alidns.com/dns-query',
                                             'https://doh.pub/dns-query'])
    remote = dns.get('nameserver', [f'https://1.1.1.1/dns-query#{node}'])
    policy = dns.setdefault('nameserver-policy', {})
    policy.update({'rule-set:meta-cn': domestic, 'rule-set:meta-ai-cn': domestic,
                   'rule-set:meta-ai-global': remote, 'rule-set:meta-proxy': remote})
    assert config['proxies'] == base['proxies']
    assert config['proxy-groups'] == base['proxy-groups']
    return config, prepared, {'reference_rules': len(reference),
        'replaced_static_china_ip_rules': old_ip_count, 'literal_deduplication': dedup,
        'published_policy_rules': len(rules), 'providers': details,
        'community_entries_removed': sum(v['removed'] for v in details.values()),
        'update_interval_seconds': INTERVAL}
