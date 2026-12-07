"""Optional DNS merge for the existing Linux subscription-policy service.

FlClash and Shadowrocket consume complete profiles and do not need this helper.
It changes WAP only and restores the original local DNS for every other source.
"""
from copy import deepcopy


def managed_wap_dns(config, source, active, original=None):
    base = deepcopy(config.get('dns', {}) if original is None else original)
    if active != 'WAP' or not source.get('dns'):
        return deepcopy(base), base
    desired = deepcopy(source['dns'])

    def remap(value):
        if isinstance(value, list):
            return [remap(v) for v in value]
        if isinstance(value, dict):
            return {('rule-set:' + ','.join('WAP::' + n for n in k[9:].split(','))
                     if k.startswith('rule-set:') else k): remap(v) for k, v in value.items()}
        if isinstance(value, str) and '#' in value:
            head, fragment = value.rsplit('#', 1)
            group, separator, options = fragment.partition('&')
            if group in {g['name'] for g in source.get('proxy-groups', [])}:
                return head + '#PROXY' + (separator + options if separator else '')
        return value

    desired = remap(desired)
    # Local adapter and fake-IP settings remain device-owned. DNS resolvers and
    # public routing policy come from the subscription, without stale fallbacks.
    for key in ['listen', 'ipv6', 'enhanced-mode', 'fake-ip-range', 'fake-ip-range6']:
        if key in base:
            desired[key] = deepcopy(base[key])
    desired['fake-ip-filter'] = list(dict.fromkeys(
        base.get('fake-ip-filter', []) + desired.get('fake-ip-filter', [])))
    desired.setdefault('nameserver-policy', {}).update(deepcopy(base.get('nameserver-policy', {})))
    return desired, base
