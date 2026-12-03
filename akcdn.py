#!/usr/bin/env python3
"""AKCDN user-panel provisioning and the separately scoped open whitelist API."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import urllib.error
import urllib.request

PANEL = 'https://cdnapi.akile.ai/api'
OPEN = PANEL + '/open'


class APIError(RuntimeError):
    pass


class API:
    def __init__(self, token, panel=False):
        if not token:
            raise ValueError('需要 AKCDN_SESSION_TOKEN（创建）或 AKCDN_API_KEY（开放接口）')
        self.base = PANEL if panel else OPEN
        self.headers = ({'Authorization': 'Bearer ' + token} if panel else {'X-API-Key': token})
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(self, method, path, body=None):
        raw = None if body is None else json.dumps(body, ensure_ascii=False).encode('utf-8')
        request = urllib.request.Request(self.base + path, data=raw, method=method,
            headers={**self.headers, 'Content-Type': 'application/json', 'User-Agent': 'Mozilla/5.0'})
        try:
            with self.opener.open(request, timeout=25) as response:
                result = json.load(response)
        except urllib.error.HTTPError as error:
            raise APIError(f'AKCDN {method} {path}: HTTP {error.code}；未打印凭据或响应正文') from None
        return result.get('data', result) if isinstance(result, dict) else result


def source_ipv4(value):
    network = ipaddress.ip_network(value if '/' in value else value + '/32', strict=False)
    if network.version != 4 or network.prefixlen != 32:
        raise ValueError('每条转发白名单只允许一个 IPv4 /32')
    return str(network)


def validate(settings):
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,40}', settings['deployment_tag']):
        raise ValueError('deployment_tag 只允许字母、数字、下划线和短横线')
    if ipaddress.ip_address(settings['target_ipv4']).version != 4:
        raise ValueError('转发目标必须是新 VPS 的 IPv4')
    entry = settings['entry_host']
    if not re.fullmatch(r'[A-Za-z0-9.-]+', entry):
        raise ValueError('entry_host 必须是入口域名或 IPv4')
    if int(settings['node_id']) <= 0:
        raise ValueError('需要有效的 AKCDN node_id')
    labels = set()
    if not settings.get('clients'):
        raise ValueError('至少需要一个客户端出口 IPv4')
    for client in settings['clients']:
        if not client['label'] or len(client['label']) > 30 or client['label'] in labels:
            raise ValueError('客户端 label 必须唯一，且不超过 30 个字符')
        labels.add(client['label'])
        source_ipv4(client['ipv4'])
    return settings


def expected_rules(settings):
    validate(settings)
    for client in settings['clients']:
        for protocol, port, label in [('udp', 8443, 'HY2'), ('tcp', 443, 'VLESS')]:
            yield {'name': f"onekey/{settings['deployment_tag']}/{client['label']}/{label}",
                'node_id': int(settings['node_id']), 'protocol': protocol,
                'proxy_protocol': False, 'receive_proxy_protocol': False,
                'entry_whitelist': source_ipv4(client['ipv4']),
                'targets': [{'host': settings['target_ipv4'], 'port': port, 'weight': 1}],
                'enabled': True}, client['label']


def equivalent(rule, wanted):
    return (rule.get('node_id') == wanted['node_id']
        and rule.get('protocol') == wanted['protocol']
        and source_ipv4(rule.get('entry_whitelist', '0.0.0.0')) == wanted['entry_whitelist']
        and [(t.get('host'), int(t.get('port', 0))) for t in rule.get('targets', [])]
            == [(t['host'], t['port']) for t in wanted['targets']]
        and rule.get('enabled') is True and not rule.get('proxy_protocol')
        and not rule.get('receive_proxy_protocol'))


def provision(api, settings):
    """Create only uniquely named owned rules; preserve existing conflicting entries."""
    validate(settings)
    nodes = api.request('GET', '/nodes/available')
    if not any(n.get('id') == int(settings['node_id']) for n in nodes):
        raise ValueError('指定的 AKCDN 节点不在当前账号可用节点中')
    current = api.request('GET', '/rules')
    created, manifest = [], []
    try:
        for wanted, label in expected_rules(settings):
            matching = [r for r in current if r.get('name') == wanted['name']]
            if len(matching) > 1:
                raise ValueError('发现同名转发规则，请人工核对，未覆盖')
            if matching:
                rule = matching[0]
                if not equivalent(rule, wanted):
                    raise ValueError('已有同名转发的目标或白名单不同，未覆盖：' + wanted['name'])
            else:
                suggestion = api.request('GET', f"/ports/suggest?node_id={wanted['node_id']}")
                payload = {**wanted, 'listen_port': int(suggestion['port'])}
                try:
                    response = api.request('POST', '/rules', payload)
                except (OSError, APIError):
                    # A timed-out POST may already have succeeded. Reconcile by stable name.
                    observed = api.request('GET', '/rules')
                    recovered = [r for r in observed if r.get('name') == wanted['name'] and equivalent(r, wanted)]
                    if len(recovered) != 1:
                        raise
                    response = recovered[0]
                if isinstance(response, dict) and response.get('id') is not None:
                    created.append(int(response['id']))
                observed = api.request('GET', '/rules')
                matches = [r for r in observed if r.get('name') == wanted['name'] and equivalent(r, wanted)]
                if len(matches) != 1:
                    raise APIError('转发创建后的回读校验未通过')
                rule = matches[0]
                if int(rule['id']) not in created:
                    created.append(int(rule['id']))
                current = observed
            manifest.append({'id': int(rule['id']), 'label': label, 'protocol': wanted['protocol'],
                'entry_host': settings['entry_host'], 'listen_port': int(rule['listen_port']),
                'source_ipv4': wanted['entry_whitelist'], 'target_ipv4': settings['target_ipv4'],
                'target_port': wanted['targets'][0]['port']})
        return {'deployment_tag': settings['deployment_tag'], 'target_ipv4': settings['target_ipv4'],
                'group_label': settings.get('group_label', '中转-IPv4'), 'rules': manifest}
    except Exception:
        # Roll back only records created during this invocation, never existing user rules.
        for rule_id in reversed(created):
            try:
                api.request('DELETE', f'/rules/{rule_id}')
            except (OSError, APIError):
                pass
        raise


def update_whitelist(api, rule_ids, address):
    wanted = source_ipv4(address)
    by_id = {int(r['id']): r for r in api.request('GET', '/rules')}
    if any(int(rule_id) not in by_id for rule_id in rule_ids):
        raise ValueError('规则不属于当前 API Key 可访问范围，未修改任何白名单')
    changed = []
    for rule_id in rule_ids:
        rule_id = int(rule_id)
        if source_ipv4(by_id[rule_id].get('entry_whitelist') or '0.0.0.0') == wanted:
            continue
        api.request('PUT', f'/rules/{rule_id}/entry-whitelist', {'entry_whitelist': wanted})
        changed.append(rule_id)
    observed = {int(r['id']): r for r in api.request('GET', '/rules')}
    if any(source_ipv4(observed[int(i)]['entry_whitelist']) != wanted for i in rule_ids):
        raise APIError('白名单更新后的回读校验失败')
    return {'changed_rule_ids': changed, 'source_ipv4': wanted}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=['plan', 'create', 'list', 'whitelist'])
    parser.add_argument('--config', type=Path)
    parser.add_argument('--output', type=Path, default=Path('relay-manifest.local.json'))
    parser.add_argument('--source-ip')
    parser.add_argument('--rule-id', action='append', type=int)
    args = parser.parse_args()
    if args.command in {'plan', 'create'}:
        if not args.config:
            parser.error('需要 --config relay.local.json')
        settings = json.loads(args.config.read_text(encoding='utf-8'))
        if args.command == 'plan':
            print(json.dumps([r for r, _ in expected_rules(settings)], ensure_ascii=False, indent=2))
            return
        result = provision(API(os.environ.get('AKCDN_SESSION_TOKEN'), panel=True), settings)
        args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        args.output.chmod(0o600)
        print(json.dumps({'ok': True, 'rule_count': len(result['rules']), 'manifest': str(args.output)}))
    else:
        api = API(os.environ.get('AKCDN_API_KEY'))
        if args.command == 'list':
            print(json.dumps(api.request('GET', '/rules'), ensure_ascii=False, indent=2))
        else:
            if not args.source_ip or not args.rule_id:
                parser.error('需要 --source-ip 和至少一个 --rule-id')
            print(json.dumps(update_whitelist(api, args.rule_id, args.source_ip), ensure_ascii=False))


if __name__ == '__main__':
    main()
