#!/usr/bin/env python3
"""Update only this client's relay rules using its bound physical interface."""
import argparse
import ipaddress
import os
import subprocess
from urllib.parse import urlsplit
import json
from akcdn import API, update_whitelist


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--endpoint', required=True, help='https://VPN服务器IPv4:8443/client-public-ip')
    parser.add_argument('--interface', required=True, help='真实联网接口或其本地 IPv4；禁止填 TUN/Meta')
    parser.add_argument('--rule-id', action='append', type=int, required=True)
    args = parser.parse_args()
    parsed = urlsplit(args.endpoint)
    server = ipaddress.ip_address(parsed.hostname)
    if server.version != 4 or parsed.scheme != 'https' or parsed.path != '/client-public-ip':
        raise SystemExit('出口检测必须使用自己 VPN 服务器的 HTTPS IPv4 检测地址')
    if args.interface.lower().startswith(('tun', 'utun', 'meta', 'tailscale', 'docker', 'veth')):
        raise SystemExit('必须绑定真实上网接口，不能绑定虚拟隧道接口')
    result = subprocess.run(['curl', '--interface', args.interface, '--noproxy', '*', '-4',
        '--connect-timeout', '8', '--max-time', '15', '-fsS', args.endpoint],
        capture_output=True, text=True, timeout=20)
    if result.returncode:
        raise SystemExit('出口检测失败，保留原白名单')
    address = ipaddress.ip_address(result.stdout.strip())
    if address.version != 4 or not address.is_global or address == server:
        raise SystemExit('检测结果不是可用的客户端公网 IPv4，保留原白名单')
    response = update_whitelist(API(os.environ.get('AKCDN_API_KEY')), args.rule_id, str(address))
    print(json.dumps(response, ensure_ascii=False))


if __name__ == '__main__':
    main()
