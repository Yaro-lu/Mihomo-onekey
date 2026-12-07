#!/usr/bin/python3
"""Serve the VPN profile and its refreshed lists through existing private URLs."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from functools import lru_cache
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
import yaml
from clients import classical_list, client_profile

ROOT = Path('/etc/vpn-subscription')
RULE_NAMES = {'meta-private', 'meta-ai-cn', 'meta-ai-global', 'meta-cn',
              'meta-proxy', 'meta-telegramcidr', 'meta-cncidr'}


@lru_cache(maxsize=24)
def rendered(path, mtime_ns, size, kind):
    # The resolved path pins a generation; stat fields invalidate relay edits.
    text = Path(path).read_text(encoding='utf-8')
    if kind.startswith('rules:'):
        return classical_list(text, kind.split(':')[1]).encode()
    return yaml.safe_dump(client_profile(yaml.safe_load(text), kind),
                          allow_unicode=True, sort_keys=False).encode()


class Handler(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.do_GET(head=True)

    def do_GET(self, head=False):
        parsed = urlsplit(self.path)
        if parsed.path not in {'/subscription', '/company'}:
            self.send_error(404)
            return
        query = parse_qs(parsed.query, keep_blank_values=True)
        if any(len(value) != 1 for value in query.values()):
            self.send_error(404)
            return
        name = query.get('rules', [None])[0]
        is_rules = name is not None
        client = query.get('client', [None])[0]
        format_ = query.get('format', [None])[0]
        if (set(query) - {'rules', 'client', 'format'} or
                (is_rules and (name not in RULE_NAMES or client is not None or format_ not in [None, 'classical'])) or
                (not is_rules and (format_ is not None or client not in [None, 'mihomo', 'flclash', 'shadowrocket']))):
            self.send_error(404)
            return
        client = client or ('shadowrocket' if 'shadowrocket' in self.headers.get('User-Agent', '').lower() else 'mihomo')
        if client == 'flclash':
            client = 'mihomo'
        filename = name + '.list' if is_rules else 'base.yaml'
        content_type = 'text/plain; charset=utf-8' if is_rules else 'text/yaml; charset=utf-8'
        current = ROOT / 'routing-current'
        # Preserve compatibility with other tools that update base.yaml atomically.
        source = ((current / filename) if is_rules else (ROOT / filename)).resolve()
        try:
            info = source.stat()
            if is_rules and format_ is None:
                body = source.read_bytes()
            else:
                kind = ('rules:ipcidr' if name in {'meta-cncidr', 'meta-telegramcidr'} else 'rules:domain') if is_rules else client
                body = rendered(str(source), info.st_mtime_ns, info.st_size, kind)
        except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError):
            self.send_error(503)
            return
        self.send_response(200)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Vary', 'User-Agent')
        if not is_rules:
            self.send_header('profile-update-interval', '6')
            self.send_header('Content-Disposition', f'attachment; filename="WAP-{client}.yaml"')
            self.send_header('X-WAP-Client', client)
        self.end_headers()
        if not head:
            self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == '__main__':
    ThreadingHTTPServer(('127.0.0.1', 18081), Handler).serve_forever()
