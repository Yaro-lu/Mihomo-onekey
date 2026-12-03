#!/usr/bin/python3
"""Serve the VPN profile and its refreshed lists through existing private URLs."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path('/etc/vpn-subscription')
RULE_NAMES = {'meta-private', 'meta-ai-cn', 'meta-ai-global', 'meta-cn',
              'meta-proxy', 'meta-telegramcidr', 'meta-cncidr'}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlsplit(self.path)
        if parsed.path not in {'/subscription', '/company'}:
            self.send_error(404)
            return
        query = parse_qs(parsed.query, keep_blank_values=True)
        name = query.get('rules', [None])
        if query:
            if set(query) != {'rules'} or len(name) != 1 or name[0] not in RULE_NAMES:
                self.send_error(404)
                return
            filename, content_type = name[0] + '.list', 'text/plain; charset=utf-8'
        else:
            filename, content_type = 'base.yaml', 'text/yaml; charset=utf-8'
        current = ROOT / 'routing-current'
        # Preserve compatibility with other tools that update base.yaml atomically.
        source = ((current / filename) if query else (ROOT / filename))
        try:
            body = source.read_bytes()
        except OSError:
            self.send_error(503)
            return
        self.send_response(200)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        if not query:
            self.send_header('profile-update-interval', '6')
            self.send_header('Content-Disposition', 'attachment; filename="SG-WAP-VPN.yaml"')
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == '__main__':
    ThreadingHTTPServer(('127.0.0.1', 18081), Handler).serve_forever()
