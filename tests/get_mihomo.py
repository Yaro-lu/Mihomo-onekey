#!/usr/bin/env python3
import gzip
import hashlib
import json
from pathlib import Path
import platform
import urllib.request

root = Path(__file__).resolve().parents[1]
arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[platform.machine()]
info = json.loads((root / 'tests/mihomo.lock.json').read_text())[arch]
target = root / '.cache/mihomo'
target.parent.mkdir(exist_ok=True)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
raw = opener.open(urllib.request.Request(info['url'], headers={'User-Agent': 'Mihomo-onekey-tests'}), timeout=120).read()
if hashlib.sha256(raw).hexdigest() != info['sha256']:
    raise SystemExit('Mihomo 测试内核校验失败')
target.write_bytes(gzip.decompress(raw))
target.chmod(0o755)
print('Mihomo 测试内核已通过 SHA256 校验')
