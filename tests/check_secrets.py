#!/usr/bin/env python3
"""Scan publishable files, including the compressed policy snapshot."""
import gzip
from pathlib import Path
import re
import subprocess

root = Path(__file__).resolve().parents[1]
patterns = [r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----',
            r'\bak_[A-Za-z0-9]{24,}\b',
            r'https?://[^\s/"\x27]+/(?:sub/)?[a-f0-9]{24,}(?:[?"\x27\s]|$)',
            r'\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b']
names = subprocess.check_output(['git', 'ls-files', '--cached', '--others', '--exclude-standard'], cwd=root, text=True).splitlines()
failed = []
for name in names:
    path = root / name
    if not path.is_file() or name == 'tests/check_secrets.py':
        continue
    raw = gzip.decompress(path.read_bytes()) if name.endswith('.gz') else path.read_bytes()
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        continue
    for pattern in patterns:
        if re.search(pattern, text, re.I):
            failed.append(name)
            break
if failed:
    raise SystemExit('可能包含凭据，请检查文件（未输出匹配内容）：' + ', '.join(failed))
print(f'已扫描 {len(names)} 个可发布文件，未发现私钥、API Key、订阅令牌或固定用户 UUID。')
