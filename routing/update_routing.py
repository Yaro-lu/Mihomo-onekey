#!/usr/bin/env python3
"""Refresh all rule lists as one generation; failed downloads leave service intact."""
import argparse
import concurrent.futures
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import urllib.request
import yaml
from routing import SOURCES, UPSTREAM, compile_profile
from clients import client_profile


def fetch_all():
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def fetch(name):
        request = urllib.request.Request(UPSTREAM + SOURCES[name][0],
                                         headers={'User-Agent': 'VPN-rule-refresh/1.0'})
        with opener.open(request, timeout=45) as response:
            body = response.read(8 * 1024 * 1024 + 1)
        if len(body) > 8 * 1024 * 1024:
            raise ValueError('Oversized rule list')
        return name, body.decode('utf-8-sig')
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        return dict(pool.map(fetch, SOURCES))


def write_file(path, text, mode=0o644):
    path.write_text(text, encoding='utf-8')
    path.chmod(mode)


def update(root, source_directory=None, publish=True):
    settings = json.loads((root / 'routing-settings.json').read_text(encoding='utf-8'))
    reference = json.loads((root / 'reference-rules.json').read_text(encoding='utf-8'))['rules']
    base = yaml.safe_load((root / 'base.yaml').read_text(encoding='utf-8'))
    texts = ({n: (source_directory / (n + '.list')).read_text(encoding='utf-8') for n in SOURCES}
             if source_directory else fetch_all())
    config, lists, stats = compile_profile(base, reference, texts, settings['subscription_url'])
    # Reject a generation if either client export cannot be rendered safely.
    for client in ['mihomo', 'shadowrocket']:
        client_profile(config, client)
    body = yaml.safe_dump(config, allow_unicode=True, sort_keys=False)
    digest = hashlib.sha256((body + json.dumps(lists, sort_keys=True)).encode()).hexdigest()
    generations = root / 'routing-generations'
    generations.mkdir(mode=0o755, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix='.stage-', dir=generations))
    try:
        stage.chmod(0o755)
        write_file(stage / 'base.yaml', body)
        for name, text in lists.items():
            write_file(stage / (name + '.list'), text)
        stats.update(generation=digest, refreshed_at=datetime.datetime.now(
            datetime.timezone.utc).isoformat())
        write_file(stage / 'status.json', json.dumps(stats, ensure_ascii=False, indent=2) + '\n')
        dest = generations / digest
        if dest.exists():
            shutil.rmtree(stage)
        else:
            stage.rename(dest)
        if publish:
            link = root / '.routing-current-new'
            link.unlink(missing_ok=True)
            link.symlink_to(dest.relative_to(root), target_is_directory=True)
            os.replace(link, root / 'routing-current')
            for filename in ['base.yaml', 'company.yaml']:
                link = root / ('.' + filename + '.routing-new')
                link.unlink(missing_ok=True)
                link.symlink_to('routing-current/base.yaml')
                os.replace(link, root / filename)
            # Retain several generations for rollback without unbounded disk growth.
            old = sorted((p for p in generations.iterdir() if p.is_dir() and not p.name.startswith('.')),
                         key=lambda p: p.stat().st_mtime, reverse=True)
            keep = {dest, *old[:4]}
            for candidate in old:
                if candidate not in keep:
                    shutil.rmtree(candidate)
            status = root / '.routing-status-new'
            write_file(status, json.dumps(stats, ensure_ascii=False, indent=2) + '\n')
            os.replace(status, root / 'routing-status.json')
        return stats
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', type=Path, default=Path('/etc/vpn-subscription'))
    parser.add_argument('--sources', type=Path)
    parser.add_argument('--prepare-only', action='store_true')
    args = parser.parse_args()
    with (args.root / '.routing-update.lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            stats = update(args.root, args.sources, not args.prepare_only)
        except Exception as error:
            # Do not leak credential-bearing provider URLs into the journal.
            print(json.dumps({'ok': False, 'error': type(error).__name__,
                              'error_position': getattr(error, 'position', None),
                              'character_code': getattr(error, 'character', None),
                              'previous_generation_retained': True}))
            raise SystemExit(1)
        print(json.dumps({'ok': True, **stats}, ensure_ascii=False))


if __name__ == '__main__':
    main()
