#!/usr/bin/env python3
"""Cross-platform SSH controller. Credentials stay in memory or the caller's environment."""
import argparse
import base64
import getpass
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import tarfile
import tempfile
import uuid
import paramiko

ROOT = Path(__file__).resolve().parent


class HostKeyPolicy(paramiko.MissingHostKeyPolicy):
    def __init__(self, fingerprint, accept_new):
        self.fingerprint, self.accept_new = fingerprint, accept_new

    def missing_host_key(self, client, hostname, key):
        observed = 'SHA256:' + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip('=')
        if self.fingerprint and observed != self.fingerprint:
            raise paramiko.SSHException('服务器 SSH 指纹不匹配，连接已停止')
        if not self.fingerprint and not self.accept_new:
            raise paramiko.SSHException('首次连接需要 --fingerprint ' + observed + '，或明确使用 --accept-new-host-key')
        client.get_host_keys().add(hostname, key.get_name(), key)


def connect(args):
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    known = Path.home() / '.ssh' / 'known_hosts'
    if known.exists():
        client.load_host_keys(str(known))
    client.set_missing_host_key_policy(HostKeyPolicy(args.fingerprint, args.accept_new_host_key))
    password = os.environ.get(args.password_env) if args.password_env else None
    if args.ask_password:
        password = getpass.getpass('SSH 密码（不回显，不写入文件）：')
    client.connect(args.host, port=args.port, username=args.user, password=password,
        key_filename=str(args.key) if args.key else None, look_for_keys=True, allow_agent=True,
        timeout=15, auth_timeout=30, banner_timeout=30)
    if args.fingerprint:
        key = client.get_transport().get_remote_server_key()
        actual = 'SHA256:' + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip('=')
        if actual != args.fingerprint:
            client.close()
            raise paramiko.SSHException('SSH 指纹不匹配')
    return client


def execute(client, command, timeout=900):
    command = 'LANG=C.UTF-8 LC_ALL=C.UTF-8 sh -c ' + shlex.quote(command)
    stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
    stdin.close()
    # Read stdout/stderr concurrently: apt output can otherwise fill an SSH channel buffer.
    channel = stdout.channel
    output, errors = bytearray(), bytearray()
    import time
    started = time.monotonic()
    while not channel.exit_status_ready() or channel.recv_ready() or channel.recv_stderr_ready():
        if channel.recv_ready():
            block = channel.recv(65536)
            output.extend(block)
            print(block.decode('utf-8', errors='replace'), end='', flush=True)
        if channel.recv_stderr_ready():
            block = channel.recv_stderr(65536)
            errors.extend(block)
            print(block.decode('utf-8', errors='replace'), end='', flush=True)
        if time.monotonic() - started > timeout:
            channel.close()
            raise TimeoutError('远程命令超过时限；请重新只读检查状态，勿盲目重装')
        time.sleep(.03)
    if channel.recv_exit_status() != 0:
        raise RuntimeError('远程命令失败；现有凭据未输出')
    return bytes(output)


def package():
    stream = io.BytesIO()
    allowed = ['bootstrap.sh', 'deploy.py', 'stack.py', 'relay.py', 'akcdn.py',
               'versions.lock.json', 'requirements-certbot.txt', 'routing', 'config', 'data']
    with tarfile.open(fileobj=stream, mode='w:gz') as archive:
        for name in allowed:
            path = ROOT / name
            archive.add(path, arcname=name, filter=lambda info: None if (
                '__pycache__' in info.name or info.name.endswith('.pyc') or '.local.' in info.name) else info)
    return stream.getvalue()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=['inspect', 'backup', 'deploy', 'relay'])
    parser.add_argument('--host', required=True)
    parser.add_argument('--user', default='root')
    parser.add_argument('--port', type=int, default=22)
    parser.add_argument('--key', type=Path)
    parser.add_argument('--password-env')
    parser.add_argument('--ask-password', action='store_true')
    parser.add_argument('--fingerprint')
    parser.add_argument('--accept-new-host-key', action='store_true')
    parser.add_argument('--config', type=Path)
    parser.add_argument('--manifest', type=Path)
    parser.add_argument('--output', type=Path, default=Path('out'))
    args = parser.parse_args()
    if args.command in {'deploy', 'relay'} and args.user != 'root':
        parser.error('自动部署使用 root；普通用户请先配置明确的 sudo 操作流程')
    client = connect(args)
    try:
        if args.command == 'inspect':
            code = (ROOT / 'inspect_server.py').read_text(encoding='utf-8')
            execute(client, 'python3 -c ' + shlex.quote(code))
            return
        sftp = client.open_sftp()
        directory = '/tmp/mihomo-onekey-' + uuid.uuid4().hex
        sftp.mkdir(directory, mode=0o700)
        try:
            if args.command == 'backup':
                code = (ROOT / 'inspect_server.py').read_text(encoding='utf-8')
                output = directory + '/private-backup.tar.gz'
                execute(client, 'python3 -c ' + shlex.quote(code) + ' --backup ' + shlex.quote(output))
                args.output.mkdir(parents=True, exist_ok=True)
                local = args.output / ('vpn-private-backup-' + uuid.uuid4().hex[:8] + '.tar.gz')
                sftp.get(output, str(local))
                local.chmod(0o600)
                print('私人备份已保存：' + str(local))
                sftp.remove(output)
                return
            if args.command == 'deploy':
                if not args.config:
                    parser.error('需要 --config settings.local.json')
                settings = json.loads(args.config.read_text(encoding='utf-8'))
                if int(settings.get('ssh_port', 22)) != args.port:
                    parser.error('配置中的 ssh_port 必须与本次 SSH 端口一致，防止防火墙断开管理连接')
                raw = package()
                with sftp.open(directory + '/bundle.tar.gz', 'wb') as remote:
                    remote.write(raw)
                with sftp.open(directory + '/settings.local.json', 'w') as remote:
                    remote.write(json.dumps(settings))
                sftp.chmod(directory + '/settings.local.json', 0o600)
                command = 'cd ' + shlex.quote(directory) + ' && tar -xzf bundle.tar.gz && sh bootstrap.sh --config settings.local.json'
                execute(client, command, timeout=1800)
                args.output.mkdir(parents=True, exist_ok=True, mode=0o700)
                for name in ['subscription-url.txt', 'Mihomo.yaml']:
                    sftp.get('/root/vpn-output/' + name, str(args.output / name))
                    (args.output / name).chmod(0o600)
                print('订阅地址和完整配置保存在本机 out 目录，未写入仓库。')
            else:
                if not args.manifest:
                    parser.error('需要 --manifest relay-manifest.local.json')
                for name in ['relay.py', 'stack.py']:
                    sftp.put(str(ROOT / name), directory + '/' + name)
                sftp.put(str(args.manifest), directory + '/relay-manifest.local.json')
                sftp.chmod(directory + '/relay-manifest.local.json', 0o600)
                execute(client, 'python3 ' + shlex.quote(directory + '/relay.py') + ' --manifest '
                        + shlex.quote(directory + '/relay-manifest.local.json'))
        finally:
            # Only the randomly named directory created above is removed.
            execute(client, 'rm -rf -- ' + shlex.quote(directory))
            sftp.close()
    finally:
        client.close()


if __name__ == '__main__':
    main()
