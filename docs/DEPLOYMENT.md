# 新机部署与旧机接管指南

## 一、部署全新 Debian 12 / 13 VPS

### 1. 准备本地配置
```bash
cp config/node.example.json config/node.local.json
```
编辑 `config/node.local.json`，填入新机的 IPv4、可选 IPv6、子域名与 SSH 连接参数。

### 2. 运行首次引导（安装固定版本 3x-ui + 签发 Cloudflare 通配符证书）
在目标机以 root 运行（敏感凭据仅通过当前会话环境变量传入，不落盘进仓库）：
```bash
export DOMAIN="node.example.com"
export ACME_EMAIL="admin@example.com"
export CF_Token="<scoped-cloudflare-dns-token>"
export CF_Account_ID="<cloudflare-account-id>"
# 可选：填写 versions.lock.json 中锁定的 SHA256
# export XUI_SHA256="<sha256>"

bash scripts/bootstrap_fresh_vps.sh
```

### 3. 在 3x-ui 中创建账号与入站（或从既有备份还原）
通过 SSH 隧道登录面板，配置 VLESS Reality (TCP 443) 与 Hysteria2 (UDP 8443) 入站；若配合共享端口 TCP+UDP 转发，还需配置指向 `UDP 443` 的 Hysteria2 后端入站（详见 [docs/RELAY_AND_MULTINODE.md](RELAY_AND_MULTINODE.md)），或按 [docs/BACKUP_AND_RESTORE.md](BACKUP_AND_RESTORE.md) 从已有节点迁移配置。

### 4. 执行声明式基线与安全收口
```bash
python remote.py deploy --target <ssh-alias> --config config/node.local.json --dry-run
python remote.py deploy --target <ssh-alias> --config config/node.local.json
```
部署结束后会自动调用 `remote.py verify` 输出全项验收报告。

---

## 二、接管已有运行中的服务器

对已在服役的服务器，**禁止直接执行全新安装**，严格按以下顺序操作：

1. **先做只读体检**：
   ```bash
   python remote.py verify --target <ssh-alias>
   ```
2. **先做一致性备份并拉回本地**：
   ```bash
   python remote.py backup --target <ssh-alias> --output out/backups
   python remote.py restore-drill --archive out/backups/<latest>.tar.gz
   ```
3. **预检并幂等对齐配置**：
   ```bash
   python remote.py deploy --target <ssh-alias> --config config/node.local.json --dry-run
   python remote.py deploy --target <ssh-alias> --config config/node.local.json
   ```

---

## 三、完整验收清单（服务端 + 客户端）

- **服务端自动验收**（`python remote.py verify` 全部 `ok: true`）：
  - `x-ui` / `ssh` / `fail2ban` / `vpn-firewall` / `vpn-egress-fq` / `vpn-backup.timer` 均为 `active`
  - `49258` 仅监听 `127.0.0.1` 且未在 `nftables` 放行
  - `BBR + FQ`、`rmem_max >= 16777216`、`nf_conntrack_max >= 32768`
  - `xray run -test` 通过且 `xray run -dump` 中 `initConnectionReceiveWindow / maxConnectionReceiveWindow` 均非 0
  - SQLite `PRAGMA integrity_check = ok`、`install` Token 已禁用、订阅限速开启
  - `Fail2Ban` 生效 `maxretry=3`、`journald` 无覆盖冲突、`apt-daily-upgrade.timer` 已启用、TLS 证书剩余有效期 > 14 天
- **客户端人工验收**（服务端探针无法替代）：
  - SSH 隧道 `python remote.py tunnel --target <ssh-alias>` 可正常打开管理面板
  - 导入订阅后实测直连 IPv4/IPv6 与中转链路的实际吞吐、晚高峰丢包/抖动
  - 实测登录后的 Google / Gemini / AI 服务及国内分流直连均符合预期
