# Mihomo-onekey（v2 通用可复现 VPN 部署体系）

面向 **Debian 12 / 13（amd64 / arm64）** 的可复现个人 VPN 节点部署、现网治理、SQLite WAL 一致性备份与多机聚合 Mihomo/Clash 订阅工具集。

- **零第三方依赖**：本地控制端仅需 **Python 3.11+（标准库）+ OpenSSH**，原生支持 Windows PowerShell、macOS 与 Linux，无需 WSL。
- **生产级安全基线**：管理面板默认仅监听 `127.0.0.1`（通过 SSH 隧道访问），执行前自动校验 `sshd AllowTcpForwarding` 防锁死；默认关闭残留永久管理员 API Token；开启订阅频率限制；`nftables` 默认丢弃策略（支持 `extra_udp_ports: [443]` 兼容共享端口中转）+ 单一 `Fail2Ban` 规则 + `BBR/FQ` + `nf_conntrack_max=65536`（含 `/etc/modules-load.d/nf_conntrack.conf` 与重启持久化保障）+ 单一 `journald` 容量限额 + `apt-daily*.timer` 自动安全更新。
- **配置生效强断言**：内置 Xray `26.x+` Hysteria2 字段规范化（自动将易错简写修正为 `initConnectionReceiveWindow` / `maxConnectionReceiveWindow`），部署后执行 `xray run -test` + `xray run -dump` 校验，失败自动从变更前 SQLite 快照回滚。
- **WAL 一致性备份与演练**：每日定时使用 Python `sqlite3.Connection.backup()` 在线备份（杜绝直接复制 WAL 模式主库损坏风险）并校验 `PRAGMA integrity_check` 与 SHA256，支持一键拉取异机副本和离线恢复演练。
- **面板与聚合订阅解耦**：支持保留 3x-ui 面板的同时，从本地多机清单独立生成聚合版 Mihomo/Clash 配置（支持直连 IPv4/IPv6 + 多中转 `fallback` + Fake-IP DoH + Tailscale/国内直连）。

---

## AI 引导部署提示词

可直接将以下提示词发给 AI，让其按本仓库规范接管旧机或部署新机：

```text
请先阅读 https://github.com/Yaro-lu/Mihomo-onekey 的 README.md、docs/ARCHITECTURE.md、docs/DEPLOYMENT.md、docs/RELAY_AND_MULTINODE.md 和 docs/BACKUP_AND_RESTORE.md，再实际执行部署或接管并完成验收。

1. 明确区分“接管已有服务器”还是“部署全新 Debian 12/13 VPS”，以及是否包含“第三方端口转发”或“自建中转服务器”。先通过 SSH 只读检查目标机，不要把本地电脑当作 VPN 服务器。
2. 已有服务器：先执行 `python remote.py backup` 拉取 SQLite WAL 在线一致性备份，再执行 `python remote.py deploy --dry-run` 预检，禁止直接覆盖现有账号、密钥、订阅与证书。
3. 全新落地 VPS：按 `versions.lock.json` 固定版本运行 `scripts/bootstrap_fresh_vps.sh`（通过运行时环境变量传入 `CF_Token`/`CF_Account_ID` 签发 Cloudflare DNS-01 通配符证书），再复制 `config/node.example.json` 为 `config/node.local.json` 并运行 `python remote.py deploy`。
4. 转发/中转层：第三方转发若采用共享单端口 TCP+UDP 指向落地 `443`，必须在落地机保留并启用 `HY2-443`（`UDP 443`，`exclude_from_sub=1`，密码与 `8443` 一致）并在防火墙放行 `UDP 443`；自建中转机优先使用 `templates/relay/` 中的 `realm` 四层透明转发（不解密，证书仅留落地机）。客户端 `fallback` 组必须配置 `lazy: false`、`interval: 60`。
5. 严格收口管理面：确认 SSH 端口转发可用后，面板仅监听 `127.0.0.1`，防火墙不放行管理端口；开启订阅限速，禁用无用的永久管理员 Token。
6. 强制验收：运行 `python remote.py verify`，确保 `xray run -test` 与 `xray run -dump` 中 `initConnectionReceiveWindow / maxConnectionReceiveWindow` 均非 0、`nftables` / `BBR+FQ` / `nf_conntrack_max`（重启持久）/ `Fail2Ban` / `journald` / `vpn-backup.timer` 全部通过；再从真实客户端网络验证直连与中转的 TCP+UDP 双向连通和出口 IP。
7. 所有真实 IP、域名、UUID、私钥、Cloudflare Token、数据库备份与生成的订阅只保存在本地 gitignored 路径，严禁提交到 GitHub。
```

---

## 快速上手（Windows PowerShell / macOS / Linux）

### 1. 只读体检任意服务器

```bash
python remote.py verify --target <ssh-alias-or-root@ip>
```

### 2. 拉取 SQLite WAL 一致性备份并做离线恢复演练

```bash
python remote.py backup --target <ssh-alias> --output out/backups
python remote.py restore-drill --archive out/backups/<backup-file>.tar.gz
```

### 3. 声明式落地 OS 基线与 3x-ui/Xray 纠偏

复制 `config/node.example.json` 为 `config/node.local.json`（已被 `.gitignore` 忽略），填入目标机参数：

```bash
# 先预检（不改动服务器）
python remote.py deploy --target <ssh-alias> --config config/node.local.json --dry-run

# 正式落地 + 自动运行 verify 验收（失败自动回滚 x-ui.db）
python remote.py deploy --target <ssh-alias> --config config/node.local.json
```

### 4. 通过 SSH 隧道安全访问 3x-ui 管理面板

```bash
python remote.py tunnel --target <ssh-alias> --local-port 49258 --remote-port 49258
```

### 5. 生成多机聚合 Mihomo/Clash 配置

复制 `config/inventory.example.json` 为 `config/inventory.local.json`，填入一台或多台服务器与中转信息：

```bash
python remote.py build-sub --inventory config/inventory.local.json --output out/Mihomo.yaml
```

---

## 本地测试与安全扫描

```bash
python -m unittest discover -s tests -v
python tests/check_secrets.py
```

---

## 文档索引

- [架构设计与安全护栏](docs/ARCHITECTURE.md)
- [新机部署与旧机接管指南](docs/DEPLOYMENT.md)
- [落地 VPS + 转发/中转服务器部署指南](docs/RELAY_AND_MULTINODE.md)
- [SQLite WAL 一致性备份与恢复演练](docs/BACKUP_AND_RESTORE.md)
