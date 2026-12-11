# 架构设计与工程护栏

## 一、四层解耦设计

1. **OS 安全与网络基线层（`templates/os/`）**
   - `99-vpn.conf` + `/etc/modules-load.d/nf_conntrack.conf`：开启 `BBR + FQ`、16 MiB TCP/UDP 缓冲区、`tcp_mtu_probing=1`、`tcp_slow_start_after_idle=0`、`tcp_notsent_lowat=131072`、`tcp_fastopen=3` 与 `net.netfilter.nf_conntrack_max = 65536`；通过开机预加载 `nf_conntrack` 模块并在 `vpn-firewall` 末尾重放 `sysctl`，彻底避免重启后回落 `8192`。
   - `vpn-egress-fq`：自动探测默认出站网卡名应用 `tc qdisc fq`（不写死 `eth0`）。
   - `vpn-firewall`：基于 `nftables` 的 `inet vpn_guard` 表（默认 `policy drop`），支持 IPv4/IPv6 与 `extra_udp_ports`（如共享端口中转所需的 `UDP 443`）；当面板 `web_listen` 为 `127.0.0.1` 时自动排除管理端口。
   - `99-vpn-sshd.local`：单一权威 Fail2Ban SSH 规则（`maxretry=3 / findtime=1h / bantime=24h`），部署时自动清理历史冲突 drop-in，避免按字母序相互覆盖。
   - `99-size-limit.conf`：单一权威 `journald` 上限配置（默认 `80M / 500M keep-free / 14day`），清理冲突的 `99-size.conf`。
   - `apt-daily*.timer`：确保 Debian 安全自动更新定时器未被 `masked`。

2. **证书自动化层（`scripts/bootstrap_fresh_vps.sh`）**
   - 使用 `acme.sh` + Cloudflare DNS-01（`dns_cf`，作用域 `CF_Token`）签发 EC-384 通配符证书，不依赖 80 端口，适用于含 NAT 或特殊线路的任意机房。
   - 自动配置 `--reloadcmd` 在续期后重启 `x-ui`。

3. **代理内核与面板层（3x-ui + Xray 26.x+）**
   - 标准双协议组合：**TCP 443 (`VLESS + XTLS-Vision + Reality`)** + **UDP 8443 (`Hysteria2` TLS 1.3 + BBR)**。
   - 自动规范化 Xray `26.x+` 的 QUIC 连接窗口字段为 `initConnectionReceiveWindow` / `maxConnectionReceiveWindow`，避免简写字段被内核静默忽略导致解析为 `0`。
   - 默认保留 3x-ui，先做配置声明化与可恢复演练，不把“多机聚合订阅”与“去面板”强绑定。

4. **独立订阅编排层（`vpn_onekey/render.py` + `templates/clash/clash-base.yaml`）**
   - 从本地 `inventory.local.json` 读取一台或多台节点（直连 IPv4/IPv6 + 可选多运营商中转），统一生成聚合版 Mihomo/Clash YAML（Fake-IP + DoH + Tailscale/国内直连 + `lazy: false / interval: 60` 的中转 `fallback` 组）。
   - Hysteria2 节点不写入固定 `up/down` 速率，使 Mihomo 默认走 BBR，与 Xray 原生 Hysteria2 拥塞控制一致。
   - 自建中转服务器架构与第三方端口转发接入细节见 [docs/RELAY_AND_MULTINODE.md](RELAY_AND_MULTINODE.md)。

---

## 二、生产级安全与可靠性护栏

| 护栏 | 实现机制 |
|---|---|
| **防锁死校验** | 仅当 `sshd -T` 确认 `AllowTcpForwarding` 为 `yes/local` 时，才允许把面板收口至 `127.0.0.1`。 |
| **变更前快照 + 自动回滚** | `remote_apply.py` 改动前先用 SQLite 在线备份接口生成回滚快照；若 `xray run -test` 或 `run -dump` 校验失败，自动还原 `x-ui.db` 并重启服务。 |
| **静默配置失效检测** | 不只检查服务启动与 `-test`，还解析 `xray run -dump` 断言连接级 QUIC 窗口非 0。 |
| **版本锁定** | `versions.lock.json` 固定 3x-ui 与 Xray 版本，引导脚本支持 SHA256 校验。 |
| **防泄密与防真实 IP 入库** | `.gitignore` 屏蔽 `out/`、`*.local.*`、`*.db*`、`*.pem`、`*.tar.gz`；CI 与本地均执行 `tests/check_secrets.py` 扫描私钥、Token、UUID 与非文档公网 IP。 |
