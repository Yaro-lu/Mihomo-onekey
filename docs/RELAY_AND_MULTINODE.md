# 落地 VPS + 转发/中转服务器部署指南

本文档面向「**1 台（或多台）落地 VPS + 可选第三方端口转发 / 自建中转服务器**」的完整部署与排障，已整合现网实测总结出的全部关键坑点。

---

## 一、总体拓扑与选型建议

```text
                    ┌─ 直连路径 ──────────────────────────────────────────┐
                    │                                                     ▼
客户端 (Mihomo/     │                                              落地 VPS (Debian 12/13)
FlClash / Shadow-) ─┼─ 路径 A：第三方端口转发 (如 10X/AKCDN) ───────►  TCP 443: VLESS Reality
                    │                                                UDP 8443: Hysteria2
                    └─ 路径 B：自建中转服务器 (realm 四层透明转发) ──►  UDP 443:  Hysteria2 (共享端口转发后端)
```

### 两种中转方式的对比与推荐

| 方式 | 核心原理 | 优点 | 注意事项 |
|---|---|---|---|
| **方式 A：第三方端口转发面板**（如 10X / AKCDN） | 厂商提供专线入口 IP + 端口映射至落地机 | 免维护中转系统、通常带多运营商优化线路 | 常见 **IP 白名单限制** 与 **单端口同时转发 TCP+UDP**；必须核对 UDP 目标端口是落地的 `8443` 还是 `443` |
| **方式 B：自建中转服务器（推荐 `realm` 四层透明转发）** | 中转机只做 TCP/UDP 透传，**不解密**流量 | 端到端加密仍在“客户端 ↔ 落地机”之间；证书、UUID、Reality 密钥只在落地机维护一份；资源占用极低 | 中转机同样需要做好 OS 基线（`BBR+FQ`、16 MiB UDP 缓冲、`nf_conntrack_max=65536` + 开机预加载模块、`nftables` 防火墙） |

> **核心原则：中转层尽量只做四层透明转发（TCP + UDP 透传），不要在中转机重复做 TLS/协议加解密。** 这样更换落地机或增减中转机时，只需改转发目标 IP，不用重签证书或改用户密钥。

---

## 二、标准部署顺序（严格按顺序，避免排障混乱）

### 第 1 步：先部署并单独验收落地 VPS

1. 按 [docs/DEPLOYMENT.md](DEPLOYMENT.md) 完成落地机引导（固定版本 3x-ui + Cloudflare DNS-01 通配符证书）和基线加固（`python remote.py deploy`）。
2. 在落地机配置协议入口：
   - **TCP 443**：`VLESS + XTLS-Vision + Reality`（直连与中转共用）。
   - **UDP 8443**：`Hysteria2`（TLS 1.3 + BBR，直连与分离端口中转使用）。
   - **UDP 443**（**使用共享端口转发时必配**）：第二个 `Hysteria2` 入站，复用与 `8443` 完全相同的 `auth` 密码、证书与 QUIC 参数（必须使用全称 `initConnectionReceiveWindow` / `maxConnectionReceiveWindow`），在 3x-ui 中勾选 `exclude_from_sub = 1`（仅作转发后端，不重复出现在直连订阅中）。
   - 确保 `config/node.local.json` 中 `protocols.hysteria2.extra_udp_ports` 包含 `[443]`，使 `nftables` 同时放行 `UDP 443` 与 `UDP 8443`。
3. 在落地机执行 `python remote.py verify --target <landing-alias>`，确认 **22/22 全部通过**（含重启后复测 `nf_conntrack_max=65536` 持久生效）。
4. 先用客户端**直连落地机**确认 VLESS 和 HY2 均能正常访问目标网站，再接入中转。

---

### 第 2 步：部署转发/中转层

#### 场景 A：使用第三方端口转发（如 10X / AKCDN）

配置转发规则前，先明确该转发平台支持哪种端口模式：

1. **分离端口模式（优先，最清晰）**：
   - `中转 TCP 端口 A` → `落地 IPv4:443`（VLESS）
   - `中转 UDP 端口 B` → `落地 IPv4:8443`（Hysteria2）
2. **共享单端口 TCP+UDP 模式**：
   - `中转端口 P (TCP+UDP)` → `落地 IPv4:443`
   - 落地机侧 `TCP 443` 自动进入 VLESS Reality，`UDP 443` 自动进入 `HY2-443` 入站。
   - **切勿因看到 `HY2-443` 标记了 `exclude_from_sub=1` 或平时流量小而将其停用/删除**，否则所有共享端口的 HY2 中转会立刻超时。

如果厂商启用了**来源 IP 白名单**（例如按家庭宽带/移动/联通/电信分别建了不同端口）：
- 在订阅中为每条运营商线路保留独立节点名称前缀（如 `10X-V-*` / `10X-H-*`），统一交给客户端的 `fallback` 组自动切换。

#### 场景 B：自建第二台中转 VPS（基于 `realm` 四层透明转发）

仓库已提供开箱即用的模板：[templates/relay/realm.toml.example](../templates/relay/realm.toml.example) 与 [templates/relay/realm.service](../templates/relay/realm.service)。

1. **中转机先套用同样的内核与安全基线**：
   - 安装 `/etc/modules-load.d/nf_conntrack.conf`（写入 `nf_conntrack`）和 `/etc/sysctl.d/99-vpn.conf`（`bbr`、`fq`、16 MiB 缓冲、`nf_conntrack_max=65536`）。
   - 部署 `vpn-egress-fq.service` 确保中转机出站网卡也是 `fq`。
   - 部署 `nftables` 防火墙（默认 `drop`），只放行 SSH 端口和规划好的中转监听端口（例如 `TCP 14430`、`UDP 18443`），**并在防火墙脚本末尾重放 `sysctl -q -p /etc/sysctl.d/99-vpn.conf`**。
   - 开启 SSH 仅密钥登录、单一 `Fail2Ban` 规则、单一 `journald` 限额以及 `apt-daily*.timer` 安全更新。
2. **安装固定版本 `realm`（带 SHA256 校验）并配置转发**：
   - 参考 `templates/relay/realm.toml.example`，写入 `/etc/realm/config.toml`：
     - 监听 `0.0.0.0:14430`（TCP）→ 转发至 `落地IPv4:443`
     - 监听 `0.0.0.0:18443`（TCP+UDP 或纯 UDP）→ 转发至 `落地IPv4:8443`
   - 安装 `templates/relay/realm.service` 至 `/etc/systemd/system/realm.service`（权限 `0644`），执行 `systemctl enable --now realm`。
3. **验证中转机到落地机链路**：
   - 在中转机上实测到落地机的延迟与丢包（`ping` / TCP `443` 握手 / UDP `8443` 连通性）。

---

### 第 3 步：更新订阅配置与 `fallback` 策略

无论使用 3x-ui 内置订阅还是本仓库的独立聚合器（`python remote.py build-sub`）：

1. **所有中转入口 IP 与落地 IP/域名必须写进 `DIRECT` 规则**（如 `IP-CIDR,198.51.100.20/32,DIRECT,no-resolve`），避免代理回环。
2. **中转 `fallback` 策略组必须关闭 `lazy`**：
   ```yaml
   - name: 10X-HY2
     type: fallback
     hidden: true
     include-all: true
     filter: "10X-H-"
     url: https://1.1.1.1/cdn-cgi/trace
     interval: 60
     timeout: 4000
     lazy: false
     max-failed-times: 1
     expected-status: "200-399"
   ```
   - `lazy: false` + `interval: 60` 可确保客户端在切换网络（家庭宽带 ↔ 手机热点/移动网络）或服务器重启后，即使当前未选中该组，后台也会自动切到白名单匹配的可用入口，避免测速出现“假超时”。
3. **Hysteria2 客户端节点不要填固定 `up/down`**：留空让 Mihomo 默认走 BBR，与 Xray 原生 Hysteria2 保持一致。

---

## 三、端到端验收清单（避免“看着通、实际卡”）

| 验收项 | 验证方法 | 判定标准 |
|---|---|---|
| **落地机持久化** | 重启落地机后运行 `python remote.py verify --target <landing>` | `22/22` 全通过，特别是 `nf_conntrack_max >= 32768` 与 `xray_hy2_quic_windows_parsed = true` |
| **中转 TCP 转发** | 在真实客户端网络用 `curl --noproxy "*"` 对中转 TCP 端口做 TLS 握手（带 Reality SNI） | 正常完成 TLS 握手并返回目标站响应 |
| **中转 UDP 双向回包** | 在真实客户端网络向中转 UDP 端口发送 QUIC 探测包，并在落地机 `tcpdump` 观察 `udp port 443 or 8443` | 落地机收到中转出口发来的 UDP 包，**且客户端本机收到回包** |
| **客户端真实分流** | 分别切换到直连节点、中转 VLESS、中转 HY2 访问 `google.com/generate_204` 与 `api.ipify.org` | 返回 `204/200` 且出口 IP 均为**落地 VPS 的 IP**（不是中转机 IP） |
| **备份与演练** | 运行 `python remote.py backup` 与 `python remote.py restore-drill` | SHA256 校验通过且 SQLite `PRAGMA integrity_check = ok` |

---

## 四、高发坑点速查表

1. **中转 HY2 全部超时，但中转 VLESS 正常**：
   - 先在落地机 `tcpdump` 抓包看中转出口的 UDP 包打到了落地机的 `8443` 还是 `443`。若打到 `443`，检查 `HY2-443` 是否启用、密码是否与 `8443` 一致、`nftables` 是否放行 `UDP 443`。
2. **服务器重启后 `nf_conntrack_max` 回落到 `8192`**：
   - 原因是 `systemd-sysctl` 启动早于 `nf_conntrack` 模块加载。确保已部署 `/etc/modules-load.d/nf_conntrack.conf` 并在 `vpn-firewall` 末尾重放 `sysctl -q -p /etc/sysctl.d/99-vpn.conf`。
3. **HY2 改了连接窗口但测速无变化**：
   - Xray `26.x+` 要求全称 `initConnectionReceiveWindow` / `maxConnectionReceiveWindow`，必须用 `xray run -dump` 确认解析值非 `0`。
4. **FlClash 里中转 `fallback` 组测速显示超时，但选中发流量实际能通**：
   - 检查 `fallback` 组是否误设了 `lazy: true`；改为 `lazy: false`、`interval: 60` 并刷新订阅即可。
5. **Windows 客户端 IPv6 直连节点瞬间报“失败”**：
   - 先检查本机当前网络是否分配了公网 IPv6（没有 IPv6 时瞬间失败属正常行为，不代表服务端 IPv6 故障）。
