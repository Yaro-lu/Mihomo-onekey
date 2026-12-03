# 部署与接管

本仓库的安装入口只用于全新专用 VPN VPS。接管入口用于读取已有服务与备份，不会自动更换原来的密码、密钥或订阅令牌。

## 新 VPS 的输入

| 输入 | 要求 |
| --- | --- |
| 系统 | Debian 13，使用 systemd |
| 架构 | amd64 或 arm64；完整集成测试目前覆盖 amd64 |
| IPv4 | 实际分配给新 VPS 的公网 IPv4 |
| IPv6 | 可选；必须已配置并能被客户端访问，不能照抄旧服务器地址 |
| SSH | root 用户、真实端口及密码或密钥 |
| 邮箱 | 用于申请和续期订阅 HTTPS 证书 |
| 网络 | 能下载固定的官方发布包、Python 依赖和社区规则 |
| 云防火墙 | 允许实际 SSH 端口，TCP 80/443/8443，UDP 443/8443 |

首次申请 IP 证书需要外部 ACME 验证能够访问 TCP 80。控制面板安全组、上游封端口、运营商 UDP 限制无法由 VPS 内脚本自动消除。申请失败会停止部署并恢复受管配置，不会通过关闭客户端证书校验掩盖问题。

## 执行路径

推荐在控制电脑使用 README 的 `remote.py deploy`。控制器上传仓库必要文件，以 root 执行 `bootstrap.sh`，安装依赖并调用 `deploy.py install`。

也可以先登录 VPS，再执行：

```sh
git clone https://github.com/Yaro-lu/Mihomo-onekey.git
cd Mihomo-onekey
cp config/settings.example.json settings.local.json
# 由 AI 根据实际服务器填写 settings.local.json。
sudo sh bootstrap.sh --config settings.local.json
```

`deploy.py plan --config settings.local.json` 只展示安装参数和固定版本，需要先有 Python 与 PyYAML。不要在现有 VPN 服务器上执行全新安装。检测到已有 Xray、Hysteria 或订阅配置时，脚本会拒绝覆盖；同一项目部署成功后按相同参数重跑，只进行健康检查，不重新生成密钥。

服务与文件：

| 路径或服务 | 用途 |
| --- | --- |
| `/etc/xray/config.json`、`xray.service` | VLESS REALITY 443/TCP |
| `/etc/hysteria/config.json`、`hysteria2.service` | HY2 8443/UDP，BBR，无固定带宽值 |
| `/etc/hysteria/server.crt`、`server.key` | HY2 私有证书，客户端校验 SHA256 指纹 |
| `/etc/vpn-vless-mux/config.json` | 本地 127.0.0.1:19443 multiplex 处理器 |
| `/etc/vpn-subscription/base.yaml` | 完整客户端配置，保留节点和规则 |
| `/usr/local/lib/vpn-subscription/` | 订阅服务、规则合并和更新程序 |
| `/etc/vpn-subscription/routing-current` | 当前完整规则版本的原子链接 |
| `vpn-routing-refresh.timer` | 北京时间 00/06/12/18 点 20 分后随机延迟至多 5 分钟刷新 |
| `vpn-certbot.timer` | 每 6 小时检查订阅 IP 证书续期 |
| `/etc/nginx/sites-available/vpn-subscription` | HTTPS 订阅与 ACME 验证 |
| `/etc/nftables-vpn.conf` | 双栈入站防火墙，保留配置中的 SSH 端口 |
| `/etc/mihomo-onekey/` | 新安装状态与秘密参数，root 私有 |
| `/root/vpn-output/` | 新部署的订阅地址和完整配置，root 私有 |
| `/var/backups/mihomo-onekey/` | 安装或转发发布前的配置备份 |

## 接管现有机器

先运行 `remote.py inspect`，核对系统、版本、服务、监听端口、订阅规则数量、转发候选数量及定时更新状态。再运行 `remote.py backup`，将完整私人备份下载到控制电脑；不把它提交到仓库。

已有服务器可能在别的窗口中继续调整节点参数。任何修改前重新读取现状，只改本次需要的字段。现有服务器没有本仓库的新安装标记时，仍按已有部署处理，不添加标记冒充全新安装。

需要恢复时先保留失败现场：停止本次新增任务，对照备份清单恢复受管配置，使用各服务的配置检查命令，再恢复服务。安装程序在失败时会恢复自己的配置快照；已经安装的系统依赖和 ACME 账户不自动卸载。私人完整备份按同一台服务器恢复使用；迁往新 IP 时应重新申请 IP 证书，并按新部署流程生成访问凭据。

安装命令的失败详情写入 root 私有的 `/var/log/mihomo-onekey-install.log`。交给 AI 分析时保持凭据脱敏。

## 验收

1. `systemctl is-active xray hysteria2 vpn-vless-mux nginx vpn-subscription` 均正常；oneshot 更新服务运行结束后显示 inactive 属正常，要检查 `Result=success` 和 `ExecMainStatus=0`。
2. 证书验证开启时能够下载真实 HTTPS 订阅；两个订阅入口返回同一份完整配置。
3. 客户端规则模式下，7 个 `meta-*` 规则集均已加载且条目数非零，并能刷新。缓存里存在 YAML 不等于内核已经采用。
4. 使用真实应用请求测试 HY2、VLESS 及中转，记录成功状态和命中路径。只有 ping 或 TCP 端口可达不能证明代理协议可用。
5. 百度、国内 AI 等服务命中直连；需要代理的网站命中代理。参考策略中明确的例外保持其优先级，不能宣称所有大陆可访问页面都已实时探测。
6. 更新下载失败时，上一版完整配置仍可读取；按相同参数重跑不更换密钥和令牌。

客户端如果把订阅当作节点来源，或使用自己的覆写配置，服务端无法强制接管它的分流。应检查客户端运行中的 `/rules`、`/providers/rules` 和连接记录，而不是只检查订阅缓存。

## 版本与来源

`versions.lock.json` 记录官方发布地址与 SHA256：Xray 26.3.27、Hysteria 2.14.0、sing-box 1.14.6。Certbot 及其依赖来自现有服务器已使用的固定版本记录。服务软件不会在后台自动升级；规则数据每 6 小时更新。

规则来自参考策略快照与 [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)。IP 证书流程使用 [Certbot](https://eff-certbot.readthedocs.io/en/stable/using.html)。HY2 配置对应 [官方服务端配置](https://v2.hysteria.network/docs/advanced/Full-Server-Config/)。
