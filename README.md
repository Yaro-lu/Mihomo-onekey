本仓库用于服务器一键部署 VPN，支持分流规则，并且额外添加了转发支持。

请给你的 AI 输入以下提示词，帮你部署。

```text
请读取 https://github.com/Yaro-lu/Mihomo-onekey 的 README、docs/DEPLOYMENT.md 和 docs/RELAY.md，然后实际完成部署和验收，不要只给我操作步骤。

先确定这是“接管已有服务器”还是“部署全新 VPS”。检查通过 SSH 指定的目标服务器，不要把运行 AI 的这台电脑当作 VPN 服务器。缺少的必要信息一次性向我询问；已经提供过的信息直接使用。

我可以提供：服务器公网 IPv4、可选 IPv6、SSH 端口和登录凭据、证书通知邮箱。如果需要中转，我还会提供 AKCDN 可用节点、入口地址、控制台登录态，以及家庭/公司等网络各自的真实出口 IPv4。

已有服务器：先只读检查和备份，保留现有账号、密钥、订阅地址、节点参数和转发规则，禁止运行全新安装覆盖它。
全新 VPS：使用 Debian 13，先检查系统、架构、实际 IPv6、端口和云防火墙；按仓库固定版本及 SHA256 校验下载，执行安装，现场生成全部密码和密钥。

部署 Hysteria2、VLESS REALITY、HTTPS 完整订阅、社区分流、证书续期和每 6 小时的规则更新。HY2 使用 BBR，保留证书指纹校验，不添加固定 up/down 限速。

需要转发时，先读 docs/RELAY.md。AKCDN 开放 API Key 只能读规则和更换白名单；创建规则使用控制台登录态，不能猜测开放接口。先生成计划，再为每个出口 IPv4 分别创建 UDP→新 VPS:8443 和 TCP→新 VPS:443 两条规则，校验目标、协议、端口和 /32 白名单，导出清单并发布到订阅。已有同名但不同目标的规则不得覆盖。补齐 HY2 经 VLESS TCP 的兼容路径。需要动态白名单时，在对应客户端绑定真实联网接口检测出口，按该客户端的规则 ID 设置每 10 分钟检查；不要在 VPS 上检测后把 VPS 出口写进客户端白名单。

密码、私钥、API Key、登录态和完整订阅令牌只放运行时环境或私人输出目录，禁止提交到 GitHub。

验收必须包含：服务运行、真实 HTTPS 订阅下载、7 个规则集实际加载及刷新、HY2/VLESS 应用层访问、中转 TCP/UDP 与 HY2 TCP 兼容路径、重跑不换密钥、失败保留上一版。中转应从对应白名单网络测试；VPS 本机端口可达不能证明客户端中转可用。客户端需导入完整配置并启用规则模式；仅下载到订阅缓存或只导入节点不算分流生效。

执行失败先查看原因和恢复状态，再修复继续，不要盲目重装。最后报告部署结果、私人订阅文件位置、验证证据和仍需我处理的事项。没有实测通过的项目明确说明。
```

## 支持范围

服务端自动安装面向 **Debian 13、systemd、amd64 / arm64**。当前集成验证使用 Debian 13 amd64 容器；ARM64 提供对应固定下载与配置路径，尚未进行真实 ARM 机器验收。Windows、macOS 或 Linux 上的 AI 可以通过 Python SSH 控制器部署和接管远端服务器。

全新安装包括：

- Hysteria2 UDP 8443，以及 UDP 443 到 8443 的入口别名。
- VLESS REALITY TCP 443，以及供中转兼容使用的本地 sing-box multiplex 处理器。
- TCP 8443 上的 HTTPS 完整订阅和规则下载，TCP 80 用于证书验证。
- 参考策略与 MetaCubeX 社区规则合并去重；服务器每 6 小时重新生成，客户端规则集每 6 小时拉取。更新失败保留上一版。
- 证书续期、防火墙、可重复执行的安装与配置备份。
- AKCDN 转发创建、白名单维护、订阅节点生成和 HY2 TCP 兼容链路。

没有中转账户时可先使用直连 VPS 的节点。这里的“直连节点”表示客户端直接连接 VPS；网站流量是否直连由分流规则决定。

## 从另一台电脑部署

控制电脑需要 Python 3.11 或更新版本。克隆仓库并安装控制器依赖，建议在虚拟环境中运行：

```sh
git clone https://github.com/Yaro-lu/Mihomo-onekey.git
cd Mihomo-onekey
python -m venv .venv
# Linux/macOS：source .venv/bin/activate
# Windows PowerShell：.venv\Scripts\Activate.ps1
python -m pip install -r requirements-controller.txt
```

将 [配置示例](config/settings.example.json) 复制为 `settings.local.json`，填入新 VPS 的真实地址、SSH 端口和邮箱。示例中的文档地址不能直接使用。

```sh
python remote.py deploy --host 新VPS的IPv4 --port 22 --ask-password --accept-new-host-key --config settings.local.json
```

已有 SSH 密钥可用 `--key 私钥路径` 替代 `--ask-password`。已知服务器建议使用 `--fingerprint SHA256:服务器指纹`；`--accept-new-host-key` 只用于明确接受首次连接的主机。

成功后，本机 `out/` 中会得到 `subscription-url.txt` 和 `Mihomo.yaml`，它们含访问凭据，已被 `.gitignore` 排除。电脑导入完整配置并启用规则模式后使用。

FlClash 与 Shadowrocket 共用这个订阅链接，服务器按客户端生成完整规则和 DNS 配置。手机从“配置”页导入同一个链接并启用配置。首次导入、10X 手动选择、DNS 兼容范围与断开后的网络恢复见 [客户端说明](docs/CLIENTS.md)。客户端负责临时接管与退出清理，订阅不会永久改写设备的系统 DNS。

## 接管已有服务器

```sh
python remote.py inspect --host 服务器IPv4 --ask-password --fingerprint SHA256:服务器指纹
python remote.py backup --host 服务器IPv4 --ask-password --fingerprint SHA256:服务器指纹 --output out
```

检查命令只读。备份包含证书和代理密钥，仅保存在私人输出目录。对已经部署的机器，先按 [接管说明](docs/DEPLOYMENT.md) 检查，保留原始参数。

## 转发与验证

转发凭据、节点选择、创建计划、订阅发布和动态白名单见 [转发说明](docs/RELAY.md)。运行条件、恢复方式和验收标准见 [部署说明](docs/DEPLOYMENT.md)。现有服务器的脱敏架构记录见 [当前部署](docs/CURRENT.md)。

自动验证：

```sh
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
python tests/check_secrets.py
```

GitHub Actions 另外在干净 Debian 容器中安装真实服务，检查 HTTPS 订阅、规则下载、TCP/UDP 中转和应用层传输。容器不申请真实公网 ACME 证书，也不使用真实 AKCDN 账号；这两项需要部署时提供有效公网条件和账号凭据，不能仅凭本地测试承诺所有新机器一次成功。
