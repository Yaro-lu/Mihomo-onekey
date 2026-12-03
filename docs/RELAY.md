# AKCDN 转发部署

转发路径是“白名单中的客户端出口 IPv4 → AKCDN 入口 → VPN VPS”。订阅中的网站直连或代理规则继续在客户端执行。中转套餐、可用节点与入口地址由你的 AKCDN 账号提供，新 VPS 不能继续使用仍指向旧 VPS 的转发规则。

开始前检查套餐剩余规则数：每个客户端出口需要两条。配额不足时先报告缺口，不能为腾出位置擅自删除仍在使用的旧规则。

## 两种凭据

截至 2026 年 12 月 3 日，AKCDN 控制台自身的接口说明显示：

| 凭据 | 接口 | 能力 |
| --- | --- | --- |
| `AKCDN_API_KEY` | `https://cdnapi.akile.ai/api/open` | GET `/rules`，PUT `/rules/:id/entry-whitelist` |
| `AKCDN_SESSION_TOKEN` | `https://cdnapi.akile.ai/api` | 已登录用户的节点查询、端口建议、规则创建和修改 |

来源是 [AKCDN 官方控制台](https://cdn.akile.ai/) 的 API 密钥页与转发规则页。开放 API Key 不具备创建规则能力，不能向 `/api/open/rules` 猜测发送创建请求。

AI 可在用户已登录的控制台操作，或在用户授权后将当前登录态临时交给 `akcdn.py`。登录态过期、验证码或二次验证需要用户完成后继续。凭据通过环境变量提供，不写进 JSON 示例、README 或 Git 提交。

## 创建规则并发布订阅

将 `config/relay.example.json` 复制为 `relay.local.json`。必须填写：

- `deployment_tag`：这次 VPS 的唯一标签，用于重跑时识别自己创建的规则。
- `node_id`、`entry_host`：本账号真实可用的转发节点和客户端入口地址，示例值不能照用。
- `target_ipv4`：新 VPN VPS 的真实 IPv4。
- `clients`：每个家庭/公司/运营商出口各占一个记录。每条规则只接受一个 IPv4 /32，多个网络不能轮流覆盖同一条规则。

```sh
python akcdn.py plan --config relay.local.json
# 由 AI 在本机环境中设置 AKCDN_SESSION_TOKEN，不在对话和命令输出中回显。
python akcdn.py create --config relay.local.json --output relay-manifest.local.json
python remote.py relay --host VPN服务器IPv4 --ask-password --fingerprint SHA256:服务器指纹 --manifest relay-manifest.local.json
```

每个网络创建两条规则：

| 入口协议 | VPS 目标 | 用途 |
| --- | --- | --- |
| UDP | `新VPS:8443` | 原生 Hysteria2 |
| TCP | `新VPS:443` | VLESS REALITY、multiplex 兼容通道 |

请求关闭 PROXY protocol，绑定对应出口 IPv4，使用平台返回的空闲入口端口。工具在创建后回读规则，核对目标、协议和白名单。重跑复用完全一致的规则；同名规则存在不同目标时停止，不覆盖已有配置。若本次创建中途失败，只尝试清理本次新建的规则，保留原来的规则；如果网络中断使清理无法确认，AI 应回读并核对本次标签，不能据此删除其他记录。

订阅保留原有 IPv4/IPv6 直连 VPS 节点，新增 HY2 和 VLESS 中转选择。相同协议的家庭/公司入口放入隐藏 fallback 组，客户端按可用性选择；这不是让 VPS 自动推断每个客户端的公网出口。

HY2 中转组还包含 `备用-HY2-TCP兼容`：它通过 VLESS 中转组建立 UDP 承载。VLESS 中转节点使用 `h2mux`，服务端 Xray 将 `sp.mux.sing-box.arpa` 交给本地 sing-box 的 19443 端口。这样在原生 UDP 不通、TCP 可用时，可以继续尝试 HY2 TCP 兼容路径。是否可用必须从客户端实际验证。

## 白名单变更

固定出口变更时，明确指定需要修改的规则 ID：

```sh
# 环境中设置 AKCDN_API_KEY。
python akcdn.py list
python akcdn.py whitelist --rule-id UDP规则ID --rule-id TCP规则ID --source-ip 新出口IPv4
```

动态网络在对应客户端运行，而不是在 VPN VPS 运行：

```sh
python whitelist.py --endpoint https://VPN服务器IPv4:8443/client-public-ip --interface 真实联网接口 --rule-id UDP规则ID --rule-id TCP规则ID
```

AI 根据客户端系统，把这条命令加入每 10 分钟运行的 systemd timer、launchd 或 Windows 任务计划。API Key 使用该系统的私人环境文件或凭据配置。`--interface` 指定物理联网接口或其实际本地 IPv4，不能填 TUN/Meta；只加 `--noproxy` 并不能证明绕过 TUN。先确认检测请求从真实网络发出，检测失败或得到 VPS 出口时不更新白名单。工具只修改给定的规则 ID，不清空白名单，不覆盖其他网络的规则。

## 客户端验收

从家庭/公司对应的白名单网络分别测试原生 HY2、VLESS 中转和 HY2 TCP 兼容节点。核对 AKCDN 规则的目标确实是新 VPS，并用应用层请求验证，不能只在 VPS 上测回环或仅凭端口连通认定成功。真实 AKCDN 控制台创建需有效账号和套餐；仓库的模拟 API 测试不替代真实账号验收。
