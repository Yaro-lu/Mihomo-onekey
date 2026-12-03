# 当前 VPN 服务器部署记录

核对日期：2026 年 12 月 3 日。此处记录脱敏架构，不包含密码、UUID、私钥、完整订阅地址、AKCDN 入口地址或账户令牌。

| 项目 | 当前状态 |
| --- | --- |
| 角色 | 专用 VPN VPS，提供代理与完整订阅 |
| 系统 | Debian GNU/Linux 13，amd64 |
| Hysteria | 2.14.0，UDP 8443；BBR；忽略客户端带宽协商；无固定 up/down |
| Xray | 26.3.27，VLESS REALITY，TCP 443 |
| sing-box | 1.14.6，本地 127.0.0.1:19443，multiplex 兼容处理 |
| Nginx | 1.26.3，HTTP 80 验证，HTTPS 8443 订阅 |
| 订阅后端 | Python，127.0.0.1:18081 |
| HY2 证书 | 独立私有证书，客户端 SHA256 指纹校验开启 |
| 订阅 HTTPS | Let's Encrypt IP 短期证书，Certbot 5.9.0 自动续期 |
| 分流 | 1,656 条分流指令，7 个 MetaCubeX 社区规则集 |
| 更新 | 服务端与客户端规则集均为 6 小时；失败保留前一版 |
| 防火墙 | 仅开放实际 SSH、80/TCP、443/TCP、8443/TCP、8443/UDP；443/UDP 重定向到 8443 |
| 内核调优 | FQ、TCP BBR；UDP 缓冲 16 MiB；关闭 MPTCP |
| 直接连接 VPS | HY2 IPv4、HY2 IPv6、VLESS IPv4、VLESS IPv6 |
| 中转选择 | HY2 中转、VLESS 中转；内部按家庭及公司出口白名单选择入口 |
| 中转兼容 | HY2 经 VLESS 的 TCP 兼容候选 |

检查时 `xray`、`hysteria2`、`vpn-vless-mux`、`nginx`、`vpn-subscription` 和 `vpn-firewall` 均为启用状态且正常运行；规则更新和证书续期 timer 已配置。复用时应重新只读检查现状，不能把此记录当作实时状态。

新部署需要使用新机器自己的 IPv4/IPv6、新凭据、新 IP 证书与指向新目标的中转规则。现有客户端如果只从订阅导入节点，仍会使用本地自己的规则；服务端正确下发不代表客户端已经加载。
