#!/bin/sh
set -eu
test "$(id -u)" = 0 || { echo '请以 root 或 sudo 运行。' >&2; exit 1; }
. /etc/os-release
test "$ID" = debian && test "$VERSION_ID" = 13 || {
    echo '自动安装目前支持 Debian 13。现有服务器可使用只读检查入口。' >&2
    exit 1
}
cd "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
if test -f /etc/mihomo-onekey/installed.json; then
    exec python3 deploy.py install "$@"
fi
for existing in /etc/xray/config.json /etc/hysteria/config.json /etc/vpn-subscription/base.yaml; do
    if test -e "$existing"; then
        echo '检测到已有 VPN，请使用只读接管流程；未安装或修改依赖。' >&2
        exit 1
    fi
done
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y ca-certificates curl unzip python3 python3-venv python3-yaml systemd nginx nftables openssl iproute2
exec python3 deploy.py install "$@"
