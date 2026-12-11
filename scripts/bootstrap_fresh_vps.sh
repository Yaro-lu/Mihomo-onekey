#!/usr/bin/env bash
# Fresh Debian 12/13 VPS bootstrap for 3x-ui (pinned) + acme.sh (Cloudflare DNS-01).
# Secrets (CF_Token, CF_Account_ID, ACME_EMAIL) MUST be passed via runtime environment variables.
set -euo pipefail

XUI_VERSION="${XUI_VERSION:-3.12.0}"
XUI_SHA256="${XUI_SHA256:-}"
DOMAIN="${DOMAIN:?Set DOMAIN, e.g. node.example.com}"
ACME_EMAIL="${ACME_EMAIL:?Set ACME_EMAIL, e.g. admin@example.com}"
CERT_DIR="${CERT_DIR:-/etc/ssl/3xui}"

if [ "$(id -u)" -ne 0 ]; then
    echo "Run as root." >&2
    exit 1
fi

ARCH=$(dpkg --print-architecture)
case "$ARCH" in
    amd64|arm64) ;;
    *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl tar ca-certificates nftables fail2ban cron python3 unattended-upgrades

# 1. Install pinned 3x-ui release (with optional SHA256 verification)
if [ ! -x /usr/local/x-ui/x-ui ]; then
    WORK=$(mktemp -d)
    trap 'rm -rf "$WORK"' EXIT
    URL="https://github.com/MHSanaei/3x-ui/releases/download/v${XUI_VERSION}/x-ui-linux-${ARCH}.tar.gz"
    echo "Downloading 3x-ui v${XUI_VERSION} (${ARCH})..."
    curl -fL "$URL" -o "$WORK/x-ui.tar.gz"
    if [ -n "$XUI_SHA256" ]; then
        echo "${XUI_SHA256}  ${WORK}/x-ui.tar.gz" | sha256sum -c -
    else
        echo "Notice: XUI_SHA256 not set; record sha256sum in versions.lock.json for strict pinning:"
        sha256sum "$WORK/x-ui.tar.gz"
    fi
    tar -xzf "$WORK/x-ui.tar.gz" -C /usr/local/
    chmod +x /usr/local/x-ui/x-ui /usr/local/x-ui/bin/xray-linux-* 2>/dev/null || true
    if [ -f /usr/local/x-ui/x-ui.service ]; then
        cp /usr/local/x-ui/x-ui.service /etc/systemd/system/x-ui.service
    fi
    systemctl daemon-reload
    systemctl enable --now x-ui
fi

# 2. Issue EC-384 wildcard certificate via acme.sh + Cloudflare DNS-01
if [ ! -f "${CERT_DIR}/fullchain.pem" ]; then
    : "${CF_Token:?Set CF_Token (scoped Cloudflare Zone:DNS:Edit token)}"
    : "${CF_Account_ID:?Set CF_Account_ID}"
    if [ ! -x /root/.acme.sh/acme.sh ]; then
        curl -fsSL https://get.acme.sh | sh -s "email=${ACME_EMAIL}"
    fi
    mkdir -p "$CERT_DIR"
    /root/.acme.sh/acme.sh --set-default-ca --server letsencrypt
    /root/.acme.sh/acme.sh --issue --dns dns_cf -d "$DOMAIN" -d "*.${DOMAIN}" --keylength ec-384
    /root/.acme.sh/acme.sh --install-cert --ecc -d "$DOMAIN" \
        --key-file "${CERT_DIR}/privkey.pem" \
        --fullchain-file "${CERT_DIR}/fullchain.pem" \
        --reloadcmd "systemctl is-active --quiet x-ui && systemctl restart x-ui || true"
    chmod 600 "${CERT_DIR}/privkey.pem" /root/.acme.sh/account.conf 2>/dev/null || true
fi

echo "Bootstrap complete. Next run: python remote.py deploy --target <host> --config config/node.local.json"
