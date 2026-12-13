#!/bin/bash
set -euo pipefail
umask 022

# Цвета для вывода в терминал
GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m'

# Проверяем права суперпользователя (root)
if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo -e "${RED}Error: Please run as root (sudo)${NC}" >&2
    exit 1
fi

# Проверяем, что система Debian / Ubuntu
if [ ! -f /etc/debian_version ] || ! command -v apt-get >/dev/null 2>&1; then
    echo -e "${RED}Error: This script is only intended for Debian / Ubuntu!${NC}" >&2
    exit 1
fi

export DEBIAN_FRONTEND=noninteractive

# Проверяем наличие curl и сертификатов (ca-certificates)
NEED_INSTALL=0
if ! command -v curl >/dev/null 2>&1; then
    NEED_INSTALL=1
fi
if ! dpkg-query -W -f="\${Status}" ca-certificates 2>/dev/null | grep -q "install ok installed"; then
    NEED_INSTALL=1
fi

if [ "$NEED_INSTALL" -eq 1 ]; then
    echo -e "${GREEN}>>> Installing curl and ca-certificates...${NC}"
    apt-get -o DPkg::Lock::Timeout=60 update -qq
    apt-get -o DPkg::Lock::Timeout=60 install -y -qq \
        -o Dpkg::Options::=--force-confdef \
        -o Dpkg::Options::=--force-confold \
        curl ca-certificates
fi

if ! command -v sha256sum >/dev/null 2>&1; then
    echo -e "${RED}Error: Required utility 'sha256sum' (coreutils) is missing.${NC}" >&2
    exit 1
fi

echo -e "${GREEN}>>> Detecting system architecture...${NC}"

ARCH=$(uname -m)
case "$ARCH" in
    x86_64|amd64)
        BIN_NAME="setup_server_amd64"
        ;;
    aarch64|arm64)
        BIN_NAME="setup_server_arm64"
        ;;
    *)
        echo -e "${RED}Error: Unsupported architecture: $ARCH (supported: x86_64/amd64, aarch64/arm64)${NC}" >&2
        exit 1
        ;;
esac

RELEASE_TAG="${FAST_VPS_VERSION:-latest}"
if [[ ! "$RELEASE_TAG" =~ ^(latest|[0-9A-Za-z][0-9A-Za-z._-]*)$ ]] || [[ "$RELEASE_TAG" == *".."* ]]; then
    echo -e "${RED}Error: Invalid FAST_VPS_VERSION format: $RELEASE_TAG${NC}" >&2
    exit 1
fi

echo -e "${GREEN}>>> Downloading VPS Shielder (${BIN_NAME}, ${RELEASE_TAG})...${NC}"

REPO="ohneRE-L/fast-vps-setup"
TARGET_DIR="/usr/local/bin"
TARGET="${TARGET_DIR}/setup_server"
TARGET_TMP=""
TMP_DIR=""

cleanup() {
    if [ -n "${TMP_DIR:-}" ] && [ -d "$TMP_DIR" ]; then
        rm -rf -- "$TMP_DIR"
    fi
    if [ -n "${TARGET_TMP:-}" ] && [ -e "$TARGET_TMP" ]; then
        rm -f -- "$TARGET_TMP"
    fi
}
trap cleanup EXIT
trap 'cleanup; trap - EXIT; exit 130' INT
trap 'cleanup; trap - EXIT; exit 143' TERM

TMP_DIR="$(mktemp -d -t fast-vps-setup.XXXXXXXXXX)"
chmod 0700 "$TMP_DIR"
TMP_BIN="${TMP_DIR}/${BIN_NAME}"
TMP_SUMS="${TMP_DIR}/checksums.txt"

# Формирование URL для скачивания из GitHub Releases
if [ "$RELEASE_TAG" = "latest" ]; then
    DOWNLOAD_URL="https://github.com/${REPO}/releases/latest/download/${BIN_NAME}"
    CHECKSUM_URL="https://github.com/${REPO}/releases/latest/download/checksums.txt"
else
    DOWNLOAD_URL="https://github.com/${REPO}/releases/download/${RELEASE_TAG}/${BIN_NAME}"
    CHECKSUM_URL="https://github.com/${REPO}/releases/download/${RELEASE_TAG}/checksums.txt"
fi

download() {
    curl -fsSL --proto '=https' --tlsv1.2 \
        --connect-timeout 15 --max-time 120 \
        --retry 3 --retry-delay 2 \
        -o "$2" "$1"
}

if ! download "$DOWNLOAD_URL" "$TMP_BIN"; then
    echo -e "${RED}Error: Failed to download ${BIN_NAME} (${RELEASE_TAG}) from GitHub Releases.${NC}" >&2
    exit 1
fi

# Проверка контрольной суммы (fail-closed: обязательна для безопасности)
if ! download "$CHECKSUM_URL" "$TMP_SUMS"; then
    echo -e "${RED}Error: Failed to download checksums.txt (${RELEASE_TAG}) from GitHub Releases.${NC}" >&2
    exit 1
fi

EXPECTED_HASH=$(awk -v bin="$BIN_NAME" '{ sub(/\r$/, ""); if (NF == 2 && ($2 == bin || $2 == "*" bin)) { print tolower($1); exit } }' "$TMP_SUMS")
if [[ ! "$EXPECTED_HASH" =~ ^[0-9a-f]{64}$ ]]; then
    echo -e "${RED}Error: Invalid or missing SHA-256 checksum for $BIN_NAME in checksums.txt!${NC}" >&2
    exit 1
fi

ACTUAL_HASH=$(sha256sum "$TMP_BIN" | awk '{ print tolower($1) }')
if [ "$EXPECTED_HASH" != "$ACTUAL_HASH" ]; then
    echo -e "${RED}Error: Checksum mismatch for $BIN_NAME!${NC}" >&2
    echo -e "${RED}Expected: $EXPECTED_HASH${NC}" >&2
    echo -e "${RED}Got:      $ACTUAL_HASH${NC}" >&2
    exit 1
fi
echo -e "${GREEN}>>> Checksum verified successfully.${NC}"

# Атомарная установка бинарника с правами на запуск (без ошибки ETXTBSY)
mkdir -p "$TARGET_DIR"
TARGET_TMP="$(mktemp "${TARGET}.tmp.XXXXXX")"
chmod 0600 "$TARGET_TMP"
install -m 0755 "$TMP_BIN" "$TARGET_TMP"
mv -f "$TARGET_TMP" "$TARGET"
TARGET_TMP=""

echo -e "${GREEN}>>> Starting setup_server...${NC}\n"
cleanup
trap - EXIT INT TERM

if [ ! -t 0 ] && [ -t 1 ] && ( : </dev/tty ) 2>/dev/null; then
    exec "$TARGET" "$@" </dev/tty
fi
exec "$TARGET" "$@"
