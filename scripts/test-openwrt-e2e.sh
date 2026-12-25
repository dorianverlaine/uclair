#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Dorian Verlaine

# 🧪 End-to-end differential verification of a static `aarch64-unknown-linux-musl`
# `uclair` binary inside the official OpenWrt 25.12.1 (`armsr/armv8`) rootfs
# container, side by side with real `ubusd`, `rpcd`, `ucode`, LuCI, and `uhttpd`.

set -euo pipefail

OPENWRT_IMAGE="ghcr.io/openwrt/rootfs@sha256:4e6106f2115722ba49d9daffa303e34c6b04cf1751691319460378f114d94b15"
UCLAIR_BIN="${1:-/tmp/uclair-aarch64-musl}"
CONTAINER_NAME="uclair-openwrt-e2e-$$"
TMP_DIR="$(mktemp -d)"

cleanup() {
    docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

if [[ ! -x "${UCLAIR_BIN}" ]]; then
    echo "🚫 uclair binary not found or not executable: ${UCLAIR_BIN}" >&2
    exit 1
fi

echo "📦 Pulling pinned OpenWrt 25.12.1 armsr/armv8 image..."
docker pull --quiet "${OPENWRT_IMAGE}" >/dev/null

echo "🔎 Verifying untouched stock /etc/config/uhttpd parses past lua_prefix..."
STOCK_OUT="$(docker run --rm -v "${UCLAIR_BIN}:/usr/local/bin/uclair:ro" \
    --entrypoint /usr/local/bin/uclair "${OPENWRT_IMAGE}" \
    validate /etc/config/uhttpd 2>&1 || true)"
echo "${STOCK_OUT}"
# Only missing /etc/uhttpd.crt is expected in an unbooted rootfs container.
if ! echo "${STOCK_OUT}" | grep -q "cannot read /etc/uhttpd.crt"; then
    echo "🚫 Unexpected validation error on stock /etc/config/uhttpd" >&2
    exit 1
fi

echo "🚀 Starting OpenWrt 25.12.1 container (ubusd + rpcd + mock system.board + uclair + uhttpd)..."
docker run -d --rm --name "${CONTAINER_NAME}" \
    -p 127.0.0.1:18080:8080 \
    -p 127.0.0.1:18081:8081 \
    -v "${UCLAIR_BIN}:/usr/local/bin/uclair:ro" \
    --entrypoint /bin/sh "${OPENWRT_IMAGE}" -c '
set -e
mkdir -p /var/run/ubus /var/lock /tmp/run
/sbin/ubusd -s /var/run/ubus/ubus.sock &
sleep 1
/sbin/rpcd -s /var/run/ubus/ubus.sock -t 30 &
sleep 1
cat > /tmp/mock_sys.uc << "UC"
import * as ubus from "ubus";
import * as uloop from "uloop";
uloop.init();
let ctx = ubus.connect();
ctx.publish("system", {
    board: {
        call: function() {
            return {
                kernel: "6.12.0",
                hostname: "OpenWrt-CI",
                system: "ARMv8 Processor",
                model: "OpenWrt armsr/armv8",
                rootfs_type: "squashfs",
                release: {
                    distribution: "OpenWrt",
                    version: "25.12.1",
                    target: "armsr/armv8",
                    description: "OpenWrt 25.12.1"
                }
            };
        }
    }
});
uloop.run();
UC
/usr/bin/ucode /tmp/mock_sys.uc &
sleep 1
cat > /tmp/uclair.uci <<EOF
config uhttpd main
    list listen_http 0.0.0.0:8080
    list listen_http [::]:8080
    option home /www
    option cgi_prefix /cgi-bin
    list lua_prefix "/cgi-bin/luci=/usr/lib/lua/luci/sgi/uhttpd.lua"
    option ubus_prefix /ubus
    option ubus_socket /var/run/ubus/ubus.sock
    option rfc1918_filter 1
    option max_requests 3
    option max_connections 100
    option script_timeout 30
    option network_timeout 30
    option http_keepalive 20
    option tcp_keepalive 1
EOF
/usr/local/bin/uclair validate /tmp/uclair.uci
/usr/local/bin/uclair run /tmp/uclair.uci >/tmp/uclair.log 2>&1 &
/usr/sbin/uhttpd -f -h /www -p 0.0.0.0:8081 -u /ubus -U /var/run/ubus/ubus.sock -c /cgi-bin >/dev/null 2>&1 &
wait
' >/dev/null

# Wait until both servers accept requests.
ready=false
for _ in $(seq 1 30); do
    if curl --noproxy '*' -sf http://127.0.0.1:18080/index.html >/dev/null 2>&1 \
        && curl --noproxy '*' -sf http://127.0.0.1:18081/index.html >/dev/null 2>&1; then
        ready=true
        break
    fi
    sleep 1
done
if [[ "${ready}" != "true" ]]; then
    echo "🚫 Servers did not become ready in time" >&2
    docker exec "${CONTAINER_NAME}" cat /tmp/uclair.log >&2 || true
    exit 1
fi

echo "🧪 Checking dual-stack IPv4 + IPv6 inside OpenWrt container..."
docker exec "${CONTAINER_NAME}" /bin/sh -c '
    wget -q -O - http://127.0.0.1:8080/index.html | grep -q "<!DOCTYPE html>"
    wget -q -O - "http://[::1]:8080/index.html" | grep -q "<!DOCTYPE html>"
'

echo "🧪 Checking static LuCI stylesheet delivery..."
CSS_LEN="$(curl --noproxy '*' -sf http://127.0.0.1:18080/luci-static/bootstrap/cascade.css | wc -c | tr -d ' ')"
if [[ "${CSS_LEN}" -lt 1000 ]]; then
    echo "🚫 Unexpected cascade.css length: ${CSS_LEN}" >&2
    exit 1
fi
echo "   cascade.css: ${CSS_LEN} bytes"

echo "🧪 Checking byte-for-byte LuCI login page parity against real uhttpd..."
curl --noproxy '*' -sS http://127.0.0.1:18080/cgi-bin/luci > "${TMP_DIR}/uclair-luci.html"
curl --noproxy '*' -sS http://127.0.0.1:18081/cgi-bin/luci > "${TMP_DIR}/uhttpd-luci.html"
diff -u "${TMP_DIR}/uhttpd-luci.html" "${TMP_DIR}/uclair-luci.html"
grep -q "OpenWrt-CI" "${TMP_DIR}/uclair-luci.html"
grep -q "luci_password" "${TMP_DIR}/uclair-luci.html"
echo "   LuCI login HTML byte-for-byte identical ($(wc -c < "${TMP_DIR}/uclair-luci.html" | tr -d ' ') bytes)"

echo "🧪 Checking /ubus JSON-RPC parity + GHSA-788h duplicate-path deduplication..."
UCLAIR_LIST="$(curl --noproxy '*' -sf -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"list"}' http://127.0.0.1:18080/ubus)"
UHTTPD_LIST="$(curl --noproxy '*' -sf -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"list"}' http://127.0.0.1:18081/ubus)"
python3 -c '
import json, sys
a, b = json.loads(sys.argv[1]), json.loads(sys.argv[2])
assert a == b, f"list mismatch:\n  uclair={a}\n  uhttpd={b}"
' "${UCLAIR_LIST}" "${UHTTPD_LIST}"

# GHSA-788h-w5m4-j5xv: 64 repeated "session" paths must deduplicate to one key.
DUP_PATHS="$(python3 -c 'import json; print(json.dumps({"jsonrpc":"2.0","id":2,"method":"list","params":["session"]*64}))')"
DUP_RESP="$(curl --noproxy '*' -sf -H 'Content-Type: application/json' -d "${DUP_PATHS}" http://127.0.0.1:18080/ubus)"
GET_RESP="$(curl --noproxy '*' -sf http://127.0.0.1:18080/ubus/list/session)"
UHTTPD_GET="$(curl --noproxy '*' -sf http://127.0.0.1:18081/ubus/list/session)"
python3 -c '
import json, sys
dup, get_uclair, get_uhttpd = map(json.loads, sys.argv[1:4])
assert list(dup["result"].keys()) == ["session"], f"unexpected keys: {dup}"
assert get_uclair == get_uhttpd, f"GET /ubus/list/session mismatch:\n  uclair={get_uclair}\n  uhttpd={get_uhttpd}"
' "${DUP_RESP}" "${GET_RESP}" "${UHTTPD_GET}"

# Real rpcd ACL enforcement: anonymous uci.get must return -32002; session.access must succeed.
ACL_DENY="$(curl --noproxy '*' -sf -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":3,"method":"call","params":["00000000000000000000000000000000","uci","get",{"config":"uhttpd"}]}' \
    http://127.0.0.1:18080/ubus)"
ACL_ALLOW="$(curl --noproxy '*' -sf -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":4,"method":"access","params":{"scope":"ubus","object":"session","function":"login"}}' \
    http://127.0.0.1:18080/ubus/call/session)"
python3 -c '
import json, sys
deny, allow = map(json.loads, sys.argv[1:3])
assert deny["error"]["code"] == -32002, f"expected -32002, got {deny}"
assert allow["result"] == {"access": True}, f"expected access:true, got {allow}"
' "${ACL_DENY}" "${ACL_ALLOW}"

echo "📊 uclair runtime memory in OpenWrt 25.12.1:"
docker exec "${CONTAINER_NAME}" /bin/sh -c 'PID=$(pidof uclair); grep -E "VmRSS|VmSize|Threads" /proc/$PID/status'

echo "✅ OpenWrt 25.12.1 E2E verification passed!"
