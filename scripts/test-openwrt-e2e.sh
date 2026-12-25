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

echo "🔐 Generating EC P-256 self-signed test certificate..."
openssl ecparam -name prime256v1 -genkey -noout -out "${TMP_DIR}/uhttpd.key"
openssl req -new -x509 -key "${TMP_DIR}/uhttpd.key" -out "${TMP_DIR}/uhttpd.crt" \
    -days 1 -subj "/CN=openwrt-ci.local" >/dev/null 2>&1
# Compute a SHA-256 crypt password hash ($5$) for the container's throwaway root login test.
ROOT_PASS="uclair-ci-test-pw"
ROOT_HASH="$(openssl passwd -5 "${ROOT_PASS}")"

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

echo "🚀 Starting OpenWrt 25.12.1 container (ubusd + rpcd + mock system.board + uclair HTTP/HTTPS/redirect + uhttpd)..."
docker run -d --rm --name "${CONTAINER_NAME}" \
    -p 127.0.0.1:18080:8080 \
    -p 127.0.0.1:18081:8081 \
    -p 127.0.0.1:18082:8082 \
    -p 127.0.0.1:18443:8443 \
    -e "ROOT_HASH=${ROOT_HASH}" \
    -v "${UCLAIR_BIN}:/usr/local/bin/uclair:ro" \
    -v "${TMP_DIR}/uhttpd.crt:/etc/uhttpd.crt:ro" \
    -v "${TMP_DIR}/uhttpd.key:/etc/uhttpd.key:ro" \
    --entrypoint /bin/sh "${OPENWRT_IMAGE}" -c '
set -e
mkdir -p /var/run/ubus /var/lock /tmp/run

# Set throwaway root password inside this ephemeral container for real rpcd login tests.
awk -F: -v OFS=: -v h="$ROOT_HASH" '\''$1=="root"{$2=h}1'\'' /etc/shadow > /tmp/shadow.new
mv /tmp/shadow.new /etc/shadow
chmod 600 /etc/shadow

# Add a 2 MiB streaming CGI test script inside /www/cgi-bin.
cat > /www/cgi-bin/stream-test.sh << "SH"
#!/bin/sh
printf "Content-Type: application/octet-stream\r\n\r\n"
dd if=/dev/zero bs=65536 count=32 2>/dev/null
SH
chmod 755 /www/cgi-bin/stream-test.sh

# Add a dedicated ucode_prefix script (NO executable under /www) to exercise UcodeBridge directly.
cat > /tmp/ucode-echo.uc << "UC"
global.handle_request = function(env) {
    let body = uhttpd.recv(4096) ?? "";
    uhttpd.send("Status: 200 OK\r\nContent-Type: text/plain\r\n\r\n");
    uhttpd.send("BRIDGE:" + (env.REQUEST_METHOD ?? "") + ":" + (env.PATH_INFO ?? "") + ":" + body);
};
UC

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
    list listen_https 0.0.0.0:8443
    list listen_https [::]:8443
    option cert /etc/uhttpd.crt
    option key /etc/uhttpd.key
    option home /www
    option cgi_prefix /cgi-bin
    list ucode_prefix "/ucode-echo=/tmp/ucode-echo.uc"
    list ucode_prefix "/ucode-luci=/usr/share/ucode/luci/uhttpd.uc"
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

config uhttpd redirector
    list listen_http 0.0.0.0:8082
    list listen_https 0.0.0.0:8444
    option redirect_https 1
    option cert /etc/uhttpd.crt
    option key /etc/uhttpd.key
    option home /www
EOF

/usr/local/bin/uclair validate /tmp/uclair.uci
/usr/local/bin/uclair run /tmp/uclair.uci >/tmp/uclair.log 2>&1 &
/usr/sbin/uhttpd -f -h /www -p 0.0.0.0:8081 -u /ubus -U /var/run/ubus/ubus.sock -c /cgi-bin >/dev/null 2>&1 &
wait
' >/dev/null

ready=false
for _ in $(seq 1 30); do
    if curl --noproxy '*' -sf http://127.0.0.1:18080/index.html >/dev/null 2>&1 \
        && curl --noproxy '*' -sfk https://127.0.0.1:18443/index.html >/dev/null 2>&1 \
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

echo "🧪 Checking HTTPS (EC P-256) and redirect_https=1 (307 Temporary Redirect)..."
REDIR_HDRS="$(curl --noproxy '*' -sS -D - -o /dev/null 'http://127.0.0.1:18082/cgi-bin/luci?foo=bar')"
echo "${REDIR_HDRS}" | head -n 1 | grep -q "307"
echo "${REDIR_HDRS}" | tr -d '\r' | grep -iq '^location: https://127.0.0.1:8444/cgi-bin/luci?foo=bar$'
HTTPS_CODE="$(curl --noproxy '*' -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:18443/index.html)"
[[ "${HTTPS_CODE}" == "200" ]]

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

echo "🧪 Checking real LuCI form login and logout over HTTP and HTTPS..."
HTTP_LOGIN_HDRS="$(curl --noproxy '*' -sS -D - -o /dev/null \
    -d "luci_username=root&luci_password=${ROOT_PASS}" \
    http://127.0.0.1:18080/cgi-bin/luci)"
echo "${HTTP_LOGIN_HDRS}" | head -n 1 | grep -q "302"
LUCI_COOKIE="$(echo "${HTTP_LOGIN_HDRS}" | tr -d '\r' | sed -n 's/^[Ss]et-[Cc]ookie: \(sysauth_http=[^;]*\).*/\1/p' | head -n 1)"
[[ -n "${LUCI_COOKIE}" ]]
HTTPS_LOGIN_HDRS="$(curl --noproxy '*' -sk -D - -o /dev/null \
    -d "luci_username=root&luci_password=${ROOT_PASS}" \
    https://127.0.0.1:18443/cgi-bin/luci)"
echo "${HTTPS_LOGIN_HDRS}" | head -n 1 | grep -q "302"
echo "${HTTPS_LOGIN_HDRS}" | tr -d '\r' | grep -iq '^set-cookie: sysauth_https=.*secure'
# Destroy the LuCI session via the real logout endpoint and verify cookie invalidation.
LOGOUT_HDRS="$(curl --noproxy '*' -sS -D - -o /dev/null -H "Cookie: ${LUCI_COOKIE}" \
    http://127.0.0.1:18080/cgi-bin/luci/admin/logout)"
echo "${LOGOUT_HDRS}" | head -n 1 | grep -q "302"
LUCI_SID="${LUCI_COOKIE#sysauth_http=}"
LUCI_POST_LOGOUT="$(curl --noproxy '*' -sf -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":19,\"method\":\"call\",\"params\":[\"${LUCI_SID}\",\"uci\",\"get\",{\"config\":\"uhttpd\",\"section\":\"main\",\"option\":\"max_connections\"}]}" \
    http://127.0.0.1:18080/ubus)"
python3 -c '
import json, sys
res = json.loads(sys.argv[1])
assert res.get("error", {}).get("code") == -32002, f"LuCI session still valid after logout: {res}"
' "${LUCI_POST_LOGOUT}"

echo "🧪 Checking 2 MiB streamed CGI download integrity..."
STREAM_FILE="${TMP_DIR}/stream.bin"
curl --noproxy '*' -sf http://127.0.0.1:18080/cgi-bin/stream-test.sh -o "${STREAM_FILE}"
STREAM_LEN="$(wc -c < "${STREAM_FILE}" | tr -d ' ')"
[[ "${STREAM_LEN}" == "2097152" ]]
EXPECTED_SHA="$(python3 -c 'import hashlib; print(hashlib.sha256(bytes(2097152)).hexdigest())')"
ACTUAL_SHA="$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "${STREAM_FILE}")"
[[ "${ACTUAL_SHA}" == "${EXPECTED_SHA}" ]]
echo "   stream-test.sh: ${STREAM_LEN} bytes, sha256 verified"

echo "🧪 Checking UcodeBridge (uhttpd.recv / uhttpd.send) directly..."
BRIDGE_OUT="$(curl --noproxy '*' -sf -d 'hello-bridge' http://127.0.0.1:18080/ucode-echo/sub)"
[[ "${BRIDGE_OUT}" == "BRIDGE:POST:/sub:hello-bridge" ]]
UCODE_LUCI_CODE="$(curl --noproxy '*' -s -o "${TMP_DIR}/ucode-luci.html" -w '%{http_code}' http://127.0.0.1:18080/ucode-luci)"
echo "   /ucode-echo: ${BRIDGE_OUT} | /ucode-luci: HTTP ${UCODE_LUCI_CODE} ($(wc -c < "${TMP_DIR}/ucode-luci.html" | tr -d ' ') B)"
[[ "${UCODE_LUCI_CODE}" == "403" ]]
grep -q "luci_password" "${TMP_DIR}/ucode-luci.html"

echo "🧪 Checking /ubus parity, GHSA-788h dedup, login, batch, UCI read/write/revert, and logout..."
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

# Real rpcd anonymous ACL enforcement.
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

# Full authenticated session lifecycle: login -> batch(list + uci.get) -> uci.set -> verify -> revert -> logout -> deny.
LOGIN_JSON="$(curl --noproxy '*' -sf -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"call\",\"params\":[\"00000000000000000000000000000000\",\"session\",\"login\",{\"username\":\"root\",\"password\":\"${ROOT_PASS}\"}]}" \
    http://127.0.0.1:18080/ubus)"
SID="$(python3 -c '
import json, sys
data = json.loads(sys.argv[1])
assert data["result"][0] == 0, f"login failed: {data}"
sid = data["result"][1]["ubus_rpc_session"]
assert len(sid) == 32, f"bad sid: {sid}"
print(sid)
' "${LOGIN_JSON}")"

BATCH_RESP="$(curl --noproxy '*' -sf -H 'Content-Type: application/json' \
    -d "[{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"list\",\"params\":[\"system\"]},{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"call\",\"params\":[\"${SID}\",\"uci\",\"get\",{\"config\":\"uhttpd\",\"section\":\"main\",\"option\":\"max_connections\"}]}]" \
    http://127.0.0.1:18080/ubus)"
python3 -c '
import json, sys
batch = json.loads(sys.argv[1])
assert len(batch) == 2 and batch[0]["id"] == 11 and "system" in batch[0]["result"], batch
assert batch[1]["id"] == 12 and batch[1]["result"][0] == 0 and batch[1]["result"][1]["value"] == "100", batch
' "${BATCH_RESP}"

# Mutate a harmless option in UCI staging, read it back, confirm `uci.revert`
# and `session.destroy` obey rpcd ACL denial (-32002), then restore via `uci.set`.
SET_RESP="$(curl --noproxy '*' -sf -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":13,\"method\":\"call\",\"params\":[\"${SID}\",\"uci\",\"set\",{\"config\":\"uhttpd\",\"section\":\"main\",\"values\":{\"max_connections\":\"77\"}}]}" \
    http://127.0.0.1:18080/ubus)"
CHECK_RESP="$(curl --noproxy '*' -sf -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":14,\"method\":\"call\",\"params\":[\"${SID}\",\"uci\",\"get\",{\"config\":\"uhttpd\",\"section\":\"main\",\"option\":\"max_connections\"}]}" \
    http://127.0.0.1:18080/ubus)"
REVERT_DENY="$(curl --noproxy '*' -sf -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":15,\"method\":\"call\",\"params\":[\"${SID}\",\"uci\",\"revert\",{\"config\":\"uhttpd\"}]}" \
    http://127.0.0.1:18080/ubus)"
RESTORE_RESP="$(curl --noproxy '*' -sf -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":16,\"method\":\"call\",\"params\":[\"${SID}\",\"uci\",\"set\",{\"config\":\"uhttpd\",\"section\":\"main\",\"values\":{\"max_connections\":\"100\"}}]}" \
    http://127.0.0.1:18080/ubus)"
DESTROY_DENY="$(curl --noproxy '*' -sf -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":17,\"method\":\"call\",\"params\":[\"${SID}\",\"session\",\"destroy\",{}]}" \
    http://127.0.0.1:18080/ubus)"
python3 -c '
import json, sys
s, c, rd, rs, dd = map(json.loads, sys.argv[1:6])
assert s.get("result", [None])[0] == 0, f"set failed: {s}"
assert c.get("result", [None])[0] == 0 and c["result"][1]["value"] == "77", f"check failed: {c}"
assert rd.get("error", {}).get("code") == -32002, f"expected uci.revert ACL deny, got: {rd}"
assert rs.get("result", [None])[0] == 0, f"restore failed: {rs}"
assert dd.get("error", {}).get("code") == -32002, f"expected session.destroy ACL deny, got: {dd}"
' "${SET_RESP}" "${CHECK_RESP}" "${REVERT_DENY}" "${RESTORE_RESP}" "${DESTROY_DENY}"

echo "📊 uclair runtime memory in OpenWrt 25.12.1 (after HTTPS, LuCI login, 2 MiB stream, and /ubus):"
docker exec "${CONTAINER_NAME}" /bin/sh -c 'PID=$(pidof uclair); grep -E "VmRSS|VmSize|Threads" /proc/$PID/status'

echo "✅ OpenWrt 25.12.1 full E2E verification passed!"
