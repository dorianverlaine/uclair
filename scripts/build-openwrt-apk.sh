#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Dorian Verlaine

# 📦 Build an OpenWrt 25.12+ APK v3 (.apk) package and optional packages.adb
# feed index from a prebuilt static musl `uclair` binary using `apk-tools` v3
# inside Docker.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

APK_BUILDER_IMAGE="${APK_BUILDER_IMAGE:-alpine:edge@sha256:2dea97a48e36f00d50cb2bb9dda99384da355affd1e2041e85dcf20321d9cc83}"
BIN_PATH=""
RAW_VERSION=""
PKG_REL="1"
OPENWRT_ARCH="aarch64_generic"
OUT_DIR="${REPO_ROOT}/dist/openwrt"
SIGN_KEY=""
BUILD_INDEX=0

usage() {
    cat <<'EOF'
Usage: scripts/build-openwrt-apk.sh --bin <path> [options]

Options:
  --bin <path>        Path to the static musl uclair binary (required)
  --version <ver>     Package version (default: derived from git tag or Cargo.toml)
  --release <num>     APK package revision suffix -r<num> (default: 1)
  --arch <arch>       OpenWrt target arch (default: aarch64_generic)
  --output <dir>      Output directory (default: dist/openwrt)
  --sign-key <path>   Private key for signing the .apk and packages.adb index
  --index             Also generate packages.adb via `apk mkndx`
  -h, --help          Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --bin)
            BIN_PATH="$2"
            shift 2
            ;;
        --version)
            RAW_VERSION="$2"
            shift 2
            ;;
        --release)
            PKG_REL="$2"
            shift 2
            ;;
        --arch)
            OPENWRT_ARCH="$2"
            shift 2
            ;;
        --output)
            OUT_DIR="$2"
            shift 2
            ;;
        --sign-key)
            SIGN_KEY="$2"
            shift 2
            ;;
        --index)
            BUILD_INDEX=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "🚫 Unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ -z "${BIN_PATH}" || ! -f "${BIN_PATH}" ]]; then
    echo "🚫 Static uclair binary not found: ${BIN_PATH:-<unset>}" >&2
    exit 1
fi

if [[ -n "${SIGN_KEY}" && ! -f "${SIGN_KEY}" ]]; then
    echo "🚫 Signing key not found: ${SIGN_KEY}" >&2
    exit 1
fi

if [[ ! "${PKG_REL}" =~ ^[0-9]+$ ]]; then
    echo "🚫 Invalid --release value (expected digits): ${PKG_REL}" >&2
    exit 2
fi

normalize_apk_version() {
    local raw="$1"
    # Strip leading 'v' prefix and build metadata ('+...').
    raw="${raw#v}"
    raw="${raw%%+*}"
    # Convert semver prerelease tags to apk-tools v3 syntax (e.g. 0.3.0-alpha.6 -> 0.3.0_alpha6).
    if [[ "${raw}" =~ ^([0-9]+\.[0-9]+\.[0-9]+)-(alpha|beta|rc)\.([0-9]+)$ ]]; then
        printf '%s_%s%s' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}"
    elif [[ "${raw}" =~ ^([0-9]+\.[0-9]+\.[0-9]+)-dev$ ]]; then
        local stamp
        stamp="$(git -C "${REPO_ROOT}" show -s --format=%cd --date=format:%Y%m%d HEAD 2>/dev/null || date -u +%Y%m%d)"
        printf '%s_git%s' "${BASH_REMATCH[1]}" "${stamp}"
    elif [[ "${raw}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(_(alpha|beta|rc|git|p)[0-9]+)?$ ]]; then
        printf '%s' "${raw}"
    else
        echo "🚫 Cannot normalize version for apk: ${raw}" >&2
        return 1
    fi
}

if [[ -z "${RAW_VERSION}" ]]; then
    RAW_VERSION="$(git -C "${REPO_ROOT}" describe --tags --exact-match 2>/dev/null || true)"
fi
if [[ -z "${RAW_VERSION}" ]]; then
    cargo_ver="$(grep -m1 '^version = ' "${REPO_ROOT}/Cargo.toml" | sed 's/^version = "\(.*\)"/\1/')"
    if [[ "${cargo_ver}" == "0.0.0" ]]; then
        RAW_VERSION="0.0.0-dev"
    else
        RAW_VERSION="${cargo_ver}"
    fi
fi

APK_BASE_VERSION="$(normalize_apk_version "${RAW_VERSION}")"
APK_VERSION="${APK_BASE_VERSION}-r${PKG_REL}"
PKG_FILE="uclair-${APK_VERSION}.apk"

BIN_ABS="$(cd "$(dirname "${BIN_PATH}")" && pwd)/$(basename "${BIN_PATH}")"
mkdir -p "${OUT_DIR}"
OUT_ABS="$(cd "${OUT_DIR}" && pwd)"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

STAGE_DIR="${WORK_DIR}/rootfs"
SCRIPTS_DIR="${WORK_DIR}/scripts"
mkdir -p "${STAGE_DIR}/etc/init.d" "${STAGE_DIR}/usr/sbin" "${SCRIPTS_DIR}"

cp "${BIN_ABS}" "${STAGE_DIR}/usr/sbin/uclair"
chmod 0755 "${STAGE_DIR}/usr/sbin/uclair"

cp "${REPO_ROOT}/openwrt/files/etc/init.d/uclair" "${STAGE_DIR}/etc/init.d/uclair"
chmod 0755 "${STAGE_DIR}/etc/init.d/uclair"

cp "${REPO_ROOT}/openwrt/files/usr/sbin/uclair-cutover" "${STAGE_DIR}/usr/sbin/uclair-cutover"
chmod 0755 "${STAGE_DIR}/usr/sbin/uclair-cutover"

for script in post-install pre-deinstall post-upgrade; do
    cp "${REPO_ROOT}/openwrt/scripts/${script}" "${SCRIPTS_DIR}/${script}"
    chmod 0755 "${SCRIPTS_DIR}/${script}"
done

DOCKER_ARGS=(
    --rm
    -v "${STAGE_DIR}:/pkg/rootfs:ro"
    -v "${SCRIPTS_DIR}:/pkg/scripts:ro"
    -v "${OUT_ABS}:/pkg/out"
)
SIGN_FLAG=""
if [[ -n "${SIGN_KEY}" ]]; then
    KEY_ABS="$(cd "$(dirname "${SIGN_KEY}")" && pwd)/$(basename "${SIGN_KEY}")"
    DOCKER_ARGS+=(-v "${KEY_ABS}:/pkg/signing.key:ro")
    SIGN_FLAG="--sign-key /pkg/signing.key"
fi

echo "📦 Building ${PKG_FILE} (arch: ${OPENWRT_ARCH})..."
docker run "${DOCKER_ARGS[@]}" "${APK_BUILDER_IMAGE}" sh -eu -c "
    apk mkpkg \
        ${SIGN_FLAG} \
        --compat 3.0.0 \
        --xattrs=no \
        --info name:uclair \
        --info version:${APK_VERSION} \
        --info description:'Lightweight memory-safe OpenWrt uhttpd replacement built on hyper and rustls' \
        --info arch:${OPENWRT_ARCH} \
        --info license:Apache-2.0 \
        --info url:https://github.com/dorianverlaine/uclair \
        --info origin:uclair \
        --info 'maintainer:Dorian Verlaine <dorian@pingclair.com>' \
        --script post-install:/pkg/scripts/post-install \
        --script pre-deinstall:/pkg/scripts/pre-deinstall \
        --script post-upgrade:/pkg/scripts/post-upgrade \
        --files /pkg/rootfs \
        --output /pkg/out/${PKG_FILE}
    if [ '${BUILD_INDEX}' = '1' ]; then
        apk mkndx \
            --allow-untrusted \
            ${SIGN_FLAG} \
            --description 'uclair OpenWrt APK feed' \
            --output /pkg/out/packages.adb \
            /pkg/out/${PKG_FILE}
    fi
"

ls -lh "${OUT_ABS}/${PKG_FILE}"
if [[ "${BUILD_INDEX}" -eq 1 ]]; then
    ls -lh "${OUT_ABS}/packages.adb"
fi
echo "✅ Built OpenWrt APK package: ${OUT_ABS}/${PKG_FILE}"
