#!/bin/sh
# Fetch one versioned FleetOps Agent binary and verify its published SHA-256.
#
# Contract:
#   * The artifact path is versioned: $BASE/$VERSION/fleetops-agent-linux-$ARCH.
#   * SHA256SUMS.txt is fetched from the same versioned HTTPS origin.
#   * HTTPS certificate verification is always on. There is no -k/--insecure option.
#   * Plain HTTP is accepted only for localhost/127.0.0.1 when the operator explicitly
#     sets FLEETOPS_ALLOW_LOOPBACK_HTTP=1. That exists for CI and local packaging tests,
#     not for a production host.
#
# Usage:
#   deploy/fetch-agent.sh --base-url https://downloads.example.com/fleetops \
#     --version v1.2.3 --arch arm64 --dest /usr/local/bin/fleetops-agent
set -eu

BASE_URL="${FLEETOPS_DOWNLOAD_BASE:-}"
VERSION="${FLEETOPS_VERSION:-}"
ARCH="${FLEETOPS_ARCH:-}"
DEST="/usr/local/bin/fleetops-agent"

usage() {
    cat >&2 <<'USAGE'
usage: fetch-agent.sh --base-url URL --version VERSION [--arch amd64|arm64] [--dest PATH]
USAGE
    exit 2
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --base-url) BASE_URL="${2:-}"; shift 2 ;;
        --version) VERSION="${2:-}"; shift 2 ;;
        --arch) ARCH="${2:-}"; shift 2 ;;
        --dest) DEST="${2:-}"; shift 2 ;;
        -h|--help) usage ;;
        *) echo "unknown argument: $1" >&2; usage ;;
    esac
done

[ -n "$BASE_URL" ] || { echo "--base-url is required" >&2; exit 2; }
[ -n "$VERSION" ] || { echo "--version is required" >&2; exit 2; }
if [ -z "$ARCH" ]; then
    ARCH="$(uname -m)"
    case "$ARCH" in
        x86_64) ARCH=amd64 ;;
        aarch64|arm64) ARCH=arm64 ;;
        *) echo "unsupported architecture: $ARCH" >&2; exit 1 ;;
    esac
fi
case "$ARCH" in
    amd64|arm64) ;;
    *) echo "unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

# A version becomes a path segment. Restrict it so a caller cannot traverse out of
# the release prefix with `..` or inject a second URL component.
case "$VERSION" in
    *[!A-Za-z0-9._-]*|.*|*..*) echo "refusing unsafe version: $VERSION" >&2; exit 2 ;;
esac

case "$BASE_URL" in
    https://*) PROTO_ARGS="--proto =https" ;;
    http://localhost|http://localhost:*|http://localhost/*|http://127.0.0.1|http://127.0.0.1:*|http://127.0.0.1/*|http://[::1]|http://[::1]:*|http://[::1]/*)
        if [ "${FLEETOPS_ALLOW_LOOPBACK_HTTP:-0}" != "1" ]; then
            echo "plain HTTP requires FLEETOPS_ALLOW_LOOPBACK_HTTP=1 (test-only)" >&2
            exit 1
        fi
        PROTO_ARGS="" ;;
    *)
        echo "the download base must use https" >&2
        exit 1 ;;
esac

command -v curl >/dev/null 2>&1 || { echo "curl is required" >&2; exit 1; }
command -v sha256sum >/dev/null 2>&1 || { echo "sha256sum is required" >&2; exit 1; }

base="${BASE_URL%/}/$VERSION"
agent_name="fleetops-agent-linux-$ARCH"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

# --fail makes an HTTP error fatal. --location is limited to the same request; curl
# still verifies the certificate chain for every https hop. No certificate option is
# relaxed anywhere in this script.
# shellcheck disable=SC2086
curl --fail --silent --show-error --location $PROTO_ARGS \
    -o "$tmp/SHA256SUMS.txt" "$base/SHA256SUMS.txt"
# shellcheck disable=SC2086
curl --fail --silent --show-error --location $PROTO_ARGS \
    -o "$tmp/$agent_name" "$base/$agent_name"

expected="$(awk -v name="$agent_name" '$2 == name || $2 == "*" name { print $1; exit }' "$tmp/SHA256SUMS.txt")"
if [ -z "$expected" ]; then
    echo "SHA256SUMS.txt has no entry for $agent_name" >&2
    exit 1
fi
actual="$(sha256sum "$tmp/$agent_name" | awk '{ print $1 }')"
if [ "$actual" != "$expected" ]; then
    echo "checksum mismatch for $agent_name" >&2
    exit 1
fi
# Re-run the standard checker against a single-line manifest so the verification path
# is the same tool an operator would use manually.
printf '%s  %s\n' "$expected" "$agent_name" > "$tmp/one.sha256"
( cd "$tmp" && sha256sum -c one.sha256 >/dev/null )

mkdir -p "$(dirname "$DEST")"
install -m 0755 "$tmp/$agent_name" "$DEST"
printf 'verified %s (%s) -> %s\n' "$agent_name" "$expected" "$DEST"
