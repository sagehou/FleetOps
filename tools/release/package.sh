#!/usr/bin/env bash
# Package one architecture's release binaries and the built Web bundle.
#
# The script is called from `make release-package`, which is the same entry point a human uses,
# so the release workflow never carries a second copy of the archive layout. It produces
# deterministic tarballs: sorted entries, fixed ownership and the commit time as mtime.
#
# Required environment:
#   RELEASE_VERSION, RELEASE_COMMIT, RELEASE_ARCH,
#   RELEASE_BIN_DIR, RELEASE_WEB_DIR, RELEASE_OUT_DIR
# Optional:
#   RELEASE_SOURCE_DATE_EPOCH (defaults to the current time)
set -euo pipefail

version=${RELEASE_VERSION:?RELEASE_VERSION is required}
commit=${RELEASE_COMMIT:?RELEASE_COMMIT is required}
arch=${RELEASE_ARCH:?RELEASE_ARCH is required}
bin_dir=${RELEASE_BIN_DIR:?RELEASE_BIN_DIR is required}
web_dir=${RELEASE_WEB_DIR:?RELEASE_WEB_DIR is required}
out_dir=${RELEASE_OUT_DIR:?RELEASE_OUT_DIR is required}
source_date_epoch=${RELEASE_SOURCE_DATE_EPOCH:-$(date -u +%s)}

case "$arch" in
  amd64 | arm64) ;;
  *)
    echo "unsupported architecture: $arch" >&2
    exit 1
    ;;
esac

[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.-]+)?$ ]] || {
  echo "version must look like v1.2.3, got: $version" >&2
  exit 1
}

for binary in fleetops-controlplane fleetops-agent fleetopsctl fleetops-helper; do
  [[ -x "$bin_dir/$binary" ]] || {
    echo "missing release binary: $bin_dir/$binary" >&2
    exit 1
  }
done
[[ -f "$web_dir/index.html" ]] || {
  echo "missing built Web application: $web_dir/index.html" >&2
  exit 1
}

# Verify the binary really targets the architecture on its name, not only the build variable.
python3 - "$bin_dir" "$arch" <<'PY'
import pathlib
import struct
import sys

bin_dir, arch = pathlib.Path(sys.argv[1]), sys.argv[2]
expected = {"amd64": 62, "arm64": 183}[arch]
for path in sorted(bin_dir.glob("fleetops*")):
    header = path.read_bytes()[:20]
    if header[:4] != b"\x7fELF":
        raise SystemExit(f"{path}: not an ELF binary")
    machine = struct.unpack("<H", header[18:20])[0]
    if machine != expected:
        raise SystemExit(f"{path}: e_machine={machine}, want {expected} (linux/{arch})")
PY

staging=$(mktemp -d)
trap 'rm -rf "$staging"' EXIT
mkdir -p "$out_dir"

controlplane="fleetops-controlplane_${version}_linux_${arch}"
agent="fleetops-agent_${version}_linux_${arch}"
mkdir -p "$staging/$controlplane" "$staging/$agent"

install -m 0755 "$bin_dir/fleetops-controlplane" "$staging/$controlplane/"
install -m 0755 "$bin_dir/fleetopsctl" "$staging/$controlplane/"
cp -R "$web_dir" "$staging/$controlplane/web"
mkdir -p "$staging/$controlplane/deploy"
cp -R deploy/compose "$staging/$controlplane/deploy/compose"
cp README.md "$staging/$controlplane/README.md"
cp -R docs "$staging/$controlplane/docs"

install -m 0755 "$bin_dir/fleetops-agent" "$staging/$agent/"
install -m 0755 "$bin_dir/fleetops-helper" "$staging/$agent/"
mkdir -p "$staging/$agent/deploy"
cp -R deploy/systemd "$staging/$agent/deploy/systemd"
install -m 0755 deploy/fetch-agent.sh "$staging/$agent/deploy/fetch-agent.sh"
cp README.md "$staging/$agent/README.md"
cp -R docs "$staging/$agent/docs"

# A release archive must not carry build metadata that changes between runs. gzip -n omits the
# original file name and timestamp; tar's --mtime and --sort make the member order stable.
archive() {
  local name=$1
  tar --sort=name --mtime="@${source_date_epoch}" --owner=0 --group=0 --numeric-owner \
    -C "$staging" -cf - "$name" | gzip -n >"$out_dir/$name.tar.gz"
}

archive "$controlplane"
archive "$agent"

# Record the source identity beside the bytes. It is also inside the tarballs' README, but a
# sidecar is what an operator verifies before extracting.
cat >"$out_dir/$controlplane.buildinfo" <<EOF
version=${version}
commit=${commit}
arch=${arch}
os=linux
EOF
cat >"$out_dir/$agent.buildinfo" <<EOF
version=${version}
commit=${commit}
arch=${arch}
os=linux
EOF

cd "$out_dir"
sha256sum "$controlplane.tar.gz" "$agent.tar.gz" >"SHA256SUMS-linux-$arch.txt"
cat "SHA256SUMS-linux-$arch.txt"