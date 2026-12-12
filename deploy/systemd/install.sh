#!/bin/sh
# FleetOps Agent install layout (example).
#
# This script creates the minimum layout the systemd unit expects. It is kept in the
# repository so the layout is reviewable, and it is written to be readable rather than
# clever: every step says what it creates and why.
#
# It is an example for documentation and for a test container. It is not wired into
# any required check and it is never executed by the repository's CI pipeline.
#
# Privilege model:
#   * Run as root only for the account and file layout. The Agent itself never runs as
#     root: the unit drops to the dedicated account.
#   * No sudoers entry is created, no shell wrapper is installed and no path is added
#     to the Agent's environment that a remote caller could influence.
set -eu

AGENT_BINARY_SOURCE="${1:-./bin/fleetops-agent}"
SERVICE_ACCOUNT="fleetops-agent"
STATE_DIR="/var/lib/fleetops-agent"
CONFIG_DIR="/etc/fleetops-agent"
BINARY_PATH="/usr/local/bin/fleetops-agent"
UNIT_PATH="/etc/systemd/system/fleetops-agent.service"

if [ "$(id -u)" -ne 0 ]; then
    echo "this script creates system accounts and must run as root" >&2
    exit 1
fi

if [ ! -f "$AGENT_BINARY_SOURCE" ]; then
    echo "agent binary not found: $AGENT_BINARY_SOURCE" >&2
    echo "build it in GitHub Actions and copy the artifact here; do not build on the host" >&2
    exit 1
fi

# 1. A system account with no login shell and no home directory. A service account
#    that cannot log in cannot be used as an interactive foothold.
if ! getent passwd "$SERVICE_ACCOUNT" >/dev/null 2>&1; then
    adduser --system --group --no-create-home --shell /usr/sbin/nologin "$SERVICE_ACCOUNT"
fi

# 2. State directory: 0700, owned by the service account. The Agent's SQLite WAL
#    database lives here. It must be a local persistent disk, never NFS.
install -d -m 0700 -o "$SERVICE_ACCOUNT" -g "$SERVICE_ACCOUNT" "$STATE_DIR"

# 3. Configuration directory: 0750, root-owned. The Agent only reads from it, so it
#    cannot rewrite its own limits. Secrets never belong here; Agent identity keys are
#    owned by the cryptographic adapter (#30) and stay under the state directory.
install -d -m 0750 -o root -g "$SERVICE_ACCOUNT" "$CONFIG_DIR"

# 4. The binary: root-owned, mode 0755, so the service account cannot replace it.
install -m 0755 -o root -g root "$AGENT_BINARY_SOURCE" "$BINARY_PATH"

# 5. The unit file.
install -m 0644 -o root -g root "$(dirname "$0")/fleetops-agent.service" "$UNIT_PATH"

systemctl daemon-reload
systemctl enable "$SERVICE_ACCOUNT.service"

cat <<EOF
FleetOps Agent layout installed.

  account        $SERVICE_ACCOUNT (system account, no login shell)
  binary         $BINARY_PATH
  state          $STATE_DIR (0700, SQLite WAL on local disk)
  configuration  $CONFIG_DIR (0750, read-only for the Agent)
  unit           $UNIT_PATH

Next steps:
  1. Enroll the Agent through the Control Plane bootstrap flow (Issue #9).
     The bootstrap token is written once to $CONFIG_DIR and consumed on first start.
  2. Start the unit: systemctl start $SERVICE_ACCOUNT.service
  3. Verify:          systemctl status $SERVICE_ACCOUNT.service
                      $BINARY_PATH --check --data-dir=$STATE_DIR

The Agent is unprivileged. It does not join the docker group and gets no sudoers
entry. Docker observation requires an explicit operator decision documented in
docs/AGENT-RUNTIME.md, because Docker socket access is root-equivalent.
EOF
