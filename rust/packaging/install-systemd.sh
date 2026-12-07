#!/usr/bin/env bash
# Install or remove the Rust node agent as a systemd service on a Debian-style host.
#
#   install-systemd.sh /path/to/tethergate-agent
#   install-systemd.sh --uninstall [--purge]
#
# Enrollment and agent.json are handled by the standard Tethergate installer;
# this script only swaps the runtime that systemd starts, keeping node identity.
set -euo pipefail

AGENT_HOME=/opt/tethergate-agent
BIN=$AGENT_HOME/bin/tethergate-agent
CONFIG=/etc/tethergate-agent/agent.json
UNIT=/etc/systemd/system/tethergate-agent.service
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

log() { printf '[tethergate-rust] %s\n' "$*"; }
die() { printf '[tethergate-rust] error: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = "0" ] || die "run as root"
[ -d /run/systemd/system ] || die "systemd is required for this installer"

if [ "${1:-}" = "--uninstall" ]; then
  systemctl disable --now tethergate-agent.service 2>/dev/null || true
  rm -f "$UNIT"
  systemctl daemon-reload
  rm -rf "$AGENT_HOME"
  if [ "${2:-}" = "--purge" ]; then
    rm -rf /etc/tethergate-agent
    log "removed the agent, unit, and node identity"
  else
    log "removed the agent and unit; node identity kept in /etc/tethergate-agent"
  fi
  exit 0
fi

SOURCE=${1:-}
[ -n "$SOURCE" ] || die "usage: $0 /path/to/tethergate-agent"
[ -x "$SOURCE" ] || die "agent binary is not executable: $SOURCE"
[ -s "$CONFIG" ] || die "missing $CONFIG; enroll the node with the standard installer first"

install -d -m 0755 "$AGENT_HOME" "$AGENT_HOME/bin"
install -m 0755 "$SOURCE" "$BIN"
install -m 0644 "$HERE/tethergate-agent.service" "$UNIT"

systemctl daemon-reload
systemctl enable tethergate-agent.service >/dev/null
systemctl restart tethergate-agent.service
sleep 2
if systemctl is-active --quiet tethergate-agent.service; then
  log "Rust agent is running ($($BIN version))"
else
  journalctl -u tethergate-agent.service -n 30 --no-pager || true
  die "agent failed to start"
fi
