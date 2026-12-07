#!/usr/bin/env bash
# tethergate node installer (served over pinned HTTPS; run as root)
set -euo pipefail
umask 077

BASE_URL=@@BASE_URL@@
SERVER_HOST=@@SERVER_HOST@@
CONTROL_PORT=@@CONTROL_PORT@@
TOKEN=@@TOKEN@@
PIN=@@PIN@@
BUNDLE_SHA=@@BUNDLE_SHA@@
CA_SHA=@@CA_SHA@@
NODE_NAME=@@NODE_NAME@@
NODE_NAME="${NODE_NAME:-$(hostname -s)}"
ENROLL_PATH=@@ENROLL_PATH@@
AGENT_VERSION=@@AGENT_VERSION@@

log() { printf '[tethergate] %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

# Two supported platforms. Debian-family nodes run systemd and keep state under
# /opt and /etc. GL.iNet KVM appliances run BusyBox init (Buildroot); the overlay
# may be reformatted on major updates, so /userdata is the durable location and a
# kvmd user script restarts the agent at boot.
if [ -d /run/systemd/system ]; then
  INIT=systemd
elif [ -f /etc/init.d/rcS ] && [ -d /etc/kvmd ]; then
  INIT=busybox
else
  die "unsupported init system: need systemd, or Buildroot with /etc/kvmd"
fi

if [ "$INIT" = systemd ]; then
  CONFIG=/etc/tethergate-agent/agent.json
  CERT=/etc/tethergate-agent/client.crt
  KEY=/etc/tethergate-agent/client.key
  CA=/etc/tethergate-agent/ca.crt
  AGENT_HOME=/opt/tethergate-agent
  SERVICE=/etc/systemd/system/tethergate-agent.service
else
  AGENT_HOME=/userdata/tethergate
  CONFIG=$AGENT_HOME/etc/agent.json
  CERT=$AGENT_HOME/etc/client.crt
  KEY=$AGENT_HOME/etc/client.key
  CA=$AGENT_HOME/etc/ca.crt
  HOOK_DIR=/etc/kvmd/user/scripts
  SERVICE=$HOOK_DIR/S99tethergate
fi
CURRENT="$AGENT_HOME/current"

if [ "${TETHER_INSTALL_DRY_RUN:-0}" = "1" ]; then
  log "dry run: init=$INIT agent_home=$AGENT_HOME config=$CONFIG service=$SERVICE"
  exit 0
fi

service_installed() { [ -e "$SERVICE" ] || [ -L "$SERVICE" ]; }
service_restart() {
  if [ "$INIT" = systemd ]; then
    systemctl daemon-reload
    systemctl restart tethergate-agent.service
  else
    "$SERVICE" restart
  fi
}
service_active() {
  if [ "$INIT" = systemd ]; then
    systemctl is-active --quiet tethergate-agent.service
  else
    "$SERVICE" status >/dev/null 2>&1
  fi
}

if [ "${1:-}" = "--uninstall" ]; then
  [ "$(id -u)" -eq 0 ] || die "run as root"
  log "uninstalling tethergate agent ($INIT)"
  if [ "$INIT" = systemd ]; then
    systemctl disable --now tethergate-agent.service >/dev/null 2>&1 || true
    rm -f "$SERVICE"
    systemctl daemon-reload >/dev/null 2>&1 || true
    rm -rf "$AGENT_HOME" /etc/tethergate-agent
  else
    "$SERVICE" stop >/dev/null 2>&1 || true
    rm -f "$SERVICE"
    rm -rf "$AGENT_HOME"
  fi
  log "tethergate agent removed; the server-side node record is unchanged"
  exit 0
fi

[ "$(id -u)" -eq 0 ] || die "run as root: curl ... | sudo bash"
for bin in curl python3 openssl sha256sum tar install hostname; do
  command -v "$bin" >/dev/null 2>&1 || die "missing required command: $bin"
done
if [ "$INIT" = systemd ]; then
  command -v systemctl >/dev/null 2>&1 || die "missing required command: systemctl"
fi
PYTHON="$(command -v python3)"
"$PYTHON" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)' \
  || die "Python 3.10 or newer is required"
case "$(uname -m)" in
  x86_64|aarch64|arm64|armv7l|armv7) ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac
if [ -r /etc/os-release ]; then
  . /etc/os-release
fi
log "installing on ${PRETTY_NAME:-unknown Linux} ($(uname -m), $INIT)"

# Re-running the one-liner after a successful enrollment is an idempotent
# restart. It must happen before downloads because the token is single-use.
# TETHER_INSTALL_UPGRADE=1 forces a fresh bundle and release swap while keeping
# the existing node identity, for moving an older install onto this layout.
if [ "${TETHER_INSTALL_UPGRADE:-0}" != "1" ] && [ -s "$CONFIG" ] && [ -s "$CERT" ] && [ -s "$KEY" ] \
   && [ -s "$CURRENT/tethergate/__init__.py" ] \
   && [ -s "$CURRENT/tethergate/agent.py" ] \
   && [ -s "$CURRENT/tethergate/policy.py" ] \
   && [ -s "$CURRENT/tethergate/protocol.py" ] \
   && [ -s "$CURRENT/tethergate/tripwire.py" ] \
   && service_installed; then
  python3 - "$CONFIG" "$SERVER_HOST" "$CONTROL_PORT" <<'PY' \
    || die "existing install targets a different server; remove it explicitly first"
import json, sys
config, host, port = sys.argv[1:]
data = json.load(open(config))
if data.get("server_host") != host or int(data.get("server_port")) != int(port):
    raise SystemExit(1)
PY
  log "existing enrollment found; restarting agent"
  service_restart
  sleep 1
  service_active || die "existing agent failed to restart"
  log "node is already installed"
  exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
CURL=(curl -fsSL -k --proto '=https' --proto-redir '=https' --tlsv1.2 --pinnedpubkey "$PIN"
      --connect-timeout 10 --max-time 120)

log "downloading agent bundle from $BASE_URL"
"${CURL[@]}" "$BASE_URL/download/$TOKEN/agent.tar.gz" -o "$TMP/agent.tar.gz"
"${CURL[@]}" "$BASE_URL/download/$TOKEN/ca.crt" -o "$TMP/ca.crt"
printf '%s  %s\n' "$BUNDLE_SHA" "$TMP/agent.tar.gz" | sha256sum -c - >/dev/null \
  || die "agent bundle checksum mismatch"
printf '%s  %s\n' "$CA_SHA" "$TMP/ca.crt" | sha256sum -c - >/dev/null \
  || die "CA checksum mismatch"

install -d -m 0755 "$AGENT_HOME" "$AGENT_HOME/releases"
install -d -m 0700 "$(dirname "$CONFIG")"
STAGE="$(mktemp -d "$AGENT_HOME/releases/.staging-XXXXXX")"
trap 'rm -rf "$TMP" "$STAGE"' EXIT
tar -xzf "$TMP/agent.tar.gz" -C "$STAGE"
for name in __init__.py agent.py policy.py protocol.py tripwire.py; do
  [ -s "$STAGE/tethergate/$name" ] || die "agent bundle is missing tethergate/$name"
done
[ -s "$STAGE/tethergate-agent.service" ] || die "agent bundle is missing the service unit"
RELEASE="$AGENT_HOME/releases/$AGENT_VERSION"
rm -rf "$RELEASE"
mv "$STAGE" "$RELEASE"
printf '%s\n' "$BUNDLE_SHA" > "$RELEASE/.tethergate-bundle"
chmod 0644 "$RELEASE/.tethergate-bundle"
if [ -L "$CURRENT" ]; then
  OLD="$(readlink "$CURRENT")"
  ln -sfn "$OLD" "$AGENT_HOME/previous"
fi
ln -sfn "$RELEASE" "$CURRENT"
install -m 0644 "$TMP/ca.crt" "$CA"

if [ -s "$CONFIG" ] && [ -s "$CERT" ] && [ -s "$KEY" ]; then
  log "existing enrollment found; keeping node identity"
  NODE_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["node_id"])' "$CONFIG")"
else
  log "enrolling node '$NODE_NAME'"
  NODE_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
    -out "$KEY" >/dev/null 2>&1 || die "failed to generate client key"
  chmod 0600 "$KEY"
  openssl req -new -key "$KEY" -subj "/CN=$NODE_ID" -out "$TMP/client.csr" \
    >/dev/null 2>&1 || die "failed to generate CSR"

  BASE_URL="$BASE_URL" TOKEN="$TOKEN" ENROLL_PATH="$ENROLL_PATH" NODE_ID="$NODE_ID" \
  AGENT_VERSION="$AGENT_VERSION" CA="$CA" CSR="$TMP/client.csr" CERT="$CERT" \
  ASSIGNED_NAME="$TMP/assigned_name" python3 - <<'PY' || die "enrollment failed"
import json
import os
import ssl
import sys
import urllib.request

base = os.environ["BASE_URL"].rstrip("/")
token = os.environ["TOKEN"]
enroll_path = os.environ["ENROLL_PATH"]
node_id = os.environ["NODE_ID"]
agent_version = os.environ["AGENT_VERSION"]
ca_file = os.environ["CA"]
csr_file = os.environ["CSR"]
cert_file = os.environ["CERT"]
assigned_file = os.environ["ASSIGNED_NAME"]

with open(csr_file, "r", encoding="utf-8") as handle:
    csr_pem = handle.read()
body = json.dumps(
    {
        "node_id": node_id,
        "hostname": os.uname().nodename,
        "agent_version": agent_version,
        "csr_pem": csr_pem,
    }
).encode("utf-8")
request = urllib.request.Request(
    f"{base}{enroll_path}",
    data=body,
    method="POST",
    headers={"Content-Type": "application/json"},
)
context = ssl.create_default_context(cafile=ca_file)
context.minimum_version = ssl.TLSVersion.TLSv1_2
with urllib.request.urlopen(request, context=context, timeout=30) as response:
    payload = json.load(response)
certificate = payload.get("certificate")
if not certificate:
    raise SystemExit("server did not return a certificate")
with open(cert_file, "w", encoding="utf-8") as handle:
    handle.write(certificate)
os.chmod(cert_file, 0o644)
node_name = payload.get("node_name")
if node_name:
    with open(assigned_file, "w", encoding="utf-8") as handle:
        handle.write(node_name)
PY
fi

if [ -s "$TMP/assigned_name" ]; then
  NODE_NAME="$(cat "$TMP/assigned_name")"
fi

python3 - "$CONFIG" "$SERVER_HOST" "$CONTROL_PORT" "$NODE_ID" "$NODE_NAME" \
  "$CERT" "$KEY" "$CA" <<'PY'
import json
import sys

(config, host, port, node_id, node_name, cert, key, ca) = sys.argv[1:]
data = {
    "server_host": host,
    "server_port": int(port),
    "server_name": host,
    "node_id": node_id,
    "node_name": node_name,
    "cert_file": cert,
    "key_file": key,
    "ca_file": ca,
    "heartbeat_seconds": 15,
}
with open(config, "w", encoding="utf-8") as handle:
    json.dump(data, handle, indent=2)
    handle.write("\n")
PY
chmod 0600 "$CONFIG"

if [ "$INIT" = systemd ]; then
  install -m 0644 "$CURRENT/tethergate-agent.service" "$SERVICE"
  sed -i "s#/usr/bin/python3#$PYTHON#" "$SERVICE"
  systemctl daemon-reload
  systemctl enable tethergate-agent.service >/dev/null 2>&1 \
    || die "failed to enable tethergate-agent.service"
  systemctl restart tethergate-agent.service
  sleep 2
  if ! service_active; then
    journalctl -u tethergate-agent.service -n 30 --no-pager >&2 || true
    die "tethergate-agent failed to start"
  fi
else
  mkdir -p "$HOOK_DIR"
  chmod 0755 "$HOOK_DIR"
  cat > "$AGENT_HOME/run.sh" <<'RUN'
#!/bin/sh
# Generated by the tethergate installer. Removed by install.sh --uninstall.
set -u
AGENT_HOME=/userdata/tethergate
CONFIG=$AGENT_HOME/etc/agent.json
LOG=$AGENT_HOME/agent.log
PIDFILE=/run/tethergate-agent.pid
[ -d /run ] || PIDFILE=/var/run/tethergate-agent.pid

running() {
  [ -s "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null
}

start() {
  if running; then echo "tethergate-agent: running"; return 0; fi
  if [ -f "$LOG" ] && [ "$(wc -c < "$LOG")" -gt 1048576 ]; then
    : > "$LOG"
  fi
  (
    while :; do
      cd "$AGENT_HOME/current" 2>/dev/null || { sleep 5; continue; }
      python3 -m tethergate.agent --config "$CONFIG" >>"$LOG" 2>&1
      sleep 5
    done
  ) &
  echo $! > "$PIDFILE"
  echo "tethergate-agent: started"
}

stop() {
  if running; then kill "$(cat "$PIDFILE")" 2>/dev/null || true; fi
  for proc in /proc/[0-9]*; do
    [ -r "$proc/cmdline" ] || continue
    cmdline=$(tr '\0' ' ' < "$proc/cmdline" 2>/dev/null) || continue
    case "$cmdline" in
      *tethergate.agent*) kill "${proc#/proc/}" 2>/dev/null || true ;;
    esac
  done
  rm -f "$PIDFILE"
  echo "tethergate-agent: stopped"
}

status() {
  if running; then echo "tethergate-agent: running"; return 0; fi
  echo "tethergate-agent: not running"
  return 1
}

case "${1:-}" in
  start) start ;;
  stop) stop ;;
  restart) stop; start ;;
  status) status ;;
  *) echo "usage: $0 {start|stop|restart|status}" >&2; exit 2 ;;
esac
RUN
  chmod 0755 "$AGENT_HOME/run.sh"
  ln -sfn "$AGENT_HOME/run.sh" "$SERVICE"
  service_restart >/dev/null 2>&1 || die "failed to start tethergate-agent"
  sleep 2
  if ! service_active; then
    tail -n 30 "$AGENT_HOME/agent.log" >&2 || true
    die "tethergate-agent failed to start"
  fi
fi
log "node '$NODE_NAME' is installed and the agent is running ($INIT)"
