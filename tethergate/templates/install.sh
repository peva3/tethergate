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
# Node runtime. The static Rust agent is the default whenever the server serves
# artifacts for this architecture; TETHER_INSTALL_RUNTIME=python keeps the
# Python bundle, and =rust forces the static agent.
RUNTIME=${TETHER_INSTALL_RUNTIME:-@@AGENT_RUNTIME@@}
case "$RUNTIME" in
  rust|python) ;;
  *) die "TETHER_INSTALL_RUNTIME must be 'rust' or 'python'" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) RUST_ARCH=x86_64 ;;
  aarch64|arm64) RUST_ARCH=aarch64 ;;
  armv7l|armv7) RUST_ARCH=armv7 ;;
  *) RUST_ARCH="" ;;
esac
if [ "$RUNTIME" = rust ] && [ -z "$RUST_ARCH" ]; then
  die "the Rust agent is not built for $(uname -m); set TETHER_INSTALL_RUNTIME=python"
fi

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
  log "dry run: init=$INIT runtime=$RUNTIME arch=${RUST_ARCH:-n/a} agent_home=$AGENT_HOME config=$CONFIG service=$SERVICE"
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
agent_payload_installed() {
  if [ "$RUNTIME" = rust ]; then
    [ -x "$AGENT_HOME/bin/tethergate-agent" ]
  else
    [ -s "$CURRENT/tethergate/__init__.py" ] \
      && [ -s "$CURRENT/tethergate/agent.py" ] \
      && [ -s "$CURRENT/tethergate/policy.py" ] \
      && [ -s "$CURRENT/tethergate/protocol.py" ] \
      && [ -s "$CURRENT/tethergate/tripwire.py" ]
  fi
}

if [ "${TETHER_INSTALL_UPGRADE:-0}" != "1" ] && [ -s "$CONFIG" ] && [ -s "$CERT" ] && [ -s "$KEY" ] \
   && agent_payload_installed && service_installed; then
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

log "downloading certificate from $BASE_URL"
"${CURL[@]}" "$BASE_URL/download/$TOKEN/ca.crt" -o "$TMP/ca.crt"
printf '%s  %s\n' "$CA_SHA" "$TMP/ca.crt" | sha256sum -c - >/dev/null \
  || die "CA checksum mismatch"
install -d -m 0755 "$AGENT_HOME"
install -d -m 0700 "$(dirname "$CONFIG")"
install -m 0644 "$TMP/ca.crt" "$CA"

UPDATE_KEY=""
if [ "$RUNTIME" = python ]; then
  log "downloading Python agent bundle from $BASE_URL"
  "${CURL[@]}" "$BASE_URL/download/$TOKEN/agent.tar.gz" -o "$TMP/agent.tar.gz"
  printf '%s  %s\n' "$BUNDLE_SHA" "$TMP/agent.tar.gz" | sha256sum -c - >/dev/null \
    || die "agent bundle checksum mismatch"

  install -d -m 0755 "$AGENT_HOME/releases"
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
else
  log "downloading Rust agent $AGENT_VERSION ($RUST_ARCH) from $BASE_URL"
  install -d -m 0755 "$AGENT_HOME/bin"
  "${CURL[@]}" "$BASE_URL/download/$TOKEN/agent-$RUST_ARCH" -o "$TMP/tethergate-agent"
  "${CURL[@]}" "$BASE_URL/download/$TOKEN/agent-$RUST_ARCH.sha256" \
    -o "$TMP/tethergate-agent.sha256"
  printf '%s  %s\n' "$(tr -d '\n' < "$TMP/tethergate-agent.sha256")" \
    "$TMP/tethergate-agent" | sha256sum -c - >/dev/null \
    || die "Rust agent checksum mismatch"
  if [ -x "$AGENT_HOME/bin/tethergate-agent" ]; then
    cp -f "$AGENT_HOME/bin/tethergate-agent" "$AGENT_HOME/bin/tethergate-agent.prev"
  fi
  install -m 0755 "$TMP/tethergate-agent" "$AGENT_HOME/bin/tethergate-agent"
  # Optional signature pin: the server serves the update signing key when one is
  # configured, and the agent then requires every future update to be signed.
  if "${CURL[@]}" "$BASE_URL/download/$TOKEN/update.pub" -o "$TMP/update.pub" 2>/dev/null; then
    install -m 0644 "$TMP/update.pub" "$(dirname "$CONFIG")/update.pub"
    UPDATE_KEY="update.pub"
  fi
fi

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
  "$CERT" "$KEY" "$CA" "$UPDATE_KEY" <<'PY'
import json
import sys

(config, host, port, node_id, node_name, cert, key, ca, update_key) = sys.argv[1:]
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
if update_key:
    data["update_public_key"] = update_key
with open(config, "w", encoding="utf-8") as handle:
    json.dump(data, handle, indent=2)
    handle.write("\n")
PY
chmod 0600 "$CONFIG"

if [ "$INIT" = systemd ] && [ "$RUNTIME" = rust ]; then
  cat > "$SERVICE" <<UNIT
[Unit]
Description=Tethergate node agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$AGENT_HOME/bin/tethergate-agent run --config $CONFIG
Restart=always
RestartSec=5
NoNewPrivileges=yes
PrivateTmp=yes
UMask=0077
TasksMax=1024
MemoryMax=4G
CPUQuota=400%
LimitNOFILE=1024
LimitNPROC=512

[Install]
WantedBy=multi-user.target
UNIT
  chmod 0644 "$SERVICE"
  systemctl daemon-reload
  systemctl enable tethergate-agent.service >/dev/null 2>&1 \
    || die "failed to enable tethergate-agent.service"
  systemctl restart tethergate-agent.service
  sleep 2
  if ! service_active; then
    journalctl -u tethergate-agent.service -n 30 --no-pager >&2 || true
    die "tethergate-agent failed to start"
  fi
elif [ "$INIT" = systemd ]; then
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
  if [ "$RUNTIME" = rust ]; then
    cat > "$AGENT_HOME/run.sh" <<'RUN'
#!/bin/sh
# Supervises the Rust node agent on a BusyBox host (for example GL.iNet RM1).
# Install as /userdata/tethergate/run.sh and link it from an init hook:
#   ln -sfn /userdata/tethergate/run.sh /etc/kvmd/user/scripts/S99tethergate
AGENT_HOME=${AGENT_HOME:-/userdata/tethergate}
CONFIG=${CONFIG:-$AGENT_HOME/etc/agent.json}
BIN=${BIN:-$AGENT_HOME/bin/tethergate-agent}
LOG=${LOG:-$AGENT_HOME/agent.log}
PIDFILE=/run/tethergate-agent.pid
[ -d /run ] || PIDFILE=/var/run/tethergate-agent.pid
ulimit -c 0 2>/dev/null || true
ulimit -f 524288 2>/dev/null || true
ulimit -n 1024 2>/dev/null || true
ulimit -u 512 2>/dev/null || true

running() {
  [ -s "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null
}

start() {
  if running; then echo "tethergate-agent: running"; return 0; fi
  if [ -s "$LOG" ] && [ "$(wc -c < "$LOG")" -gt 1048576 ]; then : > "$LOG"; fi
  # Match by PID file instead of command line: a stop/restart invoked from a
  # shell whose command text mentions the agent must not kill that shell.
  if command -v setsid >/dev/null 2>&1; then
    setsid sh -c 'echo $$ > "$1"; while :; do "$2" run --config "$3" >>"$4" 2>&1; sleep 5; done' \
      sh "$PIDFILE" "$BIN" "$CONFIG" "$LOG" </dev/null >/dev/null 2>&1 &
  else
    nohup sh -c 'echo $$ > "$1"; while :; do "$2" run --config "$3" >>"$4" 2>&1; sleep 5; done' \
      sh "$PIDFILE" "$BIN" "$CONFIG" "$LOG" </dev/null >/dev/null 2>&1 &
  fi
  sleep 1
  echo "tethergate-agent: started"
}

stop() {
  if [ -s "$PIDFILE" ]; then kill "$(cat "$PIDFILE")" 2>/dev/null || true; fi
  for proc in /proc/[0-9]*; do
    pid=${proc#/proc/}
    exe=$(readlink "$proc/exe" 2>/dev/null) || continue
    # A binary replaced in place shows up as "<path> (deleted)"; it is still the
    # agent and must be stopped.
    case "$exe" in
      "$BIN"|"$BIN (deleted)") kill "$pid" 2>/dev/null || true ;;
    esac
  done
  rm -f "$PIDFILE"
  echo "tethergate-agent: stopped"
}

status() {
  if running; then echo "tethergate-agent: running"; else echo "tethergate-agent: not running"; return 1; fi
}

case "${1:-start}" in
  start) start ;;
  stop) stop ;;
  restart) stop; sleep 1; start ;;
  status) status ;;
  *) echo "usage: $0 {start|stop|restart|status}"; exit 2 ;;
esac
RUN
  else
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
  fi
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
