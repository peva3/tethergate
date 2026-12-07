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
