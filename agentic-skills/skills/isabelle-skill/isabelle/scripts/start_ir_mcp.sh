#!/usr/bin/env bash
# Start / stop the AutoCorrode I/R MCP server (Isabelle/REPL) for agentic proof
# development. Idempotent: clones AutoCorrode if needed, builds a Python venv,
# installs deps (mcp, prompt_toolkit), and launches repl.py against a chosen
# Isabelle, exposing the MCP server at http://127.0.0.1:$IR_MCP_PORT/mcp.
#
# Usage:
#   start_ir_mcp.sh start   [--dir WORKDIR] [--isabelle PATH] [--session S] [--session-dir D]
#   start_ir_mcp.sh stop    [--dir WORKDIR]
#   start_ir_mcp.sh status  [--dir WORKDIR]
#   start_ir_mcp.sh restart [...]
#
# Env overrides:
#   ISABELLE         isabelle binary (default: staged Isabelle2025-2)
#   IR_AUTH_TOKEN    REPL auth token (default: generated -> $WORKDIR/.ir_token)
#   IR_REPL_PORT     REPL TCP port (default 9147)
#   IR_MCP_PORT      MCP HTTP port (default 9148)
#   AUTOCORRODE_REPO git URL (default https://github.com/awslabs/AutoCorrode.git)
set -euo pipefail

DEFAULT_ISABELLE="/home/tobias/agent-secunet-example/container/dependencies/Isabelle2025-2/bin/isabelle"
AUTOCORRODE_REPO="${AUTOCORRODE_REPO:-https://github.com/awslabs/AutoCorrode.git}"
IR_REPL_PORT="${IR_REPL_PORT:-9147}"
IR_MCP_PORT="${IR_MCP_PORT:-9148}"

cmd="${1:-status}"; shift || true
WORKDIR="$PWD"; ISABELLE="${ISABELLE:-$DEFAULT_ISABELLE}"; SESSION="HOL"; SESSION_DIR=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dir)         WORKDIR="$2"; shift 2 ;;
    --isabelle)    ISABELLE="$2"; shift 2 ;;
    --session)     SESSION="$2"; shift 2 ;;
    --session-dir) SESSION_DIR="$2"; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

VENDOR="$WORKDIR/vendor/AutoCorrode"
IR_DIR="$VENDOR/ir"
VENV="$WORKDIR/.venv"
LOG="$WORKDIR/server.log"
PIDFILE="$WORKDIR/server.pid"
TOKENFILE="$WORKDIR/.ir_token"

mcp_url="http://127.0.0.1:${IR_MCP_PORT}/mcp"

port_up() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && exec 3>&- ; }

status() {
  if port_up "$IR_MCP_PORT"; then
    echo "● I/R MCP server UP at $mcp_url"
    [ -f "$TOKENFILE" ] && echo "  token: $(cat "$TOKENFILE")  (IR_AUTH_TOKEN)"
    return 0
  fi
  echo "○ I/R MCP server not reachable on port $IR_MCP_PORT"; return 1
}

stop() {
  if [ -f "$PIDFILE" ]; then
    pid="$(cat "$PIDFILE")"
    kill "$pid" 2>/dev/null && echo "stopped pid $pid" || echo "pid $pid not running"
    rm -f "$PIDFILE"
  fi
  pkill -f "$IR_DIR/repl.py" 2>/dev/null && echo "killed stray repl.py" || true
}

start() {
  [ -x "$ISABELLE" ] || { echo "ERROR: isabelle not found at $ISABELLE (set ISABELLE or --isabelle)" >&2; exit 1; }
  mkdir -p "$WORKDIR"
  if port_up "$IR_MCP_PORT"; then echo "already running:"; status; return 0; fi

  if [ ! -f "$IR_DIR/repl.py" ]; then
    echo "cloning AutoCorrode into $VENDOR ..."
    mkdir -p "$(dirname "$VENDOR")"
    git clone --depth 1 "$AUTOCORRODE_REPO" "$VENDOR"
  fi
  if [ ! -x "$VENV/bin/python" ]; then
    echo "creating venv at $VENV ..."
    python3 -m venv "$VENV"
    "$VENV/bin/pip" install --quiet --upgrade pip
    "$VENV/bin/pip" install --quiet -r "$IR_DIR/requirements.txt"
  fi

  local token
  token="${IR_AUTH_TOKEN:-$(head -c18 /dev/urandom | base64 | tr -d '/+=')}"
  printf '%s' "$token" > "$TOKENFILE"

  echo "launching I/R server (session=$SESSION) ..."
  : > "$LOG"
  # setsid + nohup so the server outlives this shell; readiness is polled below.
  IR_AUTH_TOKEN="$token" ISABELLE="$ISABELLE" \
  setsid nohup "$VENV/bin/python" "$IR_DIR/repl.py" \
      --isabelle "$ISABELLE" --session "$SESSION" ${SESSION_DIR:+--dir "$SESSION_DIR"} \
      --port "$IR_REPL_PORT" --mcp \
      >>"$LOG" 2>&1 < /dev/null &
  echo $! > "$PIDFILE"

  echo -n "waiting for MCP server"
  for _ in $(seq 1 90); do
    if grep -q "MCP server started" "$LOG" 2>/dev/null || port_up "$IR_MCP_PORT"; then
      echo; echo "● ready at $mcp_url"
      echo "  token: $token"
      echo "  point your MCP client at $mcp_url and call connect first (see .mcp.json)"
      return 0
    fi
    echo -n "."; sleep 2
  done
  echo; echo "ERROR: server did not become ready; see $LOG" >&2; tail -20 "$LOG" >&2; exit 1
}

case "$cmd" in
  start)   start ;;
  stop)    stop ;;
  status)  status ;;
  restart) stop; start ;;
  *) echo "usage: $0 {start|stop|status|restart} [--dir D] [--isabelle P] [--session S] [--session-dir D]" >&2; exit 2 ;;
esac
