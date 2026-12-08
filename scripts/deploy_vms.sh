#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
BUNDLE_DIR="${ROOT_DIR}/dist/vm_bundle"

CLIENT_VM_IP="${CLIENT_VM_IP:-10.204.138.16}"
SERVER_VM_IP="${SERVER_VM_IP:-10.204.138.54}"
SSH_USER="${SSH_USER:-root}"
export SSHPASS="${SSHPASS:-pass}"

AGENT_PORT="${AGENT_PORT:-9101}"
ORCH_PORT="${ORCH_PORT:-9100}"
REMOTE_DIR="/opt/tlsgen"

ORCH_DATA_DIR="${TLSGEN_DATA_DIR:-${ROOT_DIR}/data}"
ORCH_PID_FILE="${ORCH_DATA_DIR}/orchestrator.pid"
ORCH_LOG_FILE="${ORCH_DATA_DIR}/orchestrator.log"

SSH_OPTS=(
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o ConnectTimeout=10
  -o LogLevel=ERROR
)

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Deploys dist/vm_bundle/ to /opt/tlsgen/ on Client VM (${CLIENT_VM_IP}) and
Server VM (${SERVER_VM_IP}) via sshpass, cleans stale proto 199 routes, restarts
tlsgen_agent.py (:9101), and starts/restarts the Orchestrator (:9100) locally.

Environment variables:
  SSHPASS         SSH password for sshpass (default: pass)
  SSH_USER        Remote SSH user (default: root)
  CLIENT_VM_IP    Client VM IP (default: 10.204.138.16)
  SERVER_VM_IP    Server VM IP (default: 10.204.138.54)
  AGENT_PORT      VM agent HTTP port (default: 9101)
  ORCH_PORT       Local orchestrator HTTP port (default: 9100)

Options:
  -h, --help      Show this help message and exit
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "[deploy] ERROR: Required command '$1' not found." >&2
    exit 1
  fi
}

require_cmd sshpass
require_cmd ssh
require_cmd scp
require_cmd python3
require_cmd uvicorn

if [[ ! -x "${BUNDLE_DIR}/bin/tlsgen-engine" || ! -f "${BUNDLE_DIR}/agent/tlsgen_agent.py" ]]; then
  echo "[deploy] ERROR: VM bundle missing in ${BUNDLE_DIR}. Run scripts/build.sh first." >&2
  exit 1
fi

wait_http_200() {
  local url="$1"
  local label="$2"
  local timeout_sec="${3:-20}"
  python3 - "$url" "$label" "$timeout_sec" <<'PY'
import sys, time, urllib.request, urllib.error

url, label, timeout = sys.argv[1], sys.argv[2], float(sys.argv[3])
deadline = time.monotonic() + timeout
last_err = None
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen(url, timeout=3.0) as resp:
            if resp.status == 200:
                body = resp.read().decode("utf-8", errors="replace")
                print(f"[deploy] {label} healthy (HTTP 200): {body[:160]}...")
                sys.exit(0)
    except Exception as exc:
        last_err = exc
    time.sleep(0.5)
print(f"[deploy] ERROR: Timed out waiting for {label} at {url}: {last_err}", file=sys.stderr)
sys.exit(1)
PY
}

deploy_vm() {
  local vm_ip="$1"
  local role="$2"
  local target="${SSH_USER}@${vm_ip}"

  echo "[deploy] === Deploying ${role} VM (${vm_ip}) ==="

  # 1. Stop any previously running tlsgen_agent.py cleanly + reap stale proto 199 routes.
  #    Never touch existing VM services or reserved ports (2001,2002,8000-8002,8080,30000-31099).
  sshpass -e ssh "${SSH_OPTS[@]}" "${target}" \
    "REMOTE_DIR='${REMOTE_DIR}' bash -s" <<'REMOTE_STOP'
set -euo pipefail
mkdir -p "${REMOTE_DIR}/bin" "${REMOTE_DIR}/agent" /var/run/tlsgen-agent /var/log

stop_pid_gracefully() {
  local pid="$1"
  if [[ -z "${pid}" ]] || ! kill -0 "${pid}" 2>/dev/null; then
    return 0
  fi
  kill -TERM "${pid}" 2>/dev/null || true
  for _ in $(seq 1 25); do
    if ! kill -0 "${pid}" 2>/dev/null; then
      return 0
    fi
    sleep 0.2
  done
  kill -KILL "${pid}" 2>/dev/null || true
}

PID_FILE="/var/run/tlsgen-agent/agent.pid"
if [[ -f "${PID_FILE}" ]]; then
  old_pid="$(tr -d '[:space:]' < "${PID_FILE}" || true)"
  if [[ -n "${old_pid}" && -r "/proc/${old_pid}/cmdline" ]]; then
    if tr '\0' ' ' < "/proc/${old_pid}/cmdline" | grep -q "tlsgen_agent.py"; then
      echo "[vm] Stopping previous tlsgen_agent.py via PID file (pid=${old_pid})..."
      stop_pid_gracefully "${old_pid}"
    fi
  fi
  rm -f "${PID_FILE}"
fi

# Also catch any tlsgen_agent.py not tracked by PID file without matching this bash shell
while IFS= read -r pid; do
  [[ -z "${pid}" || "${pid}" == "$$" || "${pid}" == "${PPID}" ]] && continue
  if [[ -r "/proc/${pid}/cmdline" ]]; then
    cmd="$(tr '\0' ' ' < "/proc/${pid}/cmdline" || true)"
    if [[ "${cmd}" == *python* && "${cmd}" == *tlsgen_agent.py* ]]; then
      echo "[vm] Stopping untracked tlsgen_agent.py (pid=${pid})..."
      stop_pid_gracefully "${pid}"
    fi
  fi
done < <(pgrep -f 'python' || true)

# Stop any orphaned tlsgen-engine binary (exact process name match only)
while IFS= read -r epid; do
  [[ -z "${epid}" ]] && continue
  echo "[vm] Stopping orphaned tlsgen-engine (pid=${epid})..."
  stop_pid_gracefully "${epid}"
done < <(pgrep -x 'tlsgen-engine' || true)

# Clean stale proto 199 routes only (never touches proto kernel/dhcp/static)
ip -4 route flush table main proto 199 2>/dev/null || true
ip -4 route flush table local proto 199 2>/dev/null || true
rm -f /var/run/tlsgen-agent/routes.json /tmp/tlsgen-agent/routes.json
REMOTE_STOP

  # 2. Copy staged VM bundle to /opt/tlsgen/
  echo "[deploy] Uploading bundle to ${target}:${REMOTE_DIR}/..."
  sshpass -e scp "${SSH_OPTS[@]}" \
    "${BUNDLE_DIR}/bin/tlsgen-engine" \
    "${target}:${REMOTE_DIR}/bin/tlsgen-engine.new"
  sshpass -e scp "${SSH_OPTS[@]}" \
    "${BUNDLE_DIR}/agent/"*.py \
    "${target}:${REMOTE_DIR}/agent/"

  # 3. Activate binary and start tlsgen_agent.py via nohup + setsid
  sshpass -e ssh "${SSH_OPTS[@]}" "${target}" \
    "REMOTE_DIR='${REMOTE_DIR}' ROLE='${role}' AGENT_PORT='${AGENT_PORT}' bash -s" <<'REMOTE_START'
set -euo pipefail
mv -f "${REMOTE_DIR}/bin/tlsgen-engine.new" "${REMOTE_DIR}/bin/tlsgen-engine"
chmod 0755 "${REMOTE_DIR}/bin/tlsgen-engine" "${REMOTE_DIR}/agent/tlsgen_agent.py"

cd "${REMOTE_DIR}"
PYTHONPATH="${REMOTE_DIR}" \
TLSGEN_ENGINE_BIN="${REMOTE_DIR}/bin/tlsgen-engine" \
  nohup setsid python3 "${REMOTE_DIR}/agent/tlsgen_agent.py" \
    --host 0.0.0.0 --port "${AGENT_PORT}" --role "${ROLE}" \
    </dev/null >/var/log/tlsgen-agent.log 2>&1 &

agent_pid=$!
echo "${agent_pid}" > /var/run/tlsgen-agent/agent.pid
sleep 0.3
if ! kill -0 "${agent_pid}" 2>/dev/null; then
  echo "[vm] ERROR: tlsgen_agent.py exited immediately. Log tail:" >&2
  tail -n 40 /var/log/tlsgen-agent.log >&2 || true
  exit 1
fi
REMOTE_START

  # 4. Wait for GET /health HTTP 200
  if ! wait_http_200 "http://${vm_ip}:${AGENT_PORT}/health" "${role} agent (${vm_ip}:${AGENT_PORT})" 20; then
    sshpass -e ssh "${SSH_OPTS[@]}" "${target}" "tail -n 40 /var/log/tlsgen-agent.log" >&2 || true
    exit 1
  fi
}

restart_orchestrator() {
  echo "[deploy] === Starting/restarting Orchestrator & Web UI (:${ORCH_PORT}) ==="
  mkdir -p "${ORCH_DATA_DIR}"

  if [[ -f "${ORCH_PID_FILE}" ]]; then
    old_orch_pid="$(tr -d '[:space:]' < "${ORCH_PID_FILE}" || true)"
    if [[ -n "${old_orch_pid}" ]] && kill -0 "${old_orch_pid}" 2>/dev/null; then
      if [[ -r "/proc/${old_orch_pid}/cmdline" ]] && tr '\0' ' ' < "/proc/${old_orch_pid}/cmdline" | grep -q "orchestrator.app"; then
        echo "[deploy] Stopping previous Orchestrator via PID file (pid=${old_orch_pid})..."
        kill -TERM "${old_orch_pid}" 2>/dev/null || true
        for _ in $(seq 1 25); do
          kill -0 "${old_orch_pid}" 2>/dev/null || break
          sleep 0.2
        done
        kill -KILL "${old_orch_pid}" 2>/dev/null || true
      fi
    fi
    rm -f "${ORCH_PID_FILE}"
  fi

  # Also stop any untracked uvicorn orchestrator.app process
  while IFS= read -r pid; do
    [[ -z "${pid}" || "${pid}" == "$$" || "${pid}" == "${PPID}" ]] && continue
    if [[ -r "/proc/${pid}/cmdline" ]]; then
      cmd="$(tr '\0' ' ' < "/proc/${pid}/cmdline" || true)"
      if [[ "${cmd}" == *uvicorn* && "${cmd}" == *orchestrator.app* ]]; then
        echo "[deploy] Stopping untracked Orchestrator (pid=${pid})..."
        kill -TERM "${pid}" 2>/dev/null || true
        for _ in $(seq 1 25); do
          kill -0 "${pid}" 2>/dev/null || break
          sleep 0.2
        done
        kill -KILL "${pid}" 2>/dev/null || true
      fi
    fi
  done < <(pgrep -f 'uvicorn.*orchestrator\.app' || true)

  cd "${ROOT_DIR}"
  PYTHONPATH="${ROOT_DIR}" \
  TLSGEN_CLIENT_AGENT="http://${CLIENT_VM_IP}:${AGENT_PORT}" \
  TLSGEN_SERVER_AGENT="http://${SERVER_VM_IP}:${AGENT_PORT}" \
  TLSGEN_ENGINE_BIN="${ROOT_DIR}/engine/build/tlsgen-engine" \
  TLSGEN_DATA_DIR="${ORCH_DATA_DIR}" \
    nohup setsid uvicorn orchestrator.app:create_app --factory \
      --host 0.0.0.0 --port "${ORCH_PORT}" \
      </dev/null >"${ORCH_LOG_FILE}" 2>&1 &

  orch_pid=$!
  echo "${orch_pid}" > "${ORCH_PID_FILE}"

  if ! wait_http_200 "http://127.0.0.1:${ORCH_PORT}/api/cluster/status" "Orchestrator (127.0.0.1:${ORCH_PORT})" 20; then
    tail -n 50 "${ORCH_LOG_FILE}" >&2 || true
    exit 1
  fi
}

deploy_vm "${SERVER_VM_IP}" "server"
deploy_vm "${CLIENT_VM_IP}" "client"
restart_orchestrator

echo "[deploy] All components deployed and healthy."
echo "[deploy]   Client Agent : http://${CLIENT_VM_IP}:${AGENT_PORT}/health"
echo "[deploy]   Server Agent : http://${SERVER_VM_IP}:${AGENT_PORT}/health"
echo "[deploy]   Orchestrator : http://127.0.0.1:${ORCH_PORT}/api/cluster/status"
