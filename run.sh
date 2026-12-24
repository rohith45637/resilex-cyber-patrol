#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

echo "============================================================"
echo "  RESILEX - Local Cyber Patrolling System (Linux / WSL2)"
echo "============================================================"

if [ ! -f "$ROOT_DIR/.env" ]; then
  if [ -f "$ROOT_DIR/.env.example" ]; then
    echo "[setup] Copying .env.example to .env ..."
    cp "$ROOT_DIR/.env.example" "$ROOT_DIR/.env"
  else
    echo "[warn] .env.example not found; continuing without .env"
  fi
fi

APP_PORT="8001"
if [ -f "$ROOT_DIR/.env" ]; then
  ENV_PORT="$(grep -E '^[[:space:]]*APP_PORT=' "$ROOT_DIR/.env" | tail -n 1 | cut -d '=' -f2- | tr -d '[:space:]\r\"'"'" || true)"
  if [ -n "$ENV_PORT" ]; then
    APP_PORT="$ENV_PORT"
  fi
fi
export VITE_API_PROXY_TARGET="http://127.0.0.1:${APP_PORT}"

VENV_DIR="$ROOT_DIR/backend/.venv"
if [ -x "$VENV_DIR/bin/python" ]; then
  VENV_PY="$VENV_DIR/bin/python"
elif [ -x "$VENV_DIR/Scripts/python.exe" ]; then
  VENV_PY="$VENV_DIR/Scripts/python.exe"
else
  echo "[setup] Creating Python virtual environment in backend/.venv ..."
  PYTHON_BIN="$(command -v python3 || command -v python || true)"
  if [ -z "$PYTHON_BIN" ]; then
    echo "[error] Python 3.11+ is required but not found in PATH."
    exit 1
  fi
  "$PYTHON_BIN" -m venv "$VENV_DIR"
  if [ -x "$VENV_DIR/bin/python" ]; then
    VENV_PY="$VENV_DIR/bin/python"
  else
    VENV_PY="$VENV_DIR/Scripts/python.exe"
  fi
  echo "[setup] Installing backend dependencies ..."
  "$VENV_PY" -m pip install --upgrade pip
  "$VENV_PY" -m pip install -r "$ROOT_DIR/backend/requirements.txt"
fi

if [ ! -d "$ROOT_DIR/frontend/node_modules" ]; then
  echo "[setup] Installing frontend dependencies ..."
  (cd "$ROOT_DIR/frontend" && npm install)
fi

BACKEND_PID=""
FRONTEND_PID=""

cleanup() {
  echo ""
  echo "[stop] Stopping RESILEX services ..."
  if [ -n "$FRONTEND_PID" ] && kill -0 "$FRONTEND_PID" 2>/dev/null; then
    kill "$FRONTEND_PID" 2>/dev/null || true
  fi
  if [ -n "$BACKEND_PID" ] && kill -0 "$BACKEND_PID" 2>/dev/null; then
    kill "$BACKEND_PID" 2>/dev/null || true
  fi
}

trap cleanup EXIT INT TERM

echo "[start] Starting FastAPI backend on 127.0.0.1:${APP_PORT} ..."
(
  cd "$ROOT_DIR/backend"
  exec "$VENV_PY" -m uvicorn app.main:app --host 127.0.0.1 --port "$APP_PORT"
) &
BACKEND_PID=$!

echo "[start] Starting Vite frontend on 127.0.0.1:5173 ..."
(
  cd "$ROOT_DIR/frontend"
  exec npm run dev -- --host 127.0.0.1 --port 5173
) &
FRONTEND_PID=$!

echo ""
echo "============================================================"
echo "  RESILEX is running:"
echo "  - Frontend UI : http://127.0.0.1:5173"
echo "  - Backend API : http://127.0.0.1:${APP_PORT}"
echo "  - Health Check: http://127.0.0.1:${APP_PORT}/health"
echo "  Press Ctrl+C to stop both services."
echo "============================================================"
echo ""

wait
