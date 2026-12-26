#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

# 若專案內有 .venv 就自動啟用，沒有則使用當前環境的指令
if [ -f "$PROJECT_DIR/.venv/bin/activate" ]; then
  # shellcheck disable=SC1091
  source "$PROJECT_DIR/.venv/bin/activate"
fi

UVICORN_ARGS=(backend.main:app --host 127.0.0.1 --port 8000)
if [ "${1:-}" = "--reload" ]; then
  UVICORN_ARGS+=(--reload --reload-dir backend)
  echo "⚙️ 開發模式：已啟用 FastAPI 自動重載（僅監控 backend/）"
fi

UVICORN_PID=""
STREAMLIT_PID=""

cleanup() {
  trap - INT TERM EXIT
  echo ""
  echo "🛑 正在關閉 CERA 後端與儀表板..."
  [ -n "$UVICORN_PID" ] && kill "$UVICORN_PID" 2>/dev/null || true
  [ -n "$STREAMLIT_PID" ] && kill "$STREAMLIT_PID" 2>/dev/null || true
  wait 2>/dev/null || true
  echo "✅ 已全部關閉"
}

trap cleanup INT TERM EXIT

echo "🚀 啟動 CERA FastAPI 後端：http://127.0.0.1:8000"
uvicorn "${UVICORN_ARGS[@]}" &
UVICORN_PID=$!

echo "📊 啟動 Streamlit 儀表板：http://localhost:8501"
streamlit run dashboard/app.py --server.headless true &
STREAMLIT_PID=$!

echo "💡 按下 Ctrl+C 即可同時關閉兩個服務"
wait -n "$UVICORN_PID" "$STREAMLIT_PID"