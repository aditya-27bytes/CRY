#!/usr/bin/env bash
# Portable runner for CRY on macOS / Linux / WSL (runs without manual venv activation)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ -f "$SCRIPT_DIR/.venv/bin/python" ]; then
    exec "$SCRIPT_DIR/.venv/bin/python" -m cry.cli "$@"
elif [ -f "$SCRIPT_DIR/.venv/Scripts/python.exe" ]; then
    exec "$SCRIPT_DIR/.venv/Scripts/python.exe" -m cry.cli "$@"
elif command -v python3 &>/dev/null; then
    exec python3 -m cry.cli "$@"
elif command -v python &>/dev/null; then
    exec python -m cry.cli "$@"
else
    echo "Error: Python runtime not found. Please install Python 3.11+." >&2
    exit 1
fi
