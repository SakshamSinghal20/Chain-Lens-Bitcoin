#!/usr/bin/env bash
set -euo pipefail

###############################################################################
# web.sh — Start the ChainLens Bitcoin transaction web visualizer
#
# Usage:
#   ./web.sh           # starts on port 3000
#   PORT=8080 ./web.sh # starts on port 8080
###############################################################################

PORT="${PORT:-3000}"

# Install Flask if not already installed
if ! python3 -c "import flask" 2>/dev/null; then
  echo "Installing Flask..." >&2
  python3 -m pip install flask --quiet
fi

# Print URL to stdout (required by spec)
echo "http://127.0.0.1:${PORT}"

# Start the Flask server (blocks until killed)
exec python3 web/server.py
