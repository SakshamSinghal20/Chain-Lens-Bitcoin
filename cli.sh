#!/usr/bin/env bash
set -euo pipefail

mkdir -p out

python3 main.py "$@"
