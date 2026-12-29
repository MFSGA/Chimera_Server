#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
exec cargo watch -i '*.log' -x 'run --locked -p chimera_server_app -- . --config examples/xray-compatible/vless-tcp-reality.json5'
