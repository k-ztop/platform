#!/usr/bin/env bash
# nginx.conf 문법 확인 (NGINX가 있는 리눅스 서버에서). 서버를 띄우지 않는다.
#   bash validate.sh
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$W/logs"
sed "s#^worker_processes 1;#worker_processes 1;\npid $W/nginx.pid;\nerror_log $W/logs/error.log;#" "$HERE/nginx.conf" > "$W/nginx.conf"
nginx -t -p "$W" -c "$W/nginx.conf"
