#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
# Created: 2026-10-18
# Purpose: Script that checks the syntax of the sample nginx.conf without starting a server.

# nginx.conf 문법 확인 (NGINX가 있는 리눅스 서버에서). 서버를 띄우지 않는다.
#   bash validate.sh
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$W/logs"
sed "s#^worker_processes 1;#worker_processes 1;\npid $W/nginx.pid;\nerror_log $W/logs/error.log;#" "$HERE/nginx.conf" > "$W/nginx.conf"
nginx -t -p "$W" -c "$W/nginx.conf"
