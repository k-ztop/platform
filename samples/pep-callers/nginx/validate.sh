#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
# Created: 2026-10-18
# Purpose: Script that checks the syntax of the sample NGINX configurations without starting a server.

# nginx.conf·nginx-mtls.conf 문법 확인 (NGINX가 있는 리눅스 서버에서). 서버를 띄우지 않는다.
# nginx-mtls.conf의 인증서 경로는 임시 폴더에 만든 시험 인증서(device-cert.sh)로 바꿔 확인한다.
#   bash validate.sh
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$W/logs"
bash "$HERE/device-cert.sh" ca "$W/pki" >/dev/null
bash "$HERE/device-cert.sh" server "$W/pki" gateway.example.test >/dev/null
for c in nginx.conf nginx-mtls.conf; do
  sed -e "s#^worker_processes 1;#worker_processes 1;\npid $W/nginx.pid;\nerror_log $W/logs/error.log;#" \
      -e "s#/etc/nginx/ztop/#$W/pki/#g" "$HERE/$c" > "$W/$c"
  nginx -t -p "$W" -c "$W/$c"
done
