#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
# Created: 2026-10-21
# Purpose: Script that makes a test device CA, device client certificates and a gateway server certificate with OpenSSL.

# 시험용 기기 CA와 기기 인증서(nginx-mtls.conf). 실제 배치는 기관의 기기 CA(단말 관리·PKI)가 발급한다.
#
#   bash device-cert.sh ca     <폴더>                 # 시험 기기 CA (device-ca.crt / device-ca.key, 365일)
#   bash device-cert.sh device <폴더> <기기 id> [일]  # 기기 인증서 <기기 id>.crt/.key (기본 30일, 최대 365일)
#   bash device-cert.sh server <폴더> <DNS 이름>      # 게이트웨이 서버 인증서 gateway.crt/.key (시험 서버 CA gateway-ca.crt로 서명)
#
# 기기 인증서: 주체 CN=<기기 id>, URI SAN urn:ztop:device:<기기 id>, 확장 키 용도 clientAuth.
# NGINX는 CN을, Envoy는 URI SAN을 읽는다. 기기 id는 영문·숫자·. _ - (첫 글자 영문·숫자), 128자까지.
# 비밀 키는 600, 폴더는 700. CA 키는 시험이 끝나면 지운다.
set -euo pipefail
umask 077
die() { echo "device-cert.sh: $*" >&2; exit 2; }
CMD=${1:-}; DIR=${2:-}
if [ -z "$CMD" ] || [ -z "$DIR" ]; then die "사용법: device-cert.sh ca|device|server <폴더> [...]"; fi
mkdir -p "$DIR"; chmod 700 "$DIR"
EXT=$(mktemp); trap 'rm -f "$EXT"' EXIT

case "$CMD" in
  ca)
    [ -e "$DIR/device-ca.key" ] && die "$DIR/device-ca.key 가 이미 있습니다"
    openssl ecparam -name prime256v1 -genkey -noout -out "$DIR/device-ca.key"
    openssl req -new -x509 -sha256 -days 365 -key "$DIR/device-ca.key" -subj "/O=K-ZTOP test/CN=K-ZTOP test device CA" \
      -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -out "$DIR/device-ca.crt"
    chmod 644 "$DIR/device-ca.crt"
    echo "$DIR/device-ca.crt"
    ;;
  device)
    ID=${3:-}; DAYS=${4:-30}
    [[ $ID =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || die "기기 id '$ID': 영문·숫자·. _ - 만, 128자까지"
    if ! [[ $DAYS =~ ^[0-9]+$ ]] || [ "$DAYS" -lt 1 ] || [ "$DAYS" -gt 365 ]; then die "유효 기간은 1~365일"; fi
    [ -r "$DIR/device-ca.key" ] || die "$DIR/device-ca.key 가 없습니다 (먼저 ca)"
    printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' 'extendedKeyUsage=clientAuth' \
      "subjectAltName=URI:urn:ztop:device:$ID" 'authorityKeyIdentifier=keyid' > "$EXT"
    openssl ecparam -name prime256v1 -genkey -noout -out "$DIR/$ID.key"
    openssl req -new -sha256 -key "$DIR/$ID.key" -subj "/O=K-ZTOP test/CN=$ID" |
      openssl x509 -req -sha256 -days "$DAYS" -CA "$DIR/device-ca.crt" -CAkey "$DIR/device-ca.key" -set_serial "0x$(openssl rand -hex 16)" \
        -extfile "$EXT" -out "$DIR/$ID.crt" 2>/dev/null
    chmod 644 "$DIR/$ID.crt"
    echo "$DIR/$ID.crt"; echo "$DIR/$ID.key"
    ;;
  server)
    NAME=${3:-}
    [[ $NAME =~ ^[A-Za-z0-9.-]{1,253}$ ]] || die "DNS 이름 '$NAME' 이 올바르지 않습니다"
    if [ ! -e "$DIR/gateway-ca.key" ]; then
      openssl ecparam -name prime256v1 -genkey -noout -out "$DIR/gateway-ca.key"
      openssl req -new -x509 -sha256 -days 365 -key "$DIR/gateway-ca.key" -subj "/O=K-ZTOP test/CN=K-ZTOP test gateway CA" \
        -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -out "$DIR/gateway-ca.crt"
      chmod 644 "$DIR/gateway-ca.crt"
    fi
    printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' 'extendedKeyUsage=serverAuth' \
      "subjectAltName=DNS:$NAME" 'authorityKeyIdentifier=keyid' > "$EXT"
    openssl ecparam -name prime256v1 -genkey -noout -out "$DIR/gateway.key"
    openssl req -new -sha256 -key "$DIR/gateway.key" -subj "/O=K-ZTOP test/CN=$NAME" |
      openssl x509 -req -sha256 -days 90 -CA "$DIR/gateway-ca.crt" -CAkey "$DIR/gateway-ca.key" -set_serial "0x$(openssl rand -hex 16)" \
        -extfile "$EXT" -out "$DIR/gateway.crt" 2>/dev/null
    chmod 644 "$DIR/gateway.crt"
    echo "$DIR/gateway.crt"; echo "$DIR/gateway.key"
    ;;
  *) die "알 수 없는 명령 '$CMD' (ca|device|server)";;
esac
