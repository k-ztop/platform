#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
# Created: 2026-10-18
# Purpose: Script that copies the generated Go code of a committed spec revision into specgen/go.

# Copy the generated Go code (gen/go) of a committed k-ztop/spec revision into specgen/go
# (receiving plan V, specgen/README.md): module github.com/k-ztop/spec/gen/go, used by the
# runtime modules through `replace github.com/k-ztop/spec/gen/go => ../../specgen/go`.
#   ./sync-go.sh [spec checkout, default ../../spec] [revision, default HEAD]
# Never edit specgen/go by hand: change the spec, commit it there, run this.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
spec="${1:-$here/../../spec}"
rev="${2:-HEAD}"
commit="$(git -C "$spec" rev-parse "$rev")"
out="$here/go"
rm -rf "$out/model" "$out/ztop"
mkdir -p "$out"
git -C "$spec" archive "$commit" gen/go | tar -x -C "$out" --strip-components=2
git -C "$spec" show "$commit:LICENSE" > "$out/LICENSE"   # the spec's license travels with the copy
cat > "$out/go.mod" <<MOD
// Generated code of k-ztop/spec $(git -C "$spec" describe --tags --always "$commit") (specgen/sync-go.sh). Do not edit.
module github.com/k-ztop/spec/gen/go

go 1.27

toolchain go1.27.4
MOD
# Lowest versions of indirect modules that govulncheck accepts (2026-10-22:
# x/net GO-2026-6617·6612·6611·6610·6603 fixed in v0.60.0). tidy alone would
# fall back to what grpc asks for.
floors="golang.org/x/net@v0.60.0"
(cd "$out" && go get $floors >/dev/null 2>&1 && go mod tidy >/dev/null)
{
  echo "spec_commit: $commit"
  echo "synced: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "files: gen/go (go-jsonschema models, buf protobuf/gRPC)"
} > "$out/spec.lock"
echo "specgen/go <- spec $commit"
