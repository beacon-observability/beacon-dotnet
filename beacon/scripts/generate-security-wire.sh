#!/usr/bin/env bash
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
protoc="${PROTOC:-protoc}"
[[ "$("${protoc}" --version)" == 'libprotoc 36.2' ]] || { echo 'protoc 36.2 is required' >&2; exit 1; }
temporary="$(mktemp -d)"
trap 'rm -rf -- "${temporary}"' EXIT
inputs="${root}/beacon/security/wire-spec/proto"
"${protoc}" -I"${inputs}" --csharp_out="${temporary}" --csharp_opt=internal_access,file_extension=.g.cs \
  "${inputs}/beacon/security/v1/common.proto" "${inputs}/beacon/security/v1/finding.proto" \
  "${inputs}/beacon/security/v1/sbom.proto" "${inputs}/beacon/security/v1/export.proto"
output="${root}/src/OpenTelemetry.AutoInstrumentation/Security/Wire/Generated"
if [[ "${1:-}" == '--check' ]]; then
  diff -ru "${output}" "${temporary}"
else
  [[ $# == 0 ]] || { echo 'usage: generate-security-wire.sh [--check]' >&2; exit 2; }
  mkdir -p "${output}"
  cp "${temporary}/"*.g.cs "${output}/"
fi
