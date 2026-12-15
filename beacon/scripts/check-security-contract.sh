#!/usr/bin/env bash
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
contract_directory="${repository_root}/beacon/security"
if [[ $# -ne 0 ]]; then
  [[ $# -eq 2 && "$1" == "--directory" ]] || { echo "usage: $0 [--directory <contract-directory>]" >&2; exit 2; }
  contract_directory="$2"
fi

fail() {
  echo "error: $*" >&2
  exit 1
}

command -v jq >/dev/null 2>&1 || fail "jq is required to validate Security provenance"
lock="${contract_directory}/spec.lock.json"
schema="${contract_directory}/beacon-security-event-v2.schema.json"
vectors="${contract_directory}/fingerprint-v1.json"
body_schema="${contract_directory}/beacon-security-log-body-v1.schema.json"
siem="${contract_directory}/beacon-security-siem-v1.schema.json"
[[ -f "${lock}" && -f "${schema}" && -f "${vectors}" && -f "${body_schema}" && -f "${siem}" ]] || fail "Security contract files are missing"

# Reject unsupported declarations rather than stamping a new version onto an old runtime.
jq -se '
  length == 1 and (.[0] |
  type == "object" and
  .repository == "https://github.com/beacon-observability/beacon-spec" and
  (.commit | type == "string" and test("^[0-9a-f]{40}$")) and
  .output_profile == "beacon-security-proto-v1" and .wire_package == "beacon.security.v1" and
  .protoc_version == "36.2" and .protobuf_runtime_version == "3.36.2" and
  (.wire_inputs_sha256 | type == "object" and length >= 100) and
  (.generated_sha256 | type == "object" and length == 4) and
  .target_schema_version == 2 and .fingerprint_version == 1 and
  (.siem_schema_sha256 | type == "string" and test("^[0-9a-f]{64}$")) and
  (.log_body_schema_sha256 | type == "string" and test("^[0-9a-f]{64}$")) and
  (.event_schema_sha256 | type == "string" and test("^[0-9a-f]{64}$")) and
  (.fingerprint_vectors_sha256 | type == "string" and test("^[0-9a-f]{64}$")))
' "${lock}" >/dev/null || fail "invalid or unsupported Security contract lock"

hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum < "$1" | cut -d ' ' -f 1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 < "$1" | cut -d ' ' -f 1
  else
    fail "sha256sum or shasum is required to validate Security provenance"
  fi
}

# Normalize only the line endings emitted by native Windows jq. Hash the files as-is.
lock_values() {
  jq -r "$1" "${lock}" | sed 's/\r$//'
}

[[ "$(hash_file "${schema}")" == "$(lock_values '.event_schema_sha256')" ]] || fail "Security event schema digest does not match the lock"
[[ "$(hash_file "${vectors}")" == "$(lock_values '.fingerprint_vectors_sha256')" ]] || fail "Security fingerprint vectors digest does not match the lock"
jq -e '."$defs".inventory.properties.schema_version.const == 2 and ."$defs".finding.properties.schema_version.const == 2 and ."$defs".finding.properties.fingerprint_version.const == 1' "${schema}" >/dev/null || fail "Security schema version declarations do not match the runtime"
[[ "$(hash_file "${body_schema}")" == "$(lock_values '.log_body_schema_sha256')" ]] || fail "Security log Body schema digest does not match the lock"
[[ "$(hash_file "${siem}")" == "$(lock_values '.siem_schema_sha256')" ]] || fail "Security SIEM reference schema digest does not match the lock"
# Validate every vendored schema/vector/document. Paths are relative to this contract directory.
wire_inputs="$(lock_values '.wire_inputs_sha256 | to_entries[] | [.key, .value] | @tsv')"
while IFS=$'\t' read -r path expected; do
  [[ "${path}" == wire-spec/* && "${path}" != *..* && -f "${contract_directory}/${path}" ]] || fail "missing or invalid wire input path"
  [[ "$(hash_file "${contract_directory}/${path}")" == "${expected}" ]] || fail "Security wire input digest mismatch: ${path}"
done <<< "${wire_inputs}"

bindings="$(lock_values '.generated_sha256 | to_entries[] | [.key, .value] | @tsv')"
while IFS=$'\t' read -r path expected; do
  [[ "${path}" == *.g.cs && "${path}" != */* && "${path}" != *..* ]] || fail "invalid generated binding path"
  generated="${repository_root}/src/OpenTelemetry.AutoInstrumentation/Security/Wire/Generated/${path}"
  [[ -f "${generated}" && "$(hash_file "${generated}")" == "${expected}" ]] || fail "generated Security binding digest mismatch"
done <<< "${bindings}"

# The normative vectors deliberately contain unpaired UTF-16 surrogates, which
# jq rejects. Preserve their bytes here; managed conformance tests interpret them.

# Stdout is machine-readable so packaging can embed the validated declaration.
jq -c '{
  status: "experimental",
  enabledByDefault: false,
  schemaVersion: .target_schema_version,
  fingerprintVersion: .fingerprint_version,
  outputProfile: .output_profile,
  wirePackage: .wire_package,
  localSchemaVersion: .target_schema_version,
  protocVersion: .protoc_version,
  protobufRuntimeVersion: .protobuf_runtime_version,
  spec: {
    repository: .repository,
    commit: .commit,
    schemaSha256: .event_schema_sha256,
    logBodySchemaSha256: .log_body_schema_sha256,
    siemSchemaSha256: .siem_schema_sha256,
    fingerprintVectorsSha256: .fingerprint_vectors_sha256
  }
}' "${lock}"
