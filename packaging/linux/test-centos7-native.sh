#!/usr/bin/env bash
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <candidate-rpm> <candidate-zip>" >&2
  exit 2
fi

rpm="$(realpath "$1")"
zip="$(realpath "$2")"
test -f "$rpm"
test -f "$zip"
centos_image=centos@sha256:be65f488b7764ad3638f236b7b515b3678369a5124c47b8d32916d6487418ea4

echo "Testing $rpm and $zip on $centos_image"
docker run --rm --platform linux/amd64 --network none \
  --mount "type=bind,src=$rpm,dst=/candidate.rpm,readonly" \
  --mount "type=bind,src=$zip,dst=/candidate.zip,readonly" \
  -i "$centos_image" bash -se <<'EOF'
set -euo pipefail
export LC_ALL=C
cat /etc/centos-release
test "$(uname -m)" = x86_64
getconf GNU_LIBC_VERSION
test "$(getconf GNU_LIBC_VERSION)" = 'glibc 2.17'
rpm --version
rpm -ivh /candidate.rpm
rpm -V beacon-dotnet
beacon-dotnet status

# The stock image has Python 2.7 and its standard ZIP and dlopen bindings.
mkdir /zip
python -m zipfile -e /candidate.zip /zip

profiler=linux-x64/OpenTelemetry.AutoInstrumentation.Native.so
for home in /opt/beacon/dotnet /zip; do
  test -f "$home/net/OpenTelemetry.AutoInstrumentation.StartupHook.dll"
  dependencies="$(ldd -r "$home/$profiler" 2>&1)" || {
    printf '%s\n' "$dependencies" >&2
    exit 1
  }
  printf '%s\n' "$dependencies"
  if grep -Eq 'not found|undefined symbol' <<< "$dependencies"; then
    exit 1
  fi
  python - "$home/$profiler" <<'PYTHON'
import ctypes
import sys

# ctypes adds RTLD_NOW on POSIX.
profiler = ctypes.CDLL(sys.argv[1])
profiler.DllGetClassObject
print("Loaded {0} and resolved DllGetClassObject".format(sys.argv[1]))
PYTHON
done
cmp "/opt/beacon/dotnet/$profiler" "/zip/$profiler"
EOF
