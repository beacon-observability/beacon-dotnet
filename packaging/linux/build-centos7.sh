#!/usr/bin/env bash
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
sysroot_image=quay.io/pypa/manylinux2014_x86_64@sha256:d9425b1e220438b3cb3b79499c0500945e0c0964b49f005494f6719a8f83bc3c

if [[ $# -ne 1 || "$(uname -sm)" != "Linux x86_64" ]]; then
  echo "Usage on Linux x86_64: $0 <new-output-directory>" >&2
  exit 2
fi

mkdir -p -- "$(dirname -- "$1")"
output="$(cd "$(dirname -- "$1")" && pwd)/$(basename -- "$1")"
if [[ -e "$output" || -L "$output" ]]; then
  echo "Output already exists: $output" >&2
  exit 1
fi

bash "$repository_root/beacon/scripts/check-version.sh"

work="$(mktemp -d "${TMPDIR:-/tmp}/beacon-centos7-build.XXXXXX")"
packages="$(mktemp -d "$(dirname "$output")/.beacon-centos7-packages.XXXXXX")"

cleanup() {
  # The sysroot includes read-only directories. Restore owner write access
  # to the temporary directories before removing the extracted tree.
  find "$work" -type d -exec chmod u+w -- {} +
  rm -rf -- "$work" "$packages"
}
trap cleanup EXIT

export BEACON_CENTOS7_SYSROOT="$work/sysroot"
mkdir "$BEACON_CENTOS7_SYSROOT"
echo "Extracting target sysroot from $sysroot_image"
docker run --rm --platform linux/amd64 --network none "$sysroot_image" \
  tar -C / -cf - lib64 usr/include usr/lib64 \
    opt/rh/devtoolset-10/root/usr/include opt/rh/devtoolset-10/root/usr/lib/gcc \
    opt/rh/devtoolset-10/root/usr/lib64 | tar --no-same-owner -xf - -C "$BEACON_CENTOS7_SYSROOT"

export CMAKE_TOOLCHAIN_FILE="$repository_root/packaging/linux/centos7-toolchain.cmake"
export OS_TYPE=linux-glibc
unset CFLAGS CXXFLAGS CPPFLAGS LDFLAGS CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH LIBRARY_PATH
cd "$repository_root"
./build.sh BuildTracer --platform x64 --tracer-home "$work/tracer-home" \
  --linux-native-build-directory "$work/native"

bash packaging/linux/build-packages.sh --input "$work/tracer-home" --output "$packages" \
  --architecture amd64 --format rpm --centos7
bash beacon/scripts/package.sh --input "$work/tracer-home" --output "$packages" --target linux-glibc-x64
python3 packaging/linux/check-centos7-abi.py "$packages"/*.rpm "$packages"/*.zip

mv -T --no-clobber -- "$packages" "$output"
if [[ -d "$packages" ]]; then
  echo "Output already exists: $output" >&2
  exit 1
fi
printf 'Verified CentOS 7 packages in %s\n' "$output"
