#!/usr/bin/env bash
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

if [[ $# -lt 4 || $# -gt 5 ]]; then
  echo "Usage: $0 <v1.0.0-rpm> <candidate-rpm> <candidate-zip> <evidence-directory> [v1.1.2-rpm]" >&2
  exit 2
fi

baseline="$(realpath "$1")"
candidate="$(realpath "$2")"
zip="$(realpath "$3")"
mkdir -p "$4"
evidence="$(realpath "$4")"
if [[ -e "$evidence/traces.jsonl" ]]; then
  echo "Use a fresh evidence directory: $evidence" >&2
  exit 1
fi
work="$(mktemp -d "${TMPDIR:-/tmp}/beacon-centos7-test.XXXXXX")"
network="$(basename "$work")"
collector="${network}-collector"
centos_image=centos@sha256:be65f488b7764ad3638f236b7b515b3678369a5124c47b8d32916d6487418ea4
collector_image=otel/opentelemetry-collector-contrib@sha256:89107a3a8f4636a396927edf7025bb9614b8da2d92f4cc3f43109e8d115736e2

cleanup() {
  if docker container inspect "$collector" >/dev/null 2>&1; then
    docker logs "$collector" > "$evidence/collector.log" 2>&1 || true
    docker rm -f "$collector" >/dev/null 2>&1 || true
  fi
  docker network rm "$network" >/dev/null 2>&1 || true
  rm -rf -- "$work"
}
trap cleanup EXIT

download() {
  local url="$1" file="$2" algorithm="$3" hash="$4"
  if [[ -n "${BEACON_CENTOS7_TEST_DOWNLOADS:-}" && -f "${BEACON_CENTOS7_TEST_DOWNLOADS}/${url##*/}" ]]; then
    cp "${BEACON_CENTOS7_TEST_DOWNLOADS}/${url##*/}" "$file"
  else
    curl -fsSL --retry 3 --output "$file" "$url"
  fi
  printf '%s  %s\n' "$hash" "$file" | "$algorithm" -c -
}

mkdir "$work/zip" "$work/runtime-lib" "$work/app"
unzip -q "$zip" -d "$work/zip"
download https://dotnetcli.blob.core.windows.net/dotnet/aspnetcore/Runtime/8.0.16/aspnetcore-runtime-8.0.16-linux-x64.tar.gz \
  "$work/runtime.tar.gz" sha512sum \
  0256cac4151acd6ffc82b0b7b6421f304817b6fdc2d9cb232018cf993e40da6b228d415397dd1b1b34859cffe1d8fc7bd7bb470df81128374e5c944a14c58360
download https://vault.centos.org/7.9.2009/os/x86_64/Packages/libicu-50.2-4.el7_7.x86_64.rpm \
  "$work/libicu.rpm" sha256sum 385bbe52268984f42689f2c26b6a6901a940c33b8ca68f7e0d1ca03524f209ae
# The Microsoft runtime requires newer GLIBCXX symbols than the CentOS 7 libstdc++ offers.
download https://conda.anaconda.org/conda-forge/linux-64/libstdcxx-ng-12.2.0-h46fd767_19.tar.bz2 \
  "$work/libstdcxx.tar.bz2" sha256sum 0289e6a7b9a5249161a3967909e12dcfb4ab4475cdede984635d3fb65c606f08
tar -xjf "$work/libstdcxx.tar.bz2" -C "$work/runtime-lib" lib/libstdc++.so.6 lib/libstdc++.so.6.0.30

cat > "$work/app/Probe.csproj" <<'EOF'
<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
  </PropertyGroup>
</Project>
EOF
cat > "$work/app/Program.cs" <<'EOF'
using System.IO;
using Microsoft.AspNetCore.Builder;

var app = WebApplication.CreateBuilder(args).Build();
app.MapGet("/beacon-abi-probe", () => "beacon-probe-ok");
app.Lifetime.ApplicationStarted.Register(() => File.WriteAllText("/tmp/probe-ready", "ready\n"));
app.Run();
EOF
dotnet --version
dotnet publish "$work/app/Probe.csproj" -c Release -o "$work/probe"

{
  printf 'CentOS image: %s\nCollector image: %s\n' "$centos_image" "$collector_image"
  sha256sum "$baseline" "$candidate" "$zip" "$work/libicu.rpm" "$work/libstdcxx.tar.bz2"
  sha512sum "$work/runtime.tar.gz"
} > "$evidence/inputs.txt"

cat > "$work/collector.yaml" <<'EOF'
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
exporters:
  file:
    path: /evidence/traces.jsonl
    flush_interval: 1s
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [file]
EOF

docker network create --internal "$network" >/dev/null
docker run --detach --name "$collector" --network "$network" --network-alias collector \
  --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$work/collector.yaml,dst=/etc/otelcol-contrib/config.yaml,readonly" \
  --mount "type=bind,src=$evidence,dst=/evidence" "$collector_image" >/dev/null
grep -Fm1 'Everything is ready' < <(timeout 30 docker logs --follow "$collector" 2>&1)

run_case() {
  local scenario="$1" rpm="$2"
  local previous_rpm="${3:-$rpm}"
  docker run --rm --platform linux/amd64 --network "$network" \
    --mount "type=bind,src=$work,dst=/test,readonly" \
    --mount "type=bind,src=$rpm,dst=/beacon.rpm,readonly" \
    --mount "type=bind,src=$previous_rpm,dst=/previous.rpm,readonly" \
    -i "$centos_image" bash -se -- "$scenario" > "$evidence/$scenario.log" 2>&1 <<'EOF'
set -euo pipefail
ulimit -c 0
scenario="$1"
cat /etc/centos-release
test "$(uname -m)" = x86_64
getconf GNU_LIBC_VERSION
test "$(getconf GNU_LIBC_VERSION)" = 'glibc 2.17'
rpm -q glibc openssl-libs libstdc++
rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7
rpm -K /test/libicu.rpm
rpm -i /test/libicu.rpm
mkdir /dotnet
tar -xf /test/runtime.tar.gz -C /dotnet
export LD_LIBRARY_PATH=/test/runtime-lib/lib
/dotnet/dotnet --list-runtimes
/dotnet/dotnet --list-runtimes | grep -Fx 'Microsoft.NETCore.App 8.0.16 [/dotnet/shared/Microsoft.NETCore.App]'

if [[ "$scenario" == candidate-zip ]]; then
  test -f /test/zip/BEACON-METADATA.json
  home=/test/zip
  launcher=("$home/instrument.sh")
else
  if [[ "$scenario" == upgrade-* ]]; then
    rpm -i /previous.rpm
    rpm -q --qf 'Before upgrade: %{EPOCH}:%{VERSION}-%{RELEASE}.%{ARCH}\n' beacon-dotnet
    rpm -U /beacon.rpm
    if rpm -U --test /previous.rpm > /tmp/downgrade.log 2>&1; then
      echo "RPM accepted the previous package without --oldpackage" >&2
      exit 1
    fi
    grep -F 'which is newer than' /tmp/downgrade.log
  else
    rpm -i /beacon.rpm
  fi
  evr='%{EPOCH}:%{VERSION}-%{RELEASE}.%{ARCH}\n'
  installed="$(rpm -q --qf "$evr" beacon-dotnet)"
  test "$installed" = "$(rpm -qp --qf "$evr" /beacon.rpm)"
  printf 'Installed: %s\n' "$installed"
  rpm -V beacon-dotnet
  beacon-dotnet status
  home=/opt/beacon/dotnet
  launcher=(beacon-dotnet run)
fi
cat "$home/BEACON-METADATA.json"
profiler="$home/linux-x64/OpenTelemetry.AutoInstrumentation.Native.so"
sha256sum "$profiler"
env -u LD_LIBRARY_PATH ldd "$profiler" 2>&1 | tee /tmp/profiler.ldd

export OTEL_DOTNET_AUTO_HOME="$home"
export OTEL_DOTNET_AUTO_FAIL_FAST_ENABLED=true OTEL_DOTNET_AUTO_LOGGER=console OTEL_LOG_LEVEL=debug
export OTEL_SERVICE_NAME="$scenario" OTEL_TRACES_EXPORTER=otlp OTEL_METRICS_EXPORTER=none OTEL_LOGS_EXPORTER=none
export OTEL_DOTNET_AUTO_TRACES_INSTRUMENTATION_ENABLED=false OTEL_DOTNET_AUTO_TRACES_ASPNETCORE_INSTRUMENTATION_ENABLED=true
export OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf OTEL_EXPORTER_OTLP_ENDPOINT=http://collector:4318
export ASPNETCORE_URLS=http://127.0.0.1:5000

if [[ "$scenario" == baseline-rpm ]]; then
  grep 'GLIBC_2.18.*not found' /tmp/profiler.ldd
  if timeout 20 "${launcher[@]}" /dotnet/dotnet /test/probe/Probe.dll >/tmp/probe.log 2>&1; then
    echo 'Unexpected successful startup with the published v1.0.0 RPM' >&2
    exit 1
  fi
  cat /tmp/probe.log
  grep -F 'CLR profiler was not correctly loaded' /tmp/probe.log
  exit
fi

if grep 'not found' /tmp/profiler.ldd; then
  exit 1
fi
mkfifo /tmp/probe-ready
"${launcher[@]}" /dotnet/dotnet /test/probe/Probe.dll >/tmp/probe.log 2>&1 &
probe=$!
trap 'kill "$probe" 2>/dev/null || true; wait "$probe" || true; cat /tmp/probe.log' EXIT
timeout 30 grep -Fxm1 ready /tmp/probe-ready
response="$(curl -fsS --max-time 5 http://127.0.0.1:5000/beacon-abi-probe)"
test "$response" = beacon-probe-ok
printf 'HTTP response: %s\n' "$response"
grep -Fm1 "$profiler" "/proc/$probe/maps"
grep -Fm1 'Profiler attached.' /tmp/probe.log
# Graceful shutdown flushes the application's OTLP exporter.
kill -TERM "$probe"
wait "$probe"
trap 'cat /tmp/probe.log' EXIT
EOF
}

run_case baseline-rpm "$baseline"
run_case candidate-rpm "$candidate"
run_case candidate-zip "$candidate"
run_case upgrade-v1.0.0 "$candidate" "$baseline"
scenarios=(candidate-rpm candidate-zip upgrade-v1.0.0)
if [[ $# -eq 5 ]]; then
  previous="$(realpath "$5")"
  sha256sum "$previous" >> "$evidence/inputs.txt"
  run_case upgrade-v1.1.2 "$candidate" "$previous"
  scenarios+=(upgrade-v1.1.2)
fi

# The Collector closes and flushes the file exporter during shutdown.
docker stop --time 15 "$collector" >/dev/null
test "$(docker inspect -f '{{.State.ExitCode}}' "$collector")" = 0
for scenario in "${scenarios[@]}"; do
  if ! jq -es --arg service "$scenario" '
    any(.[] | .resourceSpans[]?;
      any(.resource.attributes[]?; .key == "service.name" and .value.stringValue == $service)
      and any(.scopeSpans[]?;
        (.scope.name | contains("AspNetCore"))
        and any(.spans[]?;
          .name == "GET /beacon-abi-probe" and (.kind == 2 or .kind == "SPAN_KIND_SERVER")
          and (.traceId | length) > 0 and (.spanId | length) > 0)))
  ' "$evidence/traces.jsonl" >/dev/null; then
    echo "Missing expected OTLP trace for $scenario. See $evidence" >&2
    exit 1
  fi
  printf '%s: received ASP.NET Core server span from /beacon-abi-probe\n' "$scenario" | tee -a "$evidence/results.txt"
done
