# CentOS 7 x86_64 compatibility packaging

## Source baseline

Beacon [`v1.1.2`](https://github.com/beacon-observability/beacon-dotnet/releases/tag/v1.1.2)
(`ea5306ee370298486543dd4c10093aebe518035d`) is the newest published source
baseline with a `net8.0` payload. Beacon v1.0.0, v1.1.1, and the v1.1.0 tag
also target .NET 8. Beacon v1.1.3, v1.1.4, and `main` at `8a70c70d` target
.NET 10 and 11 following upstream change `427cb6e6`. Keep the .NET 8 build on
the v1.1.2 maintenance line. To adopt the packaging approach on `main`, wire
the CMake toolchain into its Fallout build driver, then verify its own complete
payload against the runtime and operating system that the resulting package
will target. The .NET 8 managed payload and the profiler are built together.

The original v1.0.0 profiler downloads were built against the release's
Ubuntu 16.04 toolchain. The profiler statically links GCC's `libstdc++.a`.
Its `__cxa_thread_atexit` implementation calls the glibc facility
`__cxa_thread_atexit_impl@GLIBC_2.18`, which CentOS 7 glibc lacks. The original
RPM only requires `glibc`, so package installation succeeds before the CLR
fails to load the library.

## Build the RPM and ZIP

Use a Linux x86_64 build host with the v1.1.2 CI SDK (.NET SDK 10.0.401),
Clang 18 available as `clang` and `clang++`, GCC, CMake 3.21 or later,
the standard C/C++ build tools, Docker, RPM tools, CPIO, Python 3 and ZIP.
The entry point uses a digest-pinned `manylinux2014_x86_64` image as a
CentOS 7 sysroot with glibc 2.17 and Red Hat Developer Toolset 10 C++
headers and runtime archives. Host Clang compiles and links against that
sysroot using the existing Nuke `BuildTracer` target.

```bash
bash packaging/linux/build-centos7.sh bin/beacon-centos7
(cd bin/beacon-centos7 && sha256sum --check ./*.sha256)
python3 packaging/linux/check-centos7-abi.py bin/beacon-centos7/*.rpm bin/beacon-centos7/*.zip
```

The x86_64 RPM uses a `.centos7` release suffix, a gzip payload for RPM 4.11,
and a `glibc >= 2.17` dependency. The ZIP retains the existing
`linux-glibc-x64` layout and filename and is written to the same separate
output directory. Both include the full managed and native distribution and
the source commit in `BEACON-METADATA.json`. Run the build from the commit
you intend to record. The package generator records build times, so repeat
builds can have different file hashes.

The CI check extracts each final package and inspects its x86-64 ELF payload.
The native ABI gate permits numerical glibc symbol versions up to `GLIBC_2.17`
and standard glibc SONAMEs. It rejects dynamic C++ runtime dependencies,
loader search paths, packed relative relocations, and private glibc symbols.
The CentOS 7 candidate's highest requirement is `clock_gettime@GLIBC_2.17`.
Its dynamic dependencies are `libc.so.6`, `libdl.so.2`, `libm.so.6` and
`ld-linux-x86-64.so.2`.
The main packaging workflow continues to use its normal toolchain.

## Verify on CentOS 7.9

The smoke test uses pinned CentOS 7.9 x86_64 and OpenTelemetry Collector
images, an isolated Docker network, and Microsoft's ASP.NET Core runtime
8.0.16. The fixture builds a minimal `net8.0` application. The test installs
CentOS's signed ICU RPM and provides a private `libstdc++` for the Microsoft
runtime. It checks the profiler's `ldd` output independently of that library.

Download the original v1.0.0 and v1.1.2 RPMs and their published checksums
with GitHub CLI.
The smoke test also needs `curl`, `unzip` and `jq` on the host.

```bash
for version in 1.0.0 1.1.2; do
  gh release download "v$version" --repo beacon-observability/beacon-dotnet \
    --dir "bin/beacon-centos7-baseline-$version" --pattern "beacon-dotnet-$version-linux-x86_64.rpm" --pattern checksums.txt
  (cd "bin/beacon-centos7-baseline-$version" && sha256sum --check --ignore-missing checksums.txt)
done
version="$(sed -n 's/^beacon\.version=//p' beacon/version.properties)"
bash packaging/linux/test-centos7.sh \
  bin/beacon-centos7-baseline-1.0.0/beacon-dotnet-1.0.0-linux-x86_64.rpm \
  "bin/beacon-centos7/beacon-dotnet-$version-linux-x86_64-centos7.rpm" \
  "bin/beacon-centos7/beacon-dotnet-auto-$version-linux-glibc-x64.zip" \
  bin/beacon-centos7-evidence \
  bin/beacon-centos7-baseline-1.1.2/beacon-dotnet-1.1.2-linux-x86_64.rpm
```

The baseline must reproduce the loader error. Each rebuilt package must serve
the probe request with the profiler mapped and attached. The RPM must also
upgrade both installed baselines. The test checks the Collector's OTLP output
for an ASP.NET Core server span after fresh installs and upgrades.
The container exercises the CentOS 7.9 userspace on the builder's kernel.
The compatibility scope is CentOS 7 x86_64 with a working .NET 8 runtime.
CentOS 7 and .NET 8 have reached vendor end of support.

For a controlled rollback to the published package, use the SHA-256 verified
v1.0.0 RPM with `rpm -U --oldpackage` on the complete package. On this platform
that restores the known v1.0.0 profiler loading failure.
