# CentOS 7.9 x86_64 native profiler

The CentOS 7 package build targets the stock CentOS 7.9 x86_64 loader and
glibc 2.17. Beacon CI installs the RPM and extracts the ZIP on a stock
CentOS 7.9 container. It checks native dependency resolution and loads the
profiler with `dlopen` in both packages.
It also checks that the compatibility ZIP attaches the profiler and emits a
trace on a modern Linux host with .NET 10 and .NET 11.

The managed payload targets the main branch's .NET versions. Microsoft's
official Linux x64 builds of [.NET 10][dotnet10] and [.NET 11][dotnet11]
require glibc 2.27 or later. This prevents those hosts from running a managed
application on stock CentOS 7.9. The CentOS 7 package checks cover the native
profiler and package installation. Beacon runs managed instrumentation tests
on supported hosts.

## Build and validate

Run on a modern Linux x86_64 build host with the SDKs from
[`setup-dotnet`](../../.github/actions/setup-dotnet/action.yml), Clang 16
or newer, CMake 3.21 or newer, binutils, Docker, RPM build and query tools,
`rpm2cpio`, `cpio`, Python 3, and ZIP tools.

```bash
bash packaging/linux/build-centos7.sh bin/beacon-centos7
bash packaging/linux/test-centos7-native.sh bin/beacon-centos7/*.rpm bin/beacon-centos7/*.zip
```

The build extracts a digest-pinned manylinux2014 sysroot into a temporary
directory and builds with the main build driver. The new output directory
receives a gzip-compressed RPM for RPM 4.11 and a ZIP with the standard
tracer-home layout. Both filenames end in `-centos7` before the extension
and include SHA-256 checksum files. The build checks the extracted ELF
payloads for symbol versions, dependencies, loader search paths, and
relocations. The regular release workflow continues to produce the standard
Linux archives and install scripts.

[dotnet10]: https://github.com/dotnet/runtime/issues/109939
[dotnet11]: https://github.com/dotnet/core/blob/main/release-notes/11.0/supported-os.json
