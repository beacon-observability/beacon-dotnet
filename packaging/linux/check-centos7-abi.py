#!/usr/bin/env python3
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

import argparse
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import zipfile


PROFILER = Path("linux-x64/OpenTelemetry.AutoInstrumentation.Native.so")
SYSTEM_LIBRARIES = {
    "ld-linux-x86-64.so.2", "libc.so.6", "libdl.so.2", "libm.so.6",
    "libpthread.so.0", "librt.so.1",
}
GLIBC_VERSION = re.compile(r"GLIBC_(\d+)\.(\d+)(?:\.(\d+))?\Z")


def check_payload(root):
    for path in (PROFILER, Path("net/OpenTelemetry.AutoInstrumentation.StartupHook.dll")):
        if not (root / path).is_file():
            raise ValueError(f"payload is missing {path}")

    profiler_checked = False
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        with path.open("rb") as stream:
            header = stream.read(20)
        if not header.startswith(b"\x7fELF"):
            continue

        relative = path.relative_to(root)
        if len(header) < 20 or header[4:6] != b"\x02\x01" or struct.unpack("<HH", header[16:20]) != (3, 62):
            raise ValueError(f"{relative} is not an x86-64 shared object")
        if relative == PROFILER.with_suffix(".so.debug"):
            continue

        info = subprocess.check_output(["readelf", "-dVW", path], text=True)
        libraries = set(re.findall(r"\(NEEDED\).*\[([^]]+)\]", info))
        unexpected = libraries - SYSTEM_LIBRARIES
        if unexpected or "(RPATH)" in info or "(RUNPATH)" in info:
            raise ValueError(f"{relative} has unexpected dependencies or search paths: {sorted(unexpected)}")
        if "(RELR)" in info:
            raise ValueError(f"{relative} uses DT_RELR relocations")

        versions = set(re.findall(r"Name: (\S+)", info.partition("Version needs section")[2]))
        for version in sorted(versions):
            match = GLIBC_VERSION.fullmatch(version)
            if not match or tuple(int(part or "0") for part in match.groups()) > (2, 17, 0):
                raise ValueError(f"{relative} requires unsupported symbol version {version}")
        if relative == PROFILER:
            if "libc.so.6" not in libraries or not versions:
                raise ValueError(f"{relative} is missing dynamic glibc requirements")
            profiler_checked = True
        print(f"{relative}: NEEDED={','.join(sorted(libraries))} versions={','.join(sorted(versions))}")

    if not profiler_checked:
        raise ValueError(f"{PROFILER} is not an ELF shared object")


def check_package(package):
    print(f"Checking {package}", flush=True)
    with tempfile.TemporaryDirectory(prefix="beacon-centos7-abi.") as directory:
        root = Path(directory)
        if package.suffix == ".rpm":
            metadata = subprocess.check_output(
                ["rpm", "-qp", "--qf", "%{ARCH} %{PAYLOADCOMPRESSOR}", package], text=True
            )
            if metadata != "x86_64 gzip":
                raise ValueError(f"expected an x86_64 RPM with gzip payload, found {metadata}")
            with subprocess.Popen(["rpm2cpio", package], stdout=subprocess.PIPE) as payload:
                subprocess.run(
                    ["cpio", "-idm", "--quiet", "--no-absolute-filenames"],
                    stdin=payload.stdout, cwd=root, check=True,
                )
                if payload.wait():
                    raise ValueError(f"rpm2cpio could not extract {package}")
            root = root / "opt/beacon/dotnet"
        elif package.suffix == ".zip":
            with zipfile.ZipFile(package) as archive:
                archive.extractall(root)
        else:
            raise ValueError(f"unsupported package: {package}")
        check_payload(root)


def main():
    parser = argparse.ArgumentParser(description="Check the ELF ABI in final CentOS 7 Beacon packages.")
    parser.add_argument("packages", type=Path, nargs="+")
    args = parser.parse_args()
    os.environ["LC_ALL"] = "C"
    for package in args.packages:
        try:
            check_package(package.resolve())
        except (OSError, ValueError, subprocess.CalledProcessError, zipfile.BadZipFile) as error:
            parser.exit(1, f"error: {package}: {error}\n")


if __name__ == "__main__":
    main()
