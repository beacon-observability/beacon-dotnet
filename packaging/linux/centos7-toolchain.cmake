# The manylinux2014 sysroot provides CentOS 7 headers, startup objects, glibc,
# and the matching Developer Toolset C++ runtime archives. Clang runs on the host.
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR x86_64)
set(CMAKE_SYSROOT "$ENV{BEACON_CENTOS7_SYSROOT}")

set(gcc_install_dir "${CMAKE_SYSROOT}/opt/rh/devtoolset-10/root/usr/lib/gcc/x86_64-redhat-linux/10")
if (NOT EXISTS "${gcc_install_dir}/libstdc++.a" OR NOT EXISTS "${CMAKE_SYSROOT}/usr/lib64/crti.o")
    message(FATAL_ERROR "The CentOS 7 sysroot from build-centos7.sh is required")
endif()

set(CMAKE_C_COMPILER_TARGET x86_64-redhat-linux-gnu)
set(CMAKE_CXX_COMPILER_TARGET x86_64-redhat-linux-gnu)
set(CMAKE_C_FLAGS_INIT "--gcc-install-dir=\"${gcc_install_dir}\"")
# glibc 2.17 keeps pthread_create in libpthread. Pass -pthread to Clang so
# the link adds libpthread after the static C++ runtime that references it.
set(CMAKE_CXX_FLAGS_INIT "--gcc-install-dir=\"${gcc_install_dir}\" -pthread")

# The modern Clang driver does not autodetect the CentOS 7 /usr/lib64 layout.
set(centos7_link_flags "-B\"${CMAKE_SYSROOT}/usr/lib64\" -L\"${CMAKE_SYSROOT}/usr/lib64\"")
set(CMAKE_EXE_LINKER_FLAGS_INIT "${centos7_link_flags}")
set(CMAKE_SHARED_LINKER_FLAGS_INIT "${centos7_link_flags}")
set(CMAKE_MODULE_LINKER_FLAGS_INIT "${centos7_link_flags}")

set(BEACON_CENTOS7_EXPORTS "${CMAKE_CURRENT_LIST_DIR}/centos7-profiler.map")

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
