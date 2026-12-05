# Cross-compile to ARMv7 with clang against the Alpine armv7 sysroot in /arm.
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR arm)
set(CMAKE_SYSROOT /arm)

set(CMAKE_C_COMPILER clang)
set(CMAKE_CXX_COMPILER clang++)
set(CMAKE_C_COMPILER_TARGET armv7-alpine-linux-musleabihf)
set(CMAKE_CXX_COMPILER_TARGET armv7-alpine-linux-musleabihf)
set(CMAKE_EXE_LINKER_FLAGS_INIT "-fuse-ld=lld -static")

# Libraries and headers come from the sysroot only; build tools from the host.
set(CMAKE_FIND_ROOT_PATH /arm)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
