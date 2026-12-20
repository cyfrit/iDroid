# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.22)
project(idroid LANGUAGES CXX ASM)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_compile_options(-Wall -Wextra -Wno-unused-parameter -fno-exceptions -fno-rtti
                    -fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)

set(IDROID_ARCH_SOURCES)
set(IDROID_PAL_SOURCES)

if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
  # Guest callbacks execute host text with the guest's TLS and reserved x18.
  # Atomic operations must not call host runtime dispatch helpers either.
  set_source_files_properties(kernel/avc.cpp PROPERTIES COMPILE_OPTIONS "-ffixed-x18;-mno-outline-atomics")
  list(APPEND IDROID_ARCH_SOURCES
    kernel/entry.S
    kernel/arch/arch_arm64.cpp
  )
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
  list(APPEND IDROID_ARCH_SOURCES
    kernel/arch/arch_x86_64.S
    kernel/arch/arch_x86_64.cpp
  )
else()
  message(FATAL_ERROR "Unsupported host architecture: ${CMAKE_SYSTEM_PROCESSOR}")
endif()

if(WIN32)
  list(APPEND IDROID_PAL_SOURCES
    kernel/pal/windows/pal_windows.cpp
    kernel/pal/windows/win_fd.cpp
    kernel/pal/windows/win_vm.cpp
    kernel/pal/windows/win_shm.cpp
    kernel/pal/windows/win_proc.cpp
    kernel/pal/windows/win_fs.cpp
    kernel/pal/windows/win_net.cpp
    kernel/pal/windows/win_event.cpp
    kernel/pal/windows/win_thread.cpp
  )
else()
  list(APPEND IDROID_PAL_SOURCES kernel/pal/linux/pal_linux.cpp)
endif()

add_executable(ikernel
  kernel/main.cpp
  kernel/avc.cpp
  kernel/log.cpp
  kernel/darwin.cpp
  kernel/diskimage.cpp
  kernel/cred.cpp
  kernel/vm.cpp
  kernel/loader.cpp
  kernel/pacga.cpp
  kernel/commpage.cpp
  kernel/counter.cpp
  kernel/path.cpp
  kernel/device_id.cpp
  kernel/rlimit.cpp
  kernel/identity.cpp
  kernel/signals.cpp
  kernel/isa_compat.cpp
  ${IDROID_ARCH_SOURCES}
  ${IDROID_PAL_SOURCES}
  kernel/trap.cpp
  kernel/bsd.cpp
  kernel/bsd_aio.cpp
  kernel/bsd_lock.cpp
  kernel/bsd_fd.cpp
  kernel/bsd_sysctl.cpp
  kernel/bsd_proc.cpp
  kernel/bsd_fs.cpp
  kernel/sysv_sem.cpp
  kernel/bsd_net.cpp
  kernel/bsd_if.cpp
  kernel/bsd_misc.cpp
  kernel/fileport.cpp
  kernel/codesign.cpp
  kernel/mach.cpp
  kernel/mig.cpp
  kernel/ipc.cpp
  kernel/iosurface.cpp
  kernel/scaler.cpp
  kernel/gpu.cpp
  kernel/shm.cpp
  kernel/sandbox.cpp
  kernel/sem.cpp
  kernel/proc.cpp
  kernel/memobj.cpp
  kernel/iokit.cpp
  kernel/battery.cpp
  kernel/bluetooth.cpp
  kernel/bluetooth_audio.cpp
  kernel/sensors.cpp
  kernel/torch.cpp
  kernel/wifi.cpp
  kernel/hostlink.cpp
  kernel/threads.cpp
  kernel/kevent.cpp
)
target_include_directories(ikernel PRIVATE kernel cpu/include)

if(WIN32)
  # Ensure 64-bit off_t across MinGW headers (required for 128 GiB sparse disk images and large files).
  target_compile_definitions(ikernel PRIVATE _FILE_OFFSET_BITS=64)
  # Zig's C++ driver enables UBSan traps by default; disable in Release so guest-driven
  # arithmetic matches Linux Release builds and runs at full speed.
  target_compile_options(ikernel PRIVATE -fno-sanitize=undefined)
  # Windows-only POSIX compatibility shims for kernel/*.cpp (never visible on Linux,
  # and guarded by #ifndef IDROID_WIN_PAL_IMPL so pal/windows/*.cpp talk straight to Win32).
  target_include_directories(ikernel BEFORE PRIVATE kernel/pal/windows/posix_compat)
  # Place ikernel.exe at 256 GiB and clear HIGH_ENTROPY_VA + DYNAMIC_BASE in the PE header
  # so Windows keeps host stacks/heaps below 4 GiB and DLLs at 128 TiB, leaving [4 GiB, 192 GiB)
  # 100% clear for identity-mapped guest virtual memory (direct_base == 0).
  target_link_options(ikernel PRIVATE -Wl,--image-base,0x4000000000)
  add_custom_command(TARGET ikernel POST_BUILD
    COMMAND python3 "${CMAKE_SOURCE_DIR}/cmake/patch_pe_flags.py" "$<TARGET_FILE:ikernel>"
    COMMENT "Clearing HIGH_ENTROPY_VA and DYNAMIC_BASE on ikernel.exe"
  )
endif()

if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
  target_link_options(ikernel PRIVATE -static)
else()
  set(IDROID_ZIG_CPU "x86_64_v3+aes+pclmul" CACHE STRING "Zig -Dcpu target for idroid_cpu")
  if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    set(IDROID_ZIG_OPT "Debug")
  else()
    set(IDROID_ZIG_OPT "ReleaseFast")
  endif()
  if(WIN32)
    set(IDROID_CPU_LIB "${CMAKE_SOURCE_DIR}/cpu/zig-out/lib/idroid_cpu.lib" CACHE FILEPATH "Path to idroid_cpu.lib")
    add_custom_target(idroid_cpu_build
      COMMAND zig build -Dtarget=x86_64-windows-gnu -Dcpu=${IDROID_ZIG_CPU} -Doptimize=${IDROID_ZIG_OPT}
      WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}/cpu"
      BYPRODUCTS "${IDROID_CPU_LIB}"
      COMMENT "Building idroid_cpu (Windows x86_64, ${IDROID_ZIG_CPU}, ${IDROID_ZIG_OPT})"
    )
    add_dependencies(ikernel idroid_cpu_build)
    target_link_libraries(ikernel PRIVATE "${IDROID_CPU_LIB}" ws2_32 iphlpapi bcrypt advapi32 winmm)
  else()
    set(IDROID_CPU_LIB "${CMAKE_SOURCE_DIR}/cpu/zig-out/lib/libidroid_cpu.a" CACHE FILEPATH "Path to libidroid_cpu.a")
    add_custom_target(idroid_cpu_build
      COMMAND zig build -Dcpu=${IDROID_ZIG_CPU} -Doptimize=${IDROID_ZIG_OPT}
      WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}/cpu"
      BYPRODUCTS "${IDROID_CPU_LIB}"
      COMMENT "Building idroid_cpu (Linux x86_64, ${IDROID_ZIG_CPU}, ${IDROID_ZIG_OPT})"
    )
    add_dependencies(ikernel idroid_cpu_build)
    target_link_libraries(ikernel PRIVATE "${IDROID_CPU_LIB}" pthread)
  endif()
endif()

if(WIN32)
  add_executable(win_vm_remap_test EXCLUDE_FROM_ALL
    tests/host/win_vm_remap_test.cpp
    kernel/pal/windows/win_vm.cpp
    kernel/pal/windows/win_fd.cpp)
  target_include_directories(win_vm_remap_test PRIVATE kernel)
  target_compile_definitions(win_vm_remap_test PRIVATE _FILE_OFFSET_BITS=64)
  target_link_libraries(win_vm_remap_test PRIVATE ws2_32)
endif()
