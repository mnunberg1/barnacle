# CMakeLists.txt exists for IDE support (CLion, VS Code + clangd), not as a
# replacement for the Makefile, which is the supported way to build.
#
# On Linux with a BPF toolchain, use the Makefile. Off Linux there are two
# ways to configure, and this file picks between them:
#
#   dev/ide_sysroot/ present    the controller container's own headers,
#                               mirrored onto this host by dev/sysroot.sh.
#                               Every source in the tree parses against the
#                               real thing, eBPF and frida included. This is
#                               the one to want.
#   dev/ide_sysroot/ absent     dev/ide_shims/, hand-written stand-ins. No
#                               docker needed, and the pure-userspace tests
#                               still build and run natively.
#
# Nothing configured off Linux is runnable: the mirror has headers and no
# libraries, and the shims declare signatures with no definitions. Binaries
# come from `make` in the container -- dev/build.sh from here.

cmake_minimum_required(VERSION 3.16)

# [AISLOP]: Before project(), which is where cmake reads it. Picking the
# toolchain here rather than leaving it to -DCMAKE_TOOLCHAIN_FILE is what
# makes the mirror the whole of the setup: CLion needs no profile, no
# toolchain entry and no generation options, just a cmake reload. An explicit
# -DCMAKE_TOOLCHAIN_FILE still wins.
if(NOT CMAKE_TOOLCHAIN_FILE AND EXISTS ${CMAKE_CURRENT_LIST_DIR}/dev/ide_sysroot/toolchain.cmake)
    set(CMAKE_TOOLCHAIN_FILE ${CMAKE_CURRENT_LIST_DIR}/dev/ide_sysroot/toolchain.cmake)
endif()

project(barnacle C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(SHIMS ${CMAKE_SOURCE_DIR}/dev/ide_shims)
set(GENERATED ${CMAKE_SOURCE_DIR}/build)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(ON_LINUX TRUE)
else()
    set(ON_LINUX FALSE)
endif()

# Which of the two off-Linux modes is in force. BNCL_SYSROOT comes from
# dev/ide_sysroot/toolchain.cmake, so its presence is the switch.
if(BNCL_SYSROOT)
    set(USE_SYSROOT TRUE)
else()
    set(USE_SYSROOT FALSE)
endif()

# frida is a real library with a real header rather than something worth
# faking, so the two files that include it are configured only where it is.
set(FRIDA_DIR /opt/frida CACHE PATH "frida devkit")
if(USE_SYSROOT AND EXISTS ${BNCL_SYSROOT}/opt/frida/frida-gum.h)
    set(HAVE_FRIDA TRUE)
    set(FRIDA_INCLUDE ${BNCL_SYSROOT}/opt/frida)
elseif(ON_LINUX AND EXISTS ${FRIDA_DIR}/frida-gum.h)
    set(HAVE_FRIDA TRUE)
    set(FRIDA_INCLUDE ${FRIDA_DIR})
else()
    set(HAVE_FRIDA FALSE)
endif()

# [AISLOP]: vmlinux.h and kagent.skel.h are generated, by bpftool, from the
# running kernel's BTF and from a compiled .bpf.o. The container writes both
# into build/ through the bind mount, so on this host they are already real
# and there is nothing to copy -- which is why dev/setup.sh builds them
# before anything else. Only usable where the target is Linux, though: they
# describe kernel types for a BPF compile, and fed to a native macOS parse the
# real vmlinux.h produces thousands of errors. Shim mode therefore keeps the
# shims' own stand-ins.
if(EXISTS ${GENERATED}/kagent.skel.h AND EXISTS ${GENERATED}/vmlinux.h
   AND (USE_SYSROOT OR ON_LINUX))
    set(HAVE_GENERATED TRUE)
else()
    set(HAVE_GENERATED FALSE)
endif()

if(USE_SYSROOT)
    message(STATUS "barnacle: configuring against ${BNCL_SYSROOT} -- the "
        "container's own headers, for editor support only. Build with "
        "dev/build.sh.")
    if(NOT HAVE_GENERATED)
        message(WARNING "barnacle: build/vmlinux.h and build/kagent.skel.h "
            "are missing, so the eBPF and daemon targets will not parse. "
            "`make clean` removes them; dev/sysroot.sh regenerates them.")
    endif()
elseif(NOT ON_LINUX)
    message(STATUS "barnacle: non-Linux host (${CMAKE_SYSTEM_NAME}) and no "
        "dev/ide_sysroot/ -- configuring against dev/ide_shims/ for editor support "
        "only. Run dev/setup.sh for the real headers.")
endif()

# --- always native: no Linux-only headers involved -----------------------

add_library(barnacle_mysql STATIC src/mysql/mysql.cpp)
target_include_directories(barnacle_mysql PUBLIC src)

# GoogleTest drives the userspace units. Against the mirror there are headers
# but no libraries, so the tests are parsed (unit_tests below), not linked.
enable_testing()
if(USE_SYSROOT)
    set(GTest_FOUND FALSE)
else()
    find_package(GTest QUIET)
endif()

if(GTest_FOUND)
    add_executable(test_mysql tests/test_mysql.cpp)
    target_link_libraries(test_mysql PRIVATE barnacle_mysql GTest::gtest GTest::gtest_main)
    add_test(NAME mysql COMMAND test_mysql)
    add_executable(test_match tests/test_match.cpp)
    target_link_libraries(test_match PRIVATE barnacle_mysql GTest::gtest GTest::gtest_main)
    add_test(NAME match COMMAND test_match)
elseif(NOT USE_SYSROOT)
    message(STATUS "barnacle: GoogleTest not found -- unit tests not configured")
endif()

# --- everything else: real on Linux, mirrored or shimmed elsewhere -------

# Parse-only targets off Linux; OBJECT libraries so nothing is linked.
function(add_linux_target name)
    add_library(${name} OBJECT ${ARGN})
    target_include_directories(${name} PRIVATE src)
    if(HAVE_GENERATED)
        target_include_directories(${name} BEFORE PRIVATE ${GENERATED})
    endif()
    if(NOT ON_LINUX AND NOT USE_SYSROOT)
        target_include_directories(${name} BEFORE PRIVATE ${SHIMS})
    endif()
    if(HAVE_FRIDA)
        target_include_directories(${name} PRIVATE ${FRIDA_INCLUDE})
    endif()
    set_target_properties(${name} PROPERTIES EXCLUDE_FROM_ALL TRUE)
endfunction()

set(SHARED_SRC src/common/defs.cpp src/common/proto.cpp src/common/alloc.cpp)

# query.cpp includes build/sql.h, which lemon generates from src/mysql/sql.y.
set(SQL_SRC src/mysql/query.cpp src/mysql/lookup.cpp)

add_linux_target(daemon_objs
    src/daemon/daemon.cpp
    src/daemon/admin.cpp
    src/daemon/status.cpp
    src/daemon/monitor.cpp
    src/config/config.cpp
    ${SQL_SRC}
    ${SHARED_SRC})

add_linux_target(agent_objs src/agent/agent.cpp src/mysql/mysql.cpp ${SQL_SRC} ${SHARED_SRC})

if(HAVE_FRIDA)
    add_linux_target(ertl_objs src/ertl/frida.c src/ertl/attach.c)
endif()

# The eBPF programs, parsed only; the Makefile compiles them for the BPF target.
add_linux_target(bpf_objs src/kagent/kagent.bpf.c src/daemon/monitor.bpf.c)
if(USE_SYSROOT)
    target_compile_options(bpf_objs PRIVATE ${BNCL_BPF_FLAGS})
endif()

if(USE_SYSROOT)
    add_linux_target(unit_tests
        tests/test_proto.cpp
        tests/test_mysql.cpp
        tests/test_match.cpp
        tests/test_config.cpp
        tests/test_alloc.cpp)
endif()
