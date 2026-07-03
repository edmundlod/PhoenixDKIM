# --- Package Version Logic ---
set(VERSION_RELEASE 1)
set(VERSION_MAJOR_REV 0)
set(VERSION_MINOR_REV 0)
set(VERSION_PATCH 0)

# Define the human-readable version string
set(PACKAGE_VERSION "${VERSION_RELEASE}.${VERSION_MAJOR_REV}.${VERSION_MINOR_REV}")

# --- Library Version Logic (Libtool equivalent) ---
# This is the ABI version (current:revision:age), the source of the SONAME and
# of PHOENIXDKIM_LIB_VERSION below.  It is NOT the product/release version
# (that is PACKAGE_VERSION above).  Reset to 0:0:0 for the libphoenixdkim
# rename: the SONAME is brand-new, the ABI is not yet frozen (beta), and it
# bumps to 1 when a stable ABI is declared at the 1.0.0 release.
set(LIBVERSION_CURRENT 0)
set(LIBVERSION_REVISION 0)
set(LIBVERSION_AGE 0)

# LIBPHOENIXDKIM_VERSION_INFO (simple concatenation)
set(LIBPHOENIXDKIM_VERSION_INFO "${LIBVERSION_CURRENT}:${LIBVERSION_REVISION}:${LIBVERSION_AGE}")

# --- Hexadecimal Version Logic for the library (for dkim.h) ---

# 1. Perform the bitwise math
# Encodes the ABI triple as 0x[current][revision][age]00 (current.revision.age,
# NOT the product version) -- this is what dkim_libversion() returns.
math(EXPR HEX_VAL "(((${LIBVERSION_CURRENT} << 8) | ${LIBVERSION_REVISION}) << 8 | ${LIBVERSION_AGE}) << 8")

# 2. Convert to Hexadecimal string (requires CMake 3.13+)
math(EXPR RAW_HEX "${HEX_VAL}" OUTPUT_FORMAT HEXADECIMAL)

# 3. Handle Padding (0x08x)
# math() returns "0x..." but doesn't guarantee 8 digits of padding.
string(SUBSTRING "${RAW_HEX}" 2 -1 HEX_BODY) # Strip "0x"
string(LENGTH "${HEX_BODY}" HEX_LEN)

while(HEX_LEN LESS 8)
    string(PREPEND HEX_BODY "0")
    string(LENGTH "${HEX_BODY}" HEX_LEN)
endwhile()

set(HEX_VERSION "0x${HEX_BODY}")

# --- Output for Verification ---
message(STATUS "Package Version: ${PACKAGE_VERSION}")
message(STATUS "Libtool Version: ${LIBPHOENIXDKIM_VERSION_INFO}")
message(STATUS "Hex Version:     ${HEX_VERSION}")

# ── Required modules ──────────────────────────────────────────────────────────

include(CheckFunctionExists)
include(CheckIncludeFile)
include(CheckSymbolExists)
include(GNUInstallDirs)
include(CheckIncludeFiles)

check_include_files("sys/param.h" HAVE_SYS_PARAM_H)
check_include_files("sys/file.h" HAVE_SYS_FILE_H)
check_include_files("paths.h" HAVE_PATHS_H)
check_include_files("sys/vfs.h" HAVE_SYS_VFS_H)
check_include_files("sys/statfs.h" HAVE_SYS_STATFS_H)

# ── OpenSSL 3+ / LibreSSL 3.7+ (required) ─────────────────────────────────────
# Do not pass a version to find_package: OpenSSL 4's config file marks itself
# as incompatible with any major-version < 4 request, causing CMake to silently
# fall back to system OpenSSL.  CheckCryptoProvider enforces the per-provider
# minimum (OpenSSL >= 3.0, LibreSSL >= 3.7) instead.

find_package(OpenSSL REQUIRED)
include(CheckCryptoProvider)

# ── LMDB (required) ───────────────────────────────────────────────────────────

find_package(PkgConfig QUIET)

set(LMDB_TARGET "")

if(PKG_CONFIG_FOUND)
    pkg_check_modules(LMDB IMPORTED_TARGET lmdb)
    if(LMDB_FOUND)
        set(LMDB_TARGET PkgConfig::LMDB)
    endif()
endif()

if(NOT LMDB_FOUND)
    find_library(LMDB_LIBRARY NAMES lmdb)
    find_path(LMDB_INCLUDE_DIR NAMES lmdb.h)
    if(LMDB_LIBRARY AND LMDB_INCLUDE_DIR)
        set(LMDB_FOUND TRUE)
        add_library(lmdb_imported UNKNOWN IMPORTED)
        set_target_properties(lmdb_imported PROPERTIES
            IMPORTED_LOCATION "${LMDB_LIBRARY}"
            INTERFACE_INCLUDE_DIRECTORIES "${LMDB_INCLUDE_DIR}"
        )
        set(LMDB_TARGET lmdb_imported)
    else()
        message(FATAL_ERROR "LMDB not found. Install liblmdb-dev / lmdb-devel.")
    endif()
endif()

# ── Lua 5.4 (optional, default ON) ───────────────────────────────────────────

option(WITH_LUA "Build with Lua 5.4 scripting support" ON)

if(WITH_LUA)
    find_package(Lua 5.4 REQUIRED)
    set(USE_LUA 1)
endif()

# ── pthreads (required) ───────────────────────────────────────────────────────

find_package(Threads REQUIRED)

# ── libresolv ─────────────────────────────────────────────────────────────────
# On glibc 2.26+, FreeBSD, and OpenBSD the resolver lives in libc.
# On older glibc it needs -lresolv.  Use the library if found; it is harmless
# to link it even when the symbols are already in libc.

find_library(RESOLV_LIBRARY NAMES resolv)

include(CheckFunctionExists)
include(CheckLibraryExists)

# Logic to find where DNS functions reside
check_function_exists(res_query HAVE_RES_QUERY_LIBC)

if(NOT HAVE_RES_QUERY_LIBC)
    check_library_exists(resolv res_query "" HAVE_LIBRESOLV)
    if(HAVE_LIBRESOLV)
        set(DNS_LIB resolv)
    else()
        check_library_exists(nsl res_query "" HAVE_LIBNSL)
        if(HAVE_LIBNSL)
            set(DNS_LIB nsl)
        endif()
    endif()
endif()

# Check for networking conversion functions
check_function_exists(inet_pton HAVE_INET_PTON)
check_function_exists(inet_ntop HAVE_INET_NTOP)
check_function_exists(getaddrinfo HAVE_GETADDRINFO)

# Path-resolution helpers used by phoenixdkim's secure-file check
check_function_exists(realpath HAVE_REALPATH)
check_function_exists(strsep HAVE_STRSEP)

# ── libunbound (optional DNSSEC async resolver) ──────────────────────────────
option(WITH_UNBOUND "Enable libunbound DNSSEC async resolver support" ON)

if(WITH_UNBOUND)
    pkg_check_modules(UNBOUND IMPORTED_TARGET libunbound)

    if(NOT UNBOUND_FOUND)
        # Fallback for systems without pkg-config (BSD/macOS)
        find_path(UNBOUND_INCLUDE_DIR NAMES unbound.h)
        find_library(UNBOUND_LIBRARY NAMES unbound)
        if(UNBOUND_INCLUDE_DIR AND UNBOUND_LIBRARY)
            set(UNBOUND_FOUND TRUE)
            add_library(PkgConfig::UNBOUND UNKNOWN IMPORTED)
            set_target_properties(PkgConfig::UNBOUND PROPERTIES
                IMPORTED_LOCATION "${UNBOUND_LIBRARY}"
                INTERFACE_INCLUDE_DIRECTORIES "${UNBOUND_INCLUDE_DIR}"
            )
        endif()
    endif()

    if(UNBOUND_FOUND)
        message(STATUS "libunbound found: enabling DNSSEC support")
        # Ensure build-config.h gets these
        set(USE_UNBOUND 1)
        set(HAVE_UNBOUND_H 1)
    else()
        message(WARNING "libunbound not found: DNSSEC disabled")
    endif()
endif()

# ── libidn2 (RFC 8616 U-label <-> A-label for internationalized domains) ─────
# Default ON and treated as a dependency: libidn2 is packaged on Linux and the
# BSDs.  Reconfigure with -DWITH_IDN=OFF to build without U-label resolution
# (a signature whose d= is a U-label then fails its key lookup).
option(WITH_IDN "Enable libidn2 for RFC 8616 U-label domain resolution" ON)

if(WITH_IDN)
    pkg_check_modules(IDN2 IMPORTED_TARGET libidn2)

    if(NOT IDN2_FOUND)
        # Fallback for systems without pkg-config (BSD/macOS)
        find_path(IDN2_INCLUDE_DIR NAMES idn2.h)
        find_library(IDN2_LIBRARY NAMES idn2)
        if(IDN2_INCLUDE_DIR AND IDN2_LIBRARY)
            set(IDN2_FOUND TRUE)
            add_library(PkgConfig::IDN2 UNKNOWN IMPORTED)
            set_target_properties(PkgConfig::IDN2 PROPERTIES
                IMPORTED_LOCATION "${IDN2_LIBRARY}"
                INTERFACE_INCLUDE_DIRECTORIES "${IDN2_INCLUDE_DIR}"
            )
        endif()
    endif()

    if(IDN2_FOUND)
        message(STATUS "libidn2 found: enabling RFC 8616 U-label support")
        set(USE_IDN 1)
    else()
        message(FATAL_ERROR
            "libidn2 not found but WITH_IDN=ON. Install libidn2-dev / "
            "libidn2-devel, or reconfigure with -DWITH_IDN=OFF to build "
            "without RFC 8616 U-label domain resolution.")
    endif()
endif()

# ── DKIM2 (experimental, optional, default OFF) ──────────────────────────────
# DKIM2 (draft-ietf-dkim-dkim2-spec) is built in parallel to DKIM1, in the
# dkim2-*.c modules, and gated behind WITH_DKIM2.  See docs/DKIM2.md.  It needs
# a JSON parser — the spec encodes the s=/h=/r= tag values as base64-JSON — and
# uses cJSON.  Default OFF so an ordinary build pulls in no new dependency; but
# a deliberate WITH_DKIM2=ON must FATAL when cJSON is absent rather than silently
# dropping the feature.
option(WITH_DKIM2 "Build experimental DKIM2 (draft-ietf-dkim-dkim2-spec) support" OFF)

# DKIM2 source files, appended to the library below.  Populated by the DKIM2
# implementation commits; empty (and harmless) when WITH_DKIM2 is OFF.
set(DKIM2_SOURCES "")

if(WITH_DKIM2)
    pkg_check_modules(CJSON IMPORTED_TARGET libcjson)

    if(NOT CJSON_FOUND)
        # Fallback for systems without pkg-config metadata (BSD/macOS)
        find_path(CJSON_INCLUDE_DIR NAMES cjson/cJSON.h)
        find_library(CJSON_LIBRARY NAMES cjson)
        if(CJSON_INCLUDE_DIR AND CJSON_LIBRARY)
            set(CJSON_FOUND TRUE)
            add_library(PkgConfig::CJSON UNKNOWN IMPORTED)
            set_target_properties(PkgConfig::CJSON PROPERTIES
                IMPORTED_LOCATION "${CJSON_LIBRARY}"
                INTERFACE_INCLUDE_DIRECTORIES "${CJSON_INCLUDE_DIR}"
            )
        endif()
    endif()

    if(CJSON_FOUND)
        message(STATUS "cJSON found: enabling experimental DKIM2 support")
        set(USE_DKIM2 1)
        list(APPEND DKIM2_SOURCES
            dkim2-tags.c
            dkim2-json.c
            dkim2-hash.c
            dkim2-header.c
            dkim2-dns.c
            dkim2-crypto.c
            dkim2-sign.c
            dkim2-verify.c
            dkim2-recipe.c
            dkim2-eml.c
            dkim2-dsn.c
        )
    else()
        message(FATAL_ERROR
            "cJSON (libcjson) not found but WITH_DKIM2=ON. Install libcjson-dev / "
            "libcjson-devel, or reconfigure with -DWITH_DKIM2=OFF to build without "
            "experimental DKIM2 support.")
    endif()
endif()

# ── strlcpy / strlcat detection ───────────────────────────────────────────────
# Detection order per SCOPE.md:
#   1. system libc (glibc 2.38+, FreeBSD, OpenBSD) → no extra library needed
#   2. libbsd                                       → link -lbsd, USE_BSD_H
#   3. neither                                      → compile compat/strl.c

check_function_exists(strlcpy HAVE_STRLCPY_IN_LIBC)
check_function_exists(strlcat HAVE_STRLCAT_IN_LIBC)

set(STRL_SOURCES "")
set(STRL_LIBRARY "")
set(USE_BSD_H FALSE)
set(USE_STRL_H FALSE)

if(NOT (HAVE_STRLCPY_IN_LIBC AND HAVE_STRLCAT_IN_LIBC))
    find_library(BSD_LIBRARY NAMES bsd)
    if(BSD_LIBRARY)
        check_include_file("bsd/string.h" HAVE_BSD_STRING_H)
        if(HAVE_BSD_STRING_H)
            set(STRL_LIBRARY "${BSD_LIBRARY}")
            set(USE_BSD_H TRUE)
        endif()
    endif()

    if(NOT STRL_LIBRARY)
        # Fall back to bundled compat implementation
        set(STRL_SOURCES "${CMAKE_SOURCE_DIR}/compat/strl.c")
        if(NOT EXISTS "${STRL_SOURCES}")
            message(FATAL_ERROR
                "strlcpy/strlcat not found in libc or libbsd, and "
                "compat/strl.c does not exist. Create it or install libbsd-dev.")
        endif()
    endif()
endif()

# ── DNS feature checks ────────────────────────────────────────────────────────

set(CMAKE_REQUIRED_LIBRARIES ${RESOLV_LIBRARY})
check_symbol_exists(res_ninit "resolv.h" HAVE_RES_NINIT)
check_symbol_exists(res_setservers "resolv.h" HAVE_RES_SETSERVERS)
unset(CMAKE_REQUIRED_LIBRARIES)

# ── Standard header checks ────────────────────────────────────────────────────

check_include_file(limits.h         HAVE_LIMITS_H)
check_include_file(stdbool.h        HAVE_STDBOOL_H)
check_include_file(iso/limits_iso.h HAVE_ISO_LIMITS_ISO_H)

include(CheckTypeSize)
check_type_size("useconds_t" USECONDS_T)


# ── Daemon-specific configuration ────────────────────────────────────────────
# Package version
set(SENDMAIL_PATH "/usr/sbin/sendmail" CACHE STRING "Path to sendmail binary")
set(CONFIG_BASE "/etc/phoenixdkim" CACHE STRING "Base path for config files")

# Check for smfi_version (milter version reporting)
# 1. Dynamically find the header and library paths
find_path(MILTER_INCLUDE_DIR NAMES libmilter/mfapi.h mfapi.h)
find_library(MILTER_LIBRARY NAMES milter)

if(MILTER_INCLUDE_DIR AND MILTER_LIBRARY)
    # 2. Use the discovered paths for the functional check
    set(CMAKE_REQUIRED_INCLUDES "${MILTER_INCLUDE_DIR}")
    set(CMAKE_REQUIRED_LIBRARIES "${MILTER_LIBRARY}")

    include(CheckSymbolExists)

    # Use a unique internal variable to avoid CMake's "sticky" cache issue
    check_symbol_exists(smfi_version "libmilter/mfapi.h" HAVE_SMFI_VERSION_INTERNAL)
    check_symbol_exists(smfi_opensocket "libmilter/mfapi.h" HAVE_SMFI_OPENSOCKET)
    check_symbol_exists(smfi_progress   "libmilter/mfapi.h" HAVE_SMFI_PROGRESS)
    check_symbol_exists(smfi_setsymlist "libmilter/mfapi.h" HAVE_SMFI_SETSYMLIST)

    if(NOT HAVE_SMFI_VERSION_INTERNAL)
        # Fallback for systems where it's just <mfapi.h> without the libmilter/ prefix
        check_symbol_exists(smfi_version "mfapi.h" HAVE_SMFI_VERSION_INTERNAL)
        check_symbol_exists(smfi_opensocket "mfapi.h" HAVE_SMFI_OPENSOCKET)
        check_symbol_exists(smfi_progress   "mfapi.h" HAVE_SMFI_PROGRESS)
        check_symbol_exists(smfi_setsymlist "mfapi.h" HAVE_SMFI_SETSYMLIST)
    endif()

    # 3. Finalize the variable for your config.h
    set(HAVE_SMFI_VERSION ${HAVE_SMFI_VERSION_INTERNAL} CACHE INTERNAL "smfi_version availability")

    unset(CMAKE_REQUIRED_INCLUDES)
    unset(CMAKE_REQUIRED_LIBRARIES)
endif()

# Check for BSD socket structure member checks
include(CheckStructHasMember)
check_struct_has_member("struct stat" "st_node" "sys/stat.h" HAVE_ST_NODE)
check_struct_has_member("struct sockaddr_un"  sun_len  "sys/un.h"     HAVE_SUN_LEN)
check_struct_has_member("struct sockaddr_in"  sin_len  "netinet/in.h" HAVE_SIN_LEN)
check_struct_has_member("struct sockaddr_in6" sin6_len "netinet/in.h" HAVE_SIN6_LEN)

# ── Generate build-config.h ───────────────────────────────────────────────────
configure_file(
    build-config.h.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/build-config.h
    @ONLY
)

# ── Process dkim.h to inject the hex version ──────────────────────────────────
configure_file(
    dkim.h
    ${CMAKE_CURRENT_BINARY_DIR}/phoenixdkim/dkim.h
    @ONLY
)

# ── Library sources ───────────────────────────────────────────────────────────
# Source list derived from libphoenixdkim/Makefile.am.

set(LIBPHOENIXDKIM_SOURCES
    base64.c
    dkim-canon.c
    dkim-dns.c
    dkim-keys.c
    dkim-mailparse.c
    dkim-report.c
    dkim-tables.c
    dkim-test.c
    dkim-util.c
    dkim.c
    util.c
    ${STRL_SOURCES}
    ${DKIM2_SOURCES}
)

# ── Shared library ────────────────────────────────────────────────────────────

add_library(phoenixdkim SHARED ${LIBPHOENIXDKIM_SOURCES})

set_target_properties(phoenixdkim PROPERTIES
    OUTPUT_NAME   phoenixdkim
    VERSION       0.0.0
    SOVERSION     0
)

# ── Static library ────────────────────────────────────────────────────────────

add_library(phoenixdkim_static STATIC ${LIBPHOENIXDKIM_SOURCES})

set_target_properties(phoenixdkim_static PROPERTIES
    OUTPUT_NAME phoenixdkim
)

# ── Common configuration helper ───────────────────────────────────────────────

function(configure_phoenixdkim_target tgt)
    target_include_directories(${tgt}
        PUBLIC
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/phoenixdkim>
        PRIVATE
            ${CMAKE_CURRENT_BINARY_DIR}   # build-config.h lives here
    )

    # Inject the version hex directly into the source code
    target_compile_definitions(${tgt} PUBLIC
        PHOENIXDKIM_LIB_VERSION=${HEX_VERSION}
    )

    # Always-on compile definitions for this modern build
    target_compile_definitions(${tgt} PRIVATE
        HAVE_SHA256=1
        USE_MDB=1
    )

    if(HAVE_RES_NINIT)
        target_compile_definitions(${tgt} PRIVATE HAVE_RES_NINIT=1)
    endif()
    if(HAVE_RES_SETSERVERS)
        target_compile_definitions(${tgt} PRIVATE HAVE_RES_SETSERVERS=1)
    endif()
    if(HAVE_LIMITS_H)
        target_compile_definitions(${tgt} PRIVATE HAVE_LIMITS_H=1)
    endif()
    if(HAVE_STDBOOL_H)
        target_compile_definitions(${tgt} PRIVATE HAVE_STDBOOL_H=1)
    endif()
    if(USE_BSD_H)
        target_compile_definitions(${tgt} PRIVATE USE_BSD_H=1)
    endif()

    target_link_libraries(${tgt}
        PUBLIC  OpenSSL::Crypto
        PRIVATE Threads::Threads ${LMDB_TARGET}
    )

    if(UNBOUND_FOUND)
        target_include_directories(${tgt} PRIVATE ${UNBOUND_INCLUDE_DIRS})
        target_link_libraries(${tgt} PRIVATE PkgConfig::UNBOUND)

        target_compile_definitions(${tgt} PRIVATE
            USE_UNBOUND=1
            HAVE_UNBOUND_H=1
        )
    endif()

    if(IDN2_FOUND)
        target_include_directories(${tgt} PRIVATE ${IDN2_INCLUDE_DIRS})
        target_link_libraries(${tgt} PRIVATE PkgConfig::IDN2)
        target_compile_definitions(${tgt} PRIVATE USE_IDN=1)
    endif()

    if(RESOLV_LIBRARY)
        target_link_libraries(${tgt} PRIVATE ${RESOLV_LIBRARY})
    endif()

    if(STRL_LIBRARY)
        target_link_libraries(${tgt} PRIVATE ${STRL_LIBRARY})
    endif()

    if(WITH_LUA)
        target_link_libraries(${tgt} PRIVATE ${LUA_LIBRARIES})
        target_include_directories(${tgt} PRIVATE ${LUA_INCLUDE_DIR})
    endif()

    if(WITH_DKIM2)
        target_link_libraries(${tgt} PRIVATE PkgConfig::CJSON)
        target_compile_definitions(${tgt} PRIVATE USE_DKIM2=1)
    endif()
endfunction()

configure_phoenixdkim_target(phoenixdkim)
configure_phoenixdkim_target(phoenixdkim_static)

apply_hardening(phoenixdkim)
apply_hardening(phoenixdkim_static)
apply_sanitizers(phoenixdkim)
apply_sanitizers(phoenixdkim_static)

# ── DKIM2 standalone test CLIs ────────────────────────────────────────────────
# phoenixdkim2-sign / phoenixdkim2-verify let the DKIM2 chain be exercised
# against interop fixtures without an MTA.  Built only with WITH_DKIM2; the eml
# splitter now lives in the library (the milter's snapshot re-sign uses it too).
if(WITH_DKIM2)
    foreach(_dkim2_tool sign verify undo dsn)
        add_executable(phoenixdkim2-${_dkim2_tool}
            phoenixdkim2-${_dkim2_tool}.c)
        target_include_directories(phoenixdkim2-${_dkim2_tool}
            PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_BINARY_DIR})
        target_link_libraries(phoenixdkim2-${_dkim2_tool}
            PRIVATE phoenixdkim_static PkgConfig::CJSON OpenSSL::Crypto)
        if(RESOLV_LIBRARY)
            target_link_libraries(phoenixdkim2-${_dkim2_tool}
                PRIVATE ${RESOLV_LIBRARY})
        endif()
        apply_hardening(phoenixdkim2-${_dkim2_tool})
        apply_sanitizers(phoenixdkim2-${_dkim2_tool})
    endforeach()

    # Install the CLIs and their man pages (section 8, in sbin to match the
    # other phoenixdkim* tools), only with DKIM2.
    include(GNUInstallDirs)
    install(TARGETS phoenixdkim2-sign phoenixdkim2-verify phoenixdkim2-undo
            phoenixdkim2-dsn
        RUNTIME DESTINATION ${CMAKE_INSTALL_SBINDIR}
    )
    install(FILES
        phoenixdkim2-sign.8
        phoenixdkim2-verify.8
        phoenixdkim2-undo.8
        phoenixdkim2-dsn.8
        DESTINATION ${CMAKE_INSTALL_MANDIR}/man8
    )
endif()

# Coverage-guided fuzzing needs the library under test instrumented with
# SanitizerCoverage; -fsanitize=fuzzer (on the fuzz target) only instruments the
# harness.  -fsanitize=fuzzer-no-link adds the coverage callbacks without pulling
# in libFuzzer's main(), so the static library can be linked into the fuzz
# executables (which supply the driver) and feed them edge coverage.  Applied to
# the static lib only — the fuzz targets link it rather than the shared object,
# which keeps coverage registration in the same link unit as the driver.
if(PHOENIXDKIM_ENABLE_FUZZERS)
    target_compile_options(phoenixdkim_static PRIVATE -fsanitize=fuzzer-no-link)
endif()

# ── Public header install ─────────────────────────────────────────────────────

install(FILES dkim.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/phoenixdkim
)

install(TARGETS phoenixdkim phoenixdkim_static
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)

# ── pkg-config .pc file ───────────────────────────────────────────────────────

set(PHOENIXDKIM_PC_REQUIRES_PRIVATE "")
set(PHOENIXDKIM_PC_PRIVATE_LIBS "")

if(UNBOUND_FOUND)
    string(APPEND PHOENIXDKIM_PC_REQUIRES_PRIVATE " libunbound")
endif()

if(IDN2_FOUND)
    string(APPEND PHOENIXDKIM_PC_REQUIRES_PRIVATE " libidn2")
endif()

if(LMDB_FOUND AND PKG_CONFIG_FOUND)
    string(APPEND PHOENIXDKIM_PC_REQUIRES_PRIVATE " lmdb")
else()
    string(APPEND PHOENIXDKIM_PC_PRIVATE_LIBS " -llmdb")
endif()

if(RESOLV_LIBRARY)
    string(APPEND PHOENIXDKIM_PC_PRIVATE_LIBS " -lresolv")
endif()

if(STRL_LIBRARY)
    string(APPEND PHOENIXDKIM_PC_PRIVATE_LIBS " -lbsd")
endif()

configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/libphoenixdkim.pc.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/libphoenixdkim.pc
    @ONLY
)

install(FILES ${CMAKE_CURRENT_BINARY_DIR}/libphoenixdkim.pc
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig
)

# ── Tests ─────────────────────────────────────────────────────────────────────

add_subdirectory(tests)

# ── Fuzz targets ────────────────────────────────────────────────────────────────
# Added here (rather than at the top level) so the phoenixdkim target and the
# OpenSSL::Crypto imported target are in scope, exactly as for tests/.  The
# option and the apply_fuzzer() helper are defined by cmake/Fuzzers.cmake, which
# the top-level CMakeLists includes before this subdirectory is processed.
if(PHOENIXDKIM_ENABLE_FUZZERS)
    add_subdirectory(fuzz)
endif()
