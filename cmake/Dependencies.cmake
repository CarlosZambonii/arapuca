# Arapuca dependency policy
# =========================
#
# Compiled libraries come from Ubuntu 24.04 distro packages, with one
# exception: minizip-ng. Noble ships no minizip-ng package, so it is fetched
# by CMake and pinned to an exact tag AND the full commit hash of that tag,
# never to a branch, so a retagged upstream release cannot silently change
# what is built. The same pinning applies to the header only libraries.
#
# Ubuntu 24.04 (noble) is the only supported base. See docs/DEPENDENCIES.md for
# the apt line and the rationale.

include(FetchContent)
set(FETCHCONTENT_QUIET OFF)

# ---------------------------------------------------------------------------
# System libraries
# ---------------------------------------------------------------------------
# Each entry becomes REQUIRED in the phase that first links it, so a fresh
# checkout always builds with exactly the packages the current code needs.
#
#   phase 0  Threads, OpenSSL, CURL
#   phase 2  libmaxminddb
#   phase 3  libssh (0.10.6, noble), yaml-cpp
#   phase 5  minizip-ng (fetched, see below: noble ships no package for it)

find_package(Threads REQUIRED)
find_package(OpenSSL 3.0 REQUIRED)
find_package(CURL 8.0 REQUIRED)
find_package(yaml-cpp 0.8 REQUIRED)
find_package(libssh 0.10.6 REQUIRED)

# libmaxminddb ships no CMake config package, so it comes in through pkg-config.
find_package(PkgConfig REQUIRED)
pkg_check_modules(MAXMINDDB REQUIRED IMPORTED_TARGET libmaxminddb)

# ---------------------------------------------------------------------------
# Fetched header only libraries, pinned by tag and commit hash
# ---------------------------------------------------------------------------
set(ARAPUCA_JSON_TAG      "v3.12.0")
set(ARAPUCA_JSON_HASH     "65ee68451d8eb2b5f3a30b410476ab83deb3289b")
set(ARAPUCA_SPDLOG_TAG    "v1.17.0")
set(ARAPUCA_SPDLOG_HASH   "79524ddd08a4ec981b7fea76afd08ee05f83755d")
set(ARAPUCA_HTTPLIB_TAG   "v0.70.0")
set(ARAPUCA_HTTPLIB_HASH  "1f59c57662156cc07bd7638b68534d90b430dff1")
set(ARAPUCA_GTEST_TAG     "v1.18.0")
set(ARAPUCA_GTEST_HASH    "063de7e9578f82b369302001269680b4b1553359")
set(ARAPUCA_MINIZIPNG_TAG  "4.2.2")
set(ARAPUCA_MINIZIPNG_HASH "7b2387161c542fa9f427352dcdef76097d0d692b")

# GIT_SHALLOW is OFF in every declaration below, and must stay so. A shallow
# clone fetches a branch or tag tip with --depth 1, and a commit hash is
# neither: git cannot fetch it shallowly by name, so the pin would fail or,
# with a tag, the hash would no longer be what decides the checkout. The full
# clone costs a few seconds and keeps the hash the only thing trusted.

set(JSON_BuildTests OFF CACHE INTERNAL "")
set(JSON_Install OFF CACHE INTERNAL "")
FetchContent_Declare(nlohmann_json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG        ${ARAPUCA_JSON_HASH}   # ${ARAPUCA_JSON_TAG}
    GIT_SHALLOW    OFF
    SYSTEM)

set(SPDLOG_BUILD_EXAMPLE OFF CACHE INTERNAL "")
set(SPDLOG_BUILD_TESTS OFF CACHE INTERNAL "")
set(SPDLOG_INSTALL OFF CACHE INTERNAL "")
set(SPDLOG_FMT_EXTERNAL OFF CACHE INTERNAL "")
FetchContent_Declare(spdlog
    GIT_REPOSITORY https://github.com/gabime/spdlog.git
    GIT_TAG        ${ARAPUCA_SPDLOG_HASH}  # ${ARAPUCA_SPDLOG_TAG}
    GIT_SHALLOW    OFF
    SYSTEM)

set(HTTPLIB_COMPILE OFF CACHE INTERNAL "")
set(HTTPLIB_REQUIRE_OPENSSL ON CACHE INTERNAL "")
set(HTTPLIB_INSTALL OFF CACHE INTERNAL "")
FetchContent_Declare(httplib
    GIT_REPOSITORY https://github.com/yhirose/cpp-httplib.git
    GIT_TAG        ${ARAPUCA_HTTPLIB_HASH}  # ${ARAPUCA_HTTPLIB_TAG}
    GIT_SHALLOW    OFF
    PATCH_COMMAND  ${CMAKE_COMMAND}
                   -DPATCH_FILE=${CMAKE_CURRENT_LIST_DIR}/httplib-admission.patch
                   -P ${CMAKE_CURRENT_LIST_DIR}/ApplyDependencyPatch.cmake
    SYSTEM)

FetchContent_MakeAvailable(nlohmann_json spdlog httplib)

# minizip-ng writes the quarantine archives. Only what the quarantine needs
# is built: zlib deflate for compression, OpenSSL for AES, and the PKWARE
# traditional cipher so archives stored before the AES switch still read.
# The other codecs stay off: bzip2, LZMA and zstd would pull in extra
# libraries for formats nothing writes, and PPMD clones a second repository
# at configure time. The compatibility layer stays off too: the quarantine
# uses the native mz_zip_writer / mz_zip_reader API, which is where the AES
# strength is set explicitly.
set(MZ_COMPAT OFF CACHE INTERNAL "")
set(MZ_BZIP2 OFF CACHE INTERNAL "")
set(MZ_LZMA OFF CACHE INTERNAL "")
set(MZ_PPMD OFF CACHE INTERNAL "")
set(MZ_ZSTD OFF CACHE INTERNAL "")
set(MZ_BUILD_TESTS OFF CACHE INTERNAL "")
set(MZ_BUILD_UNIT_TESTS OFF CACHE INTERNAL "")
set(MZ_BUILD_FUZZ_TESTS OFF CACHE INTERNAL "")
FetchContent_Declare(minizip-ng
    GIT_REPOSITORY https://github.com/zlib-ng/minizip-ng.git
    GIT_TAG        ${ARAPUCA_MINIZIPNG_HASH}  # ${ARAPUCA_MINIZIPNG_TAG}
    GIT_SHALLOW    OFF
    SYSTEM)
FetchContent_MakeAvailable(minizip-ng)

# The library refuses a url-encoded body over 8 KiB with a 413 before any
# handler runs, so a padded login post lost its credentials. The cap is
# raised to the body read limit (limits::kMaxHttpBodyRead), which is already
# enforced by set_payload_max_length; past it the 413 still applies.
target_compile_definitions(httplib INTERFACE
    CPPHTTPLIB_FORM_URL_ENCODED_PAYLOAD_MAX_LENGTH=1048576)

if(ARAPUCA_BUILD_TESTS)
    set(BUILD_GMOCK ON CACHE INTERNAL "")
    set(INSTALL_GTEST OFF CACHE INTERNAL "")
    set(gtest_force_shared_crt ON CACHE INTERNAL "")
    FetchContent_Declare(googletest
        GIT_REPOSITORY https://github.com/google/googletest.git
        GIT_TAG        ${ARAPUCA_GTEST_HASH}  # ${ARAPUCA_GTEST_TAG}
        GIT_SHALLOW    OFF
        SYSTEM)
    FetchContent_MakeAvailable(googletest)
    include(GoogleTest)
endif()
