# ---------------------------------------------------------------------------
# arapuca_core: every piece of logic lives here so the test suite can link it.
# The executable is a thin shell around this library on purpose.
# ---------------------------------------------------------------------------
add_library(arapuca_core
    capture/address_policy.cpp
    capture/capture_budget.cpp
    capture/capture_engine.cpp
    capture/downloader.cpp
    capture/hashing.cpp
    capture/quarantine.cpp
    capture/virustotal.cpp
    core/clock.cpp
    core/config.cpp
    core/event.cpp
    core/event_bus.cpp
    core/event_sink.cpp
    core/ids.cpp
    core/logging.cpp
    core/persona_example_guard.cpp
    core/persona_state.cpp
    core/timing.cpp
    core/version.cpp
    enrich/geoip.cpp
    http/decoys.cpp
    http/http_service.cpp
    http/request_record.cpp
    enrich/mitre_mapper.cpp
    enrich/session_classifier.cpp
    ssh/arithmetic.cpp
    ssh/arrays.cpp
    ssh/auth_policy.cpp
    ssh/awk.cpp
    ssh/builtins.cpp
    ssh/command_line.cpp
    ssh/command_registry.cpp
    ssh/host_programs.cpp
    ssh/host_tools.cpp
    ssh/interpreter.cpp
    ssh/line_editor.cpp
    ssh/pattern.cpp
    ssh/pid_lease.cpp
    ssh/printf_format.cpp
    ssh/regex.cpp
    ssh/script_parser.cpp
    ssh/sed.cpp
    ssh/shell.cpp
    ssh/shell_memory.cpp
    ssh/shell_text.cpp
    ssh/text_tools.cpp
    ssh/ssh_service.cpp
    ssh/vfs.cpp
    telnet/busybox.cpp
    telnet/busybox_applets.cpp
    telnet/device.cpp
    telnet/device_applets.cpp
    telnet/protocol.cpp
    telnet/telnet_service.cpp
    util/redaction.cpp)

add_library(arapuca::core ALIAS arapuca_core)

target_include_directories(arapuca_core
    PUBLIC
        "${PROJECT_SOURCE_DIR}/include"
        "${PROJECT_BINARY_DIR}/generated")

target_link_libraries(arapuca_core
    PUBLIC
        nlohmann_json::nlohmann_json
        spdlog::spdlog
        httplib::httplib
        yaml-cpp::yaml-cpp
        PkgConfig::MAXMINDDB
        CURL::libcurl
        MINIZIP::minizip
        OpenSSL::Crypto
        ssh
        Threads::Threads
    PRIVATE
        arapuca::warnings
        arapuca::hardening
        arapuca::sanitizers
        arapuca::coverage)

arapuca_apply_tidy(arapuca_core)

set_target_properties(arapuca_core PROPERTIES
    OUTPUT_NAME arapuca
    VERSION ${PROJECT_VERSION})

# ---------------------------------------------------------------------------
# arapucad: the honeypot daemon.
# ---------------------------------------------------------------------------
add_executable(arapucad main.cpp)

target_link_libraries(arapucad
    PRIVATE
        arapuca::core
        arapuca::warnings
        arapuca::hardening
        arapuca::sanitizers
        arapuca::coverage)

arapuca_apply_tidy(arapucad)

install(TARGETS arapucad RUNTIME DESTINATION bin)
