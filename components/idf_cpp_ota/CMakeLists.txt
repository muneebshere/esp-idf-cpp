idf_component_register(
    SRCS
        "src/description.cpp"
        "src/boot.cpp"
        "src/session.cpp"
        "src/https_ota.cpp"
        "src/push_ota.cpp"
    INCLUDE_DIRS "include"
    REQUIRES
        idf_cpp_core
        idf_cpp_partition
        idf_cpp_tls
        idf_cpp_http
    PRIV_REQUIRES
        app_update
        esp_https_ota
        esp_app_format
        esp_bootloader_format
        bootloader_support
        esp_http_client
        esp-tls
        esp_partition
        esp_event
        efuse
        esp_system
        freertos
        heap
        lwip
        log
)

# Re-assert strict anti-shadowing & charter warnings after ESP-IDF's global relaxations (ADR-013).
target_compile_options(${COMPONENT_LIB} PRIVATE
    -Wall
    -Wextra
    -Wunused-parameter
    -Wsign-compare
    -Wenum-conversion
    -Werror
)
