idf_component_register(
    SRCS
        "src/error.cpp"
        "src/credentials.cpp"
        "src/session.cpp"
        "src/custom_stack.cpp"
        "src/crypto.cpp"
        "src/image_verify.cpp"
    INCLUDE_DIRS "include"
    REQUIRES
        idf_cpp_core
        idf_cpp_sec
    PRIV_REQUIRES
        esp-tls
        mbedtls
        bootloader_support
        esp_security
        efuse
        esp_partition
        http_parser
        lwip
        freertos
        log
)

# Re-assert strict warnings after ESP-IDF's global -Wno-* relaxations (ADR-013 / Charter §1.3).
target_compile_options(${COMPONENT_LIB} PRIVATE
    -Wall
    -Wextra
    -Wunused-parameter
    -Wsign-compare
    -Wenum-conversion
    -Werror
)
