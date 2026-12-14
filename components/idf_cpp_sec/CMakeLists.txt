idf_component_register(
    SRCS
        "src/sec_error.cpp"
        "src/sec_zeroize.cpp"
        "src/sec_ops.cpp"
        "src/sec_entropy_and_locks.cpp"
        "src/sec_nvs.cpp"
        "src/sec_polyfill.cpp"
    INCLUDE_DIRS "include"
    REQUIRES
        idf_cpp_core
        soc
    PRIV_REQUIRES
        mbedtls
        esp_security
        nvs_flash
        nvs_sec_provider
        bootloader_support
        esp_partition
        freertos
        heap
)

target_compile_options(${COMPONENT_LIB} PRIVATE
    -Wall
    -Wextra
    -Wunused-parameter
    -Wsign-compare
    -Wenum-conversion
    -Werror
)
