idf_component_register(
    SRCS
        "src/mdns.cpp"
    INCLUDE_DIRS "include"
    REQUIRES idf_cpp_core idf_cpp_ip
    PRIV_REQUIRES espressif__mdns esp_netif console
)

# Re-assert strict warnings after ESP-IDF's global -Wno-* relaxations (ADR-013).
target_compile_options(${COMPONENT_LIB} PRIVATE
    -Wall
    -Wextra
    -Wunused-parameter
    -Wsign-compare
    -Wenum-conversion
    -Werror
)
