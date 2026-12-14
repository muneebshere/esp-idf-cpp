idf_component_register(
    SRCS
        "src/ip_address.cpp"
    INCLUDE_DIRS "include"
    REQUIRES idf_cpp_core
    PRIV_REQUIRES lwip esp_netif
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
