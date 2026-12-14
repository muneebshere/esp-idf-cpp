idf_component_register(
    SRCS
        "src/server.cpp"
        "src/transport.cpp"
        "src/client.cpp"
        "src/https_server.cpp"
    INCLUDE_DIRS "include"
    REQUIRES
        idf_cpp_core
        idf_cpp_tls
        esp_http_server
    PRIV_REQUIRES
        idf_cpp_sec
        esp_https_server
        esp_http_client
        tcp_transport
        esp-tls
        lwip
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
