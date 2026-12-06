set(PROV_SRCS
    "src/prov_protobuf.cpp"
    "src/prov_srp.cpp"
    "src/prov_protocomm.cpp"
    "src/prov_ble.cpp"
    "src/prov_httpd.cpp"
    "src/prov_console.cpp"
    "src/prov_middle_way.cpp"
    "src/prov_ctrl_codec.cpp"
)

set(PROV_PRIV_REQUIRES
    protocomm
    protobuf-c
    espressif__network_provisioning
    esp_http_server
    esp_wifi
    esp_netif
    soc
    bt
)

idf_component_register(
    SRCS ${PROV_SRCS}
    INCLUDE_DIRS "include"
    REQUIRES
        idf_cpp_core
        idf_cpp_event
        idf_cpp_http
        esp_event
    PRIV_REQUIRES
        ${PROV_PRIV_REQUIRES}
)

# Re-assert strict warnings after ESP-IDF's global -Wno-* relaxations (Charter §1.3 / ADR-013).
target_compile_options(${COMPONENT_LIB} PRIVATE
    -Wall
    -Wextra
    -Wunused-parameter
    -Wsign-compare
    -Wenum-conversion
    -Werror
)
