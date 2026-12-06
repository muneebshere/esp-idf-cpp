set(main_priv_requires protocomm protobuf-c mbedtls nvs_flash)
if(CONFIG_BT_ENABLED)
    list(APPEND main_priv_requires bt)
endif()

idf_component_register(
    SRCS
        "main.cpp"
        "test_core_mirrored.cpp"
        "test_core_archetypes.cpp"
        "test_core_log_format_optin.cpp"
        "test_event_mirrored.cpp"
        "test_timer_mirrored.cpp"
        "test_http_mirrored.cpp"
        "test_nimble_mirrored.cpp"
        "test_prov_mirrored.cpp"
    INCLUDE_DIRS "."
    REQUIRES idf_cpp idf_cpp_event idf_cpp_timer idf_cpp_http idf_cpp_nimble idf_cpp_prov unity esp_timer esp_event esp_driver_gptimer esp_pm esp_http_server esp_netif
    PRIV_REQUIRES ${main_priv_requires}
    WHOLE_ARCHIVE
)

target_compile_options(${COMPONENT_LIB} PRIVATE
    -Wall
    -Wextra
    -Wunused-parameter
    -Wsign-compare
    -Wenum-conversion
    -Werror
)
