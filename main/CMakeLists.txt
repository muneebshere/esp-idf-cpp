idf_component_register(
    SRCS
        "main.cpp"
        "test_core_mirrored.cpp"
        "test_core_archetypes.cpp"
        "test_core_log_format_optin.cpp"
    INCLUDE_DIRS "."
    REQUIRES idf_cpp unity esp_timer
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
