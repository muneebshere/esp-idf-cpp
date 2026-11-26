idf_component_register(
    SRCS
        "src/core.cpp"
        "src/log.cpp"
    INCLUDE_DIRS "include"
    REQUIRES esp_common log soc
)

# Re-assert strict warnings after ESP-IDF's global -Wno-* relaxations (ADR-013 / Phase 0 WS 0.4).
target_compile_options(${COMPONENT_LIB} PRIVATE
    -Wall
    -Wextra
    -Wunused-parameter
    -Wsign-compare
    -Wenum-conversion
    -Werror
)
