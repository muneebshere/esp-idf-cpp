# Note: ESP-IDF evaluates REQUIRES/PRIV_REQUIRES during Pass-1 early expansion
# before sdkconfig CONFIG_* variables exist. `bt` is a valid component on all
# targets (including esp32s2, where it registers an empty stub when BT is off).
idf_component_register(
    SRCS
        "src/error.cpp"
        "src/mbuf.cpp"
        "src/bond_store.cpp"
        "src/gap_service.cpp"
        "src/host.cpp"
    INCLUDE_DIRS "include"
    REQUIRES idf_cpp_core
    PRIV_REQUIRES bt freertos nvs_flash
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
