idf_component_register(
    SRCS "main.cpp"
    INCLUDE_DIRS "."
    REQUIRES idf_cpp_core idf_cpp_partition idf_cpp_ota idf_cpp_ip idf_cpp_mdns idf_cpp_http
)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
