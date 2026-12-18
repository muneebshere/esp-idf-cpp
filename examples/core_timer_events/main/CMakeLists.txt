idf_component_register(
    SRCS "main.cpp"
    INCLUDE_DIRS "."
    REQUIRES idf_cpp_core idf_cpp_event idf_cpp_timer
)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
