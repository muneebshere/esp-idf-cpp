cmake_minimum_required(VERSION 3.22.1)

set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(EXISTS "${CMAKE_CURRENT_LIST_DIR}/../../components")
    set(EXTRA_COMPONENT_DIRS ../../components)
endif()

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(core_timer_events)
