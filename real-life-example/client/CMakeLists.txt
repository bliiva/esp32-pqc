cmake_minimum_required(VERSION 3.20)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
set(ESP_IDF_MANAGED_COMPONENTS OFF)
project(client)

set(EXTRA_COMPONENT_DIRS components/wolfssl)