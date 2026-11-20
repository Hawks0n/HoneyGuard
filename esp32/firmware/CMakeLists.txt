cmake_minimum_required(VERSION 3.22)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(honeyguard_firmware)

if(CCACHE_FOUND)
    # ESP-IDF sets a bare "ccache" launcher, which may not be on VS Code's PATH.
    set_property(GLOBAL PROPERTY RULE_LAUNCH_COMPILE "${CCACHE_FOUND}")
endif()
