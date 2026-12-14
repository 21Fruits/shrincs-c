# shrincs-c test firmware for the ESP32-P4 (README.md in this folder). ESP-IDF v6.1.1.
#   idf.py set-target esp32p4 && idf.py build
#   idf.py -B build-checked -DSDKCONFIG=build-checked/sdkconfig "-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.o2"
#          -DSHRINCS_FW_MODE=checked build                               cost of shrincs_sign_checked, -O2
#   idf.py -B build-progress -DSDKCONFIG=build-progress/sdkconfig "-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.o2"
#          -DSHRINCS_FW_MODE=progress build                              progress callback with the task watchdog on, -O2
#   idf.py -B build-tearing -DSHRINCS_FW_MODE=tearing build              store-then-sign against a counter (emulator)
#   idf.py -B build-wrong -DSHRINCS_FW_MODE=tearing_wrong_order build    negative control: forbidden order
#   idf.py -B build-nohwm -DSHRINCS_FW_MODE=tearing_no_hwm build         negative control: no high-water mark
#   idf.py -B build-o2 -DSDKCONFIG=build-o2/sdkconfig "-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.o2" build
#                                                                         measure, compiled with -O2
#   idf.py -B build-generic -DSDKCONFIG=build-generic/sdkconfig "-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.o2"
#          -DSHRINCS_FW_GENERIC=1 build                                  measure, -O2, comparison build: every hash
#                                                                         through the general streaming code and the
#                                                                         SHA core API, as before 2026-12-09
#   idf.py -B build-dual -DSDKCONFIG=build-dual/sdkconfig "-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.o2"
#          -DSHRINCS_FW_DUAL=1 build                                     measure, -O2, the hw runs on both cores: the
#                                                                         peripheral on core 0, software on core 1
#   idf.py -B build-mid -DSDKCONFIG=build-mid/sdkconfig "-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.o2"
#          -DSHRINCS_FW_MODE=midcache build                              middle cache (8.4 MB PSRAM), both cores, -O2
#   idf.py -B build-spec -DSDKCONFIG=build-spec/sdkconfig "-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.o2"
#          -DSHRINCS_FW_MODE=speculative build                           speculative signing (demonstration), -O2
#   -DSHRINCS_FW_REPEAT=n: runs per case in the measurement's spread section (default 5)
# Copyright (c) 2026 21 Fruits. MIT License.
cmake_minimum_required(VERSION 3.22)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
if(NOT SHRINCS_FW_MODE)
    set(SHRINCS_FW_MODE measure)
endif()
if(SHRINCS_FW_GENERIC)
    idf_build_set_property(COMPILE_DEFINITIONS "SHRINCS_FW_GENERIC=1" APPEND)
    idf_build_set_property(COMPILE_DEFINITIONS "SHRINCS_GENERIC_THASH=1" APPEND)
endif()
if(SHRINCS_FW_DUAL)
    idf_build_set_property(COMPILE_DEFINITIONS "SHRINCS_FW_DUAL=1" APPEND)
endif()
if(SHRINCS_FW_REPEAT)
    idf_build_set_property(COMPILE_DEFINITIONS "FW_REPEAT=${SHRINCS_FW_REPEAT}" APPEND)
endif()
if(SHRINCS_FW_MODE STREQUAL "measure")
    idf_build_set_property(COMPILE_DEFINITIONS "SHRINCS_FW_MEASURE=1" APPEND)
elseif(SHRINCS_FW_MODE STREQUAL "progress")
    idf_build_set_property(COMPILE_DEFINITIONS "SHRINCS_FW_PROGRESS=1" APPEND)
elseif(SHRINCS_FW_MODE STREQUAL "speculative")
    idf_build_set_property(COMPILE_DEFINITIONS "SHRINCS_FW_SPECULATIVE=1" APPEND)
    idf_build_set_property(COMPILE_DEFINITIONS "SHRINCS_FW_DUAL=1" APPEND)
elseif(SHRINCS_FW_MODE STREQUAL "midcache")
    idf_build_set_property(COMPILE_DEFINITIONS "SHRINCS_FW_MIDCACHE=1" APPEND)
    idf_build_set_property(COMPILE_DEFINITIONS "SHRINCS_FW_DUAL=1" APPEND)
elseif(SHRINCS_FW_MODE STREQUAL "checked")
    idf_build_set_property(COMPILE_DEFINITIONS "SHRINCS_FW_CHECKED=1" APPEND)
elseif(SHRINCS_FW_MODE STREQUAL "tearing")
    idf_build_set_property(COMPILE_DEFINITIONS "SHRINCS_FW_TEARING=1" APPEND)
elseif(SHRINCS_FW_MODE STREQUAL "tearing_wrong_order")
    idf_build_set_property(COMPILE_DEFINITIONS "SHRINCS_FW_TEARING=1" APPEND)
    idf_build_set_property(COMPILE_DEFINITIONS "SHRINCS_FW_WRONG_ORDER=1" APPEND)
elseif(SHRINCS_FW_MODE STREQUAL "tearing_no_hwm")
    idf_build_set_property(COMPILE_DEFINITIONS "SHRINCS_FW_TEARING=1" APPEND)
    idf_build_set_property(COMPILE_DEFINITIONS "SHRINCS_FW_NO_HWM=1" APPEND)
else()
    message(FATAL_ERROR "SHRINCS_FW_MODE must be measure, checked, progress, midcache, speculative, tearing, tearing_wrong_order or tearing_no_hwm")
endif()
project(shrincs_fw)
