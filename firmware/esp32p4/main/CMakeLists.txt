# The SHRINCS sources come from the repository's src/, unchanged.
get_filename_component(R "${COMPONENT_DIR}/../../.." ABSOLUTE)
idf_component_register(SRCS "main.c" "measure.c" "tearing.c" "checked.c" "progress.c" "midcache.c" "speculative.c" "sha_hw.c" "${R}/src/shrincs.c" "${R}/src/sha256.c"
                       INCLUDE_DIRS "." "${R}/src"
                       LDFRAGMENTS "linker.lf"
                       REQUIRES mbedtls esp_hal_security esp_driver_i2c nvs_flash esp_timer esp_hw_support esp_system
                                heap freertos)
# Reproducible build: src/ lies outside the project folder, so map its absolute path to a fixed name as ESP-IDF does
# for the project and build folders.
target_compile_options(${COMPONENT_LIB} PRIVATE "-fdebug-prefix-map=${R}=/shrincs-c" "-fmacro-prefix-map=${R}=/shrincs-c")
# The hash code runs from internal RAM (linker.lf) and is built with -O3, whatever the project's optimisation: it is
# where signing spends its time. The flag comes after the project's -Og/-O2 and wins.
set_source_files_properties("sha_hw.c" "${R}/src/sha256.c" "${R}/src/shrincs.c" PROPERTIES COMPILE_OPTIONS "-O3")
