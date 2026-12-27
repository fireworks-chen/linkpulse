cmake_minimum_required(VERSION 3.22.1)
project(linkpulse_android_jni LANGUAGES C CXX)

# Resolve the repository root from apps/android/app/src/main/cpp (6 levels up)
# and validate the frozen Wave 3 C-ABI header crates/linkpulse-ffi/include/linkpulse_ffi.h.
get_filename_component(LINKPULSE_REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../.." ABSOLUTE)
set(LINKPULSE_FFI_INCLUDE_DIR "${LINKPULSE_REPO_ROOT}/crates/linkpulse-ffi/include")
set(LINKPULSE_FFI_HEADER "${LINKPULSE_FFI_INCLUDE_DIR}/linkpulse_ffi.h")

if(NOT EXISTS "${LINKPULSE_FFI_HEADER}")
    message(FATAL_ERROR "Missing frozen FFI header: ${LINKPULSE_FFI_HEADER}")
endif()

# Locate prebuilt Rust linkpulse_ffi library produced for each Android ABI
# (e.g. via `apps/android/scripts/build_rust_android.sh`).
set(LINKPULSE_FFI_LIB_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../jniLibs/${ANDROID_ABI}")
set(LINKPULSE_FFI_SHARED_LIB "${LINKPULSE_FFI_LIB_DIR}/liblinkpulse_ffi.so")
set(LINKPULSE_FFI_STATIC_LIB "${LINKPULSE_FFI_LIB_DIR}/liblinkpulse_ffi.a")

if(EXISTS "${LINKPULSE_FFI_SHARED_LIB}")
    add_library(linkpulse_ffi SHARED IMPORTED)
    set_target_properties(linkpulse_ffi PROPERTIES
        IMPORTED_LOCATION "${LINKPULSE_FFI_SHARED_LIB}"
        INTERFACE_INCLUDE_DIRECTORIES "${LINKPULSE_FFI_INCLUDE_DIR}"
    )
elseif(EXISTS "${LINKPULSE_FFI_STATIC_LIB}")
    add_library(linkpulse_ffi STATIC IMPORTED)
    set_target_properties(linkpulse_ffi PROPERTIES
        IMPORTED_LOCATION "${LINKPULSE_FFI_STATIC_LIB}"
        INTERFACE_INCLUDE_DIRECTORIES "${LINKPULSE_FFI_INCLUDE_DIR}"
    )
else()
    message(FATAL_ERROR
        "Prebuilt liblinkpulse_ffi.{so,a} not found in ${LINKPULSE_FFI_LIB_DIR}. "
        "Build crates/linkpulse-ffi for ${ANDROID_ABI} first (see apps/android/README.md)."
    )
endif()

# Google Oboe (Apache-2.0) low-latency native audio output via Gradle Prefab
find_package(oboe REQUIRED CONFIG)
find_library(ANDROID_LOG_LIB log)

add_library(linkpulse_jni SHARED
    linkpulse_jni.c
    oboe_audio_engine.cpp
)

target_include_directories(linkpulse_jni PRIVATE
    "${LINKPULSE_FFI_INCLUDE_DIR}"
)

target_compile_options(linkpulse_jni PRIVATE
    $<$<COMPILE_LANGUAGE:C>:-std=c11 -Wall -Wextra -Werror>
    $<$<COMPILE_LANGUAGE:CXX>:-std=c++17 -Wall -Wextra>
)

target_link_libraries(linkpulse_jni PRIVATE
    linkpulse_ffi
    oboe::oboe
    ${ANDROID_LOG_LIB}
)
