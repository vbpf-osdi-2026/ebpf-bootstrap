cmake_minimum_required(VERSION 3.16)
project(ebpf-bootstrap C CXX)

# --- Configuration variables ---
set(CMAKE_C_STANDARD 23)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -g -Wall")
set(CMAKE_CXX_FLAGS "${CMAKE_C_FLAGS} -g -Wall")

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# --- Find system dependencies ---
find_package(PkgConfig REQUIRED)
# Find clang
find_program(CLANG_EXECUTABLE clang REQUIRED)

# --- Fetch CLI11 for command-line parsing ---
include(FetchContent)

FetchContent_Declare(
    cli11
    GIT_REPOSITORY https://github.com/CLIUtils/CLI11.git
    GIT_TAG        v2.4.1
    GIT_SHALLOW    TRUE
)

FetchContent_MakeAvailable(cli11)

# --- Build libbpf from source ---
set(LIBBPF_SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/bpftool/libbpf)
set(LIBBPF_BUILD_DIR ${CMAKE_CURRENT_BINARY_DIR}/libbpf)
set(LIBBPF_STATIC_LIB ${LIBBPF_BUILD_DIR}/libbpf.a)
set(LIBBPF_INCLUDE_DIR ${LIBBPF_BUILD_DIR}/usr/include)

# Build the libbpf static library
add_custom_command(
    OUTPUT ${LIBBPF_STATIC_LIB}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${LIBBPF_BUILD_DIR}
    COMMAND make -C ${LIBBPF_SRC_DIR}/src BUILD_STATIC_ONLY=1 OBJDIR=${LIBBPF_BUILD_DIR}/ DESTDIR=${LIBBPF_BUILD_DIR}/ install
    WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
    COMMENT "Building libbpf from source"
    VERBATIM
)
add_custom_target(build_libbpf DEPENDS ${LIBBPF_STATIC_LIB})

# Create an imported library target
add_library(libbpf_static STATIC IMPORTED)
set_target_properties(libbpf_static PROPERTIES IMPORTED_LOCATION ${LIBBPF_STATIC_LIB})
add_dependencies(libbpf_static build_libbpf)


# Build a custom bpftool (depends on libbpf)
set(BPFTOOL_SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/bpftool)
set(BPFTOOL_EXECUTABLE ${CMAKE_CURRENT_BINARY_DIR}/bpftool/bpftool)

# Create the bpftool build target
add_custom_command(
    OUTPUT ${BPFTOOL_EXECUTABLE}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_CURRENT_BINARY_DIR}/bpftool
    COMMAND make -C ${BPFTOOL_SRC_DIR}/src OUTPUT=${CMAKE_CURRENT_BINARY_DIR}/bpftool/
    DEPENDS build_libbpf
    WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
    COMMENT "Building custom bpftool"
    VERBATIM
)
add_custom_target(build_bpftool DEPENDS ${BPFTOOL_EXECUTABLE})

message(STATUS "Building libbpf from: ${LIBBPF_SRC_DIR}")
message(STATUS "Building bpftool from: ${BPFTOOL_SRC_DIR}")
message(STATUS "Custom bpftool: ${BPFTOOL_EXECUTABLE}")

# --- Generate vmlinux.h once globally ---
set(VMLINUX_H_FILE ${CMAKE_BINARY_DIR}/vmlinux.h)
add_custom_command(
    OUTPUT ${VMLINUX_H_FILE}
    COMMAND ${BPFTOOL_EXECUTABLE} btf dump file /sys/kernel/btf/vmlinux format c > ${VMLINUX_H_FILE}
    DEPENDS build_bpftool
    COMMENT "Generating vmlinux.h using custom bpftool"
    VERBATIM
)
add_custom_target(generate_vmlinux_h DEPENDS ${VMLINUX_H_FILE})

# --- Define a function for building eBPF applications ---
function(add_ebpf_application app_name)
    set(BPF_SOURCE ${CMAKE_CURRENT_SOURCE_DIR}/${app_name}.bpf.c)
    set(USER_SOURCE ${CMAKE_CURRENT_SOURCE_DIR}/${app_name}.cpp)
    set(BPF_OBJECT ${CMAKE_CURRENT_BINARY_DIR}/${app_name}.bpf.o)
    set(SKEL_HEADER ${CMAKE_CURRENT_BINARY_DIR}/${app_name}.skel.h)

    # Target architecture
    execute_process(COMMAND uname -m OUTPUT_VARIABLE ARCH_RAW)
    string(STRIP ${ARCH_RAW} ARCH_RAW)
    if(ARCH_RAW STREQUAL "x86_64")
        set(ARCH "x86")
    elseif(ARCH_RAW MATCHES "arm.*")
        set(ARCH "arm")
    elseif(ARCH_RAW STREQUAL "aarch64")
        set(ARCH "arm64")
    else()
        set(ARCH ${ARCH_RAW})
    endif()

    # 1. Compile BPF C code -> .bpf.o
    add_custom_command(
        OUTPUT ${BPF_OBJECT}
        COMMAND ${CLANG_EXECUTABLE} -g -O2 -target bpf -D__TARGET_ARCH_${ARCH}
                -I${LIBBPF_INCLUDE_DIR} -I${CMAKE_BINARY_DIR}
                -c ${BPF_SOURCE} -o ${BPF_OBJECT}
        DEPENDS ${BPF_SOURCE} generate_vmlinux_h build_libbpf
        COMMENT "BPF    ${app_name}.bpf.o"
    )

    # 2. Generate the skeleton header -> .skel.h
    add_custom_command(
        OUTPUT ${SKEL_HEADER}
        COMMAND ${BPFTOOL_EXECUTABLE} gen skeleton ${BPF_OBJECT} > ${SKEL_HEADER}
        DEPENDS ${BPF_OBJECT} build_bpftool
        COMMENT "GEN    ${app_name}.skel.h"
    )

    # 3. Create a custom target to drive generation
    add_custom_target(${app_name}_bpf_target DEPENDS ${SKEL_HEADER})

    # 4. Add the final executable
    add_executable(${app_name} ${USER_SOURCE})
    add_dependencies(${app_name} ${app_name}_bpf_target)

    # Include the generated skeleton header, vmlinux.h, and libbpf headers
    target_include_directories(${app_name} PRIVATE
        ${CMAKE_CURRENT_BINARY_DIR} # For .skel.h and vmlinux.h
        ${LIBBPF_INCLUDE_DIR}       # For libbpf headers
    )

    # Link the custom-built libbpf, elf, and z
    target_link_libraries(${app_name} PRIVATE libbpf_static elf z)
endfunction()

function(add_ebpf_dual_struct_ops_application app_name bpf_a_source bpf_b_source user_source)
    get_filename_component(BPF_A_BASENAME "${bpf_a_source}" NAME)
    get_filename_component(BPF_B_BASENAME "${bpf_b_source}" NAME)
    string(REPLACE ".bpf.c" "" BPF_A_STEM "${BPF_A_BASENAME}")
    string(REPLACE ".bpf.c" "" BPF_B_STEM "${BPF_B_BASENAME}")

    set(BPF_A_SOURCE ${CMAKE_CURRENT_SOURCE_DIR}/${bpf_a_source})
    set(BPF_B_SOURCE ${CMAKE_CURRENT_SOURCE_DIR}/${bpf_b_source})
    set(USER_SOURCE ${CMAKE_CURRENT_SOURCE_DIR}/${user_source})
    set(BPF_A_OBJECT ${CMAKE_CURRENT_BINARY_DIR}/${BPF_A_STEM}.bpf.o)
    set(BPF_B_OBJECT ${CMAKE_CURRENT_BINARY_DIR}/${BPF_B_STEM}.bpf.o)
    set(SKEL_A_HEADER ${CMAKE_CURRENT_BINARY_DIR}/${BPF_A_STEM}.skel.h)
    set(SKEL_B_HEADER ${CMAKE_CURRENT_BINARY_DIR}/${BPF_B_STEM}.skel.h)

    # Target architecture
    execute_process(COMMAND uname -m OUTPUT_VARIABLE ARCH_RAW)
    string(STRIP ${ARCH_RAW} ARCH_RAW)
    if(ARCH_RAW STREQUAL "x86_64")
        set(ARCH "x86")
    elseif(ARCH_RAW MATCHES "arm.*")
        set(ARCH "arm")
    elseif(ARCH_RAW STREQUAL "aarch64")
        set(ARCH "arm64")
    else()
        set(ARCH ${ARCH_RAW})
    endif()

    # 1. Compile BPF C code for both files -> .bpf.o
    add_custom_command(
        OUTPUT ${BPF_A_OBJECT}
        COMMAND ${CLANG_EXECUTABLE} -g -O2 -target bpf -D__TARGET_ARCH_${ARCH}
                -I${LIBBPF_INCLUDE_DIR} -I${CMAKE_BINARY_DIR}
                -c ${BPF_A_SOURCE} -o ${BPF_A_OBJECT}
        DEPENDS ${BPF_A_SOURCE} generate_vmlinux_h build_libbpf
        COMMENT "BPF    ${BPF_A_BASENAME}"
    )
    add_custom_command(
        OUTPUT ${BPF_B_OBJECT}
        COMMAND ${CLANG_EXECUTABLE} -g -O2 -target bpf -D__TARGET_ARCH_${ARCH}
                -I${LIBBPF_INCLUDE_DIR} -I${CMAKE_BINARY_DIR}
                -c ${BPF_B_SOURCE} -o ${BPF_B_OBJECT}
        DEPENDS ${BPF_B_SOURCE} generate_vmlinux_h build_libbpf
        COMMENT "BPF    ${BPF_B_BASENAME}"
    )

    # 2. Generate skeleton headers -> .skel.h
    add_custom_command(
        OUTPUT ${SKEL_A_HEADER}
        COMMAND ${BPFTOOL_EXECUTABLE} gen skeleton ${BPF_A_OBJECT} > ${SKEL_A_HEADER}
        DEPENDS ${BPF_A_OBJECT} build_bpftool
        COMMENT "GEN    ${BPF_A_STEM}.skel.h"
    )
    add_custom_command(
        OUTPUT ${SKEL_B_HEADER}
        COMMAND ${BPFTOOL_EXECUTABLE} gen skeleton ${BPF_B_OBJECT} > ${SKEL_B_HEADER}
        DEPENDS ${BPF_B_OBJECT} build_bpftool
        COMMENT "GEN    ${BPF_B_STEM}.skel.h"
    )

    # 3. Create custom targets to drive skeleton generation
    add_custom_target(${app_name}_a_bpf_target DEPENDS ${SKEL_A_HEADER})
    add_custom_target(${app_name}_b_bpf_target DEPENDS ${SKEL_B_HEADER})

    # 4. Add the final executable
    add_executable(${app_name} ${USER_SOURCE})
    add_dependencies(${app_name}
        ${app_name}_a_bpf_target
        ${app_name}_b_bpf_target
    )

    # 5. Include the generated skeleton headers, vmlinux.h, and libbpf headers
    target_include_directories(${app_name} PRIVATE
        ${CMAKE_CURRENT_BINARY_DIR} # For .skel.h and vmlinux.h
        ${LIBBPF_INCLUDE_DIR}       # For libbpf headers
    )

    # 6. Link the custom-built libbpf, elf, and z
    target_link_libraries(${app_name} PRIVATE libbpf_static elf z)
endfunction()

# --- Call the function for each application ---
set(APPS
    bootstrap
    uprobe
    kprobe
    fentry
    # usdt
    sockfilter
    tcx
    tc
    ksyscall
    # task_iter
    # lsm
    raw_tracepoint
    getpid_raw
    perf_tracepoint
    block_trace
)

foreach(app IN LISTS APPS)
    add_ebpf_application(${app})
endforeach()

add_ebpf_dual_struct_ops_application(
    struct_ops_conflict
    "struct_ops_conflict_a.bpf.c"
    "struct_ops_conflict_b.bpf.c"
    "struct_ops_conflict.cpp"
)

# Link CLI11 to kprobe for command-line argument support
target_link_libraries(kprobe PRIVATE CLI11::CLI11)


# --- others ---
add_executable(unshare unshare.cpp)
