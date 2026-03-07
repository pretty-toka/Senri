cmake_minimum_required(VERSION 3.20)
project(senri LANGUAGES C CXX)
include(FetchContent)
include(GNUInstallDirs)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
option(SENRI_ENABLE_CAPSTONE "Enable Capstone disassembler integration" ON)

add_executable(senri
    src/main.cpp
    src/repl.cpp
    src/repl_terminal.cpp
    src/repl_commands.cpp
    src/repl_commands_session.cpp
    src/repl_commands_execution.cpp
    src/repl_commands_breakpoints.cpp
    src/repl_commands_delta.cpp
    src/repl_commands_frames.cpp
    src/repl_commands_inspect.cpp
    src/repl_tui.cpp
    src/repl_tui_stack.cpp
    src/repl_helpers.cpp
    src/ptrace_session_utils.cpp
    src/ptrace_session_core.cpp
    src/ptrace_session_lifecycle.cpp
    src/ptrace_session_execution.cpp
    src/ptrace_session_breakpoints.cpp
    src/ptrace_session_delta.cpp
    src/ptrace_session_expression.cpp
    src/ptrace_session_inspect.cpp
    src/ptrace_session_registers.cpp
    src/ptrace_session_stack.cpp
    src/ptrace_session_threads.cpp
    src/ptrace_session_memory_tools.cpp
)

target_include_directories(senri PRIVATE include)
install(TARGETS senri RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_compile_definitions(senri PRIVATE SENRI_LINUX=1)
endif()

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(senri PRIVATE -Wall -Wextra -Werror)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND SENRI_ENABLE_CAPSTONE)
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(CAPSTONE QUIET IMPORTED_TARGET capstone)
    endif()

    if(CAPSTONE_FOUND)
        target_link_libraries(senri PRIVATE PkgConfig::CAPSTONE)
        target_compile_definitions(senri PRIVATE SENRI_HAVE_CAPSTONE=1)
    else()
        set(CAPSTONE_BUILD_SHARED OFF CACHE BOOL "" FORCE)
        set(CAPSTONE_BUILD_STATIC ON CACHE BOOL "" FORCE)
        set(CAPSTONE_BUILD_TESTS OFF CACHE BOOL "" FORCE)
        set(CAPSTONE_BUILD_CSTOOL OFF CACHE BOOL "" FORCE)
        set(CAPSTONE_BUILD_DIET NO CACHE BOOL "" FORCE)

        FetchContent_Declare(
            capstone_src
            GIT_REPOSITORY https://github.com/capstone-engine/capstone.git
            GIT_TAG 5.0.3
        )
        FetchContent_MakeAvailable(capstone_src)

        if(TARGET capstone)
            target_link_libraries(senri PRIVATE capstone)
            target_compile_definitions(senri PRIVATE SENRI_HAVE_CAPSTONE=1)
        elseif(TARGET capstone-static)
            target_link_libraries(senri PRIVATE capstone-static)
            target_compile_definitions(senri PRIVATE SENRI_HAVE_CAPSTONE=1)
        else()
            message(WARNING "Capstone target was not created; disassembly will be disabled.")
        endif()
    endif()
endif()
