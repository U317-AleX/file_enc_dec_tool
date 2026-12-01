cmake_minimum_required(VERSION 3.21)
project(FileEncDec VERSION 1.0.0 LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "FileEncDec 仅支持 Windows（依赖 CNG）")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Qt6 6.5 REQUIRED COMPONENTS Core Gui Widgets Test)
qt_standard_project_setup()

set(FENC_WIN_DEFS UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00 NTDDI_VERSION=0x0A000006)

# ---- 核心库：密码、格式、文件读写、引擎（不依赖 Qt） ----
add_library(fenc_core STATIC
    src/core/Errors.cpp
    src/core/Cng.cpp
    src/core/Der.cpp
    src/core/Format.cpp
    src/core/FileIo.cpp
    src/core/KeyStore.cpp
    src/core/Engine.cpp
)
target_include_directories(fenc_core PUBLIC src)
target_compile_definitions(fenc_core PUBLIC ${FENC_WIN_DEFS})
target_compile_options(fenc_core PRIVATE -Wall -Wextra)
target_link_libraries(fenc_core PUBLIC bcrypt ncrypt advapi32)

# ---- 界面库：主窗口、后台任务、设置 ----
add_library(fenc_ui STATIC
    src/app/MainWindow.cpp
    src/app/MainWindow.h
    src/app/TaskRunner.cpp
    src/app/TaskRunner.h
    src/app/KeyRegistry.cpp
    src/app/KeyRegistry.h
    src/app/UiText.cpp
    src/app/UiText.h
)
target_include_directories(fenc_ui PUBLIC src)
target_compile_options(fenc_ui PRIVATE -Wall -Wextra)
target_link_libraries(fenc_ui PUBLIC fenc_core Qt6::Core Qt6::Gui Qt6::Widgets)

qt_add_executable(FileEncDec WIN32 src/app/main.cpp)
target_link_libraries(FileEncDec PRIVATE fenc_ui)

# ---- 工具：性能测量、界面截图（不随发布目录交付） ----
add_executable(fenc_bench tools/bench.cpp)
target_link_libraries(fenc_bench PRIVATE fenc_core psapi)
target_link_options(fenc_bench PRIVATE -municode)

qt_add_executable(fenc_shots tools/shots.cpp)
target_link_libraries(fenc_shots PRIVATE fenc_ui Qt6::Test)

# ---- 测试 ----
enable_testing()
add_subdirectory(tests)
