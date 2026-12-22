cmake_minimum_required(VERSION 3.20)
project(KetKhoaNative LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Su dung truc tiep Windows CNG (bcrypt.lib) - Khong can thu vien ngoai, file .exe sieu nhe (~1.5 MB)
add_executable(KetKhoaNative WIN32 src/main.cpp)
target_link_libraries(KetKhoaNative PRIVATE bcrypt crypt32 comctl32)
target_compile_definitions(KetKhoaNative PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN)
