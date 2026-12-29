cmake_minimum_required(VERSION 3.18.1)
project("qyprobe")

add_library(qyprobe SHARED qy_probe.cpp)
target_link_options(qyprobe PRIVATE "-Wl,-z,max-page-size=16384")
target_link_libraries(qyprobe log)
