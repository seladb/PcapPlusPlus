cmake_minimum_required(VERSION 3.16)
project(PackageSmokeTest LANGUAGES CXX)

find_package(PcapPlusPlus CONFIG REQUIRED)

add_executable(PackageSmokeTest main.cpp)
target_link_libraries(PackageSmokeTest PRIVATE PcapPlusPlus::Packet++ PcapPlusPlus::Pcap++)
