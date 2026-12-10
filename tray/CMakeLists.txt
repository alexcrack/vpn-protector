cmake_minimum_required(VERSION 3.21)

project(vpn-protector-tray
    VERSION 0.8.0
    DESCRIPTION "Tray app for vpn-protectord"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Qt6 6.8 REQUIRED COMPONENTS Core Gui Widgets DBus Svg Qml Quick QuickControls2 Test)
qt_standard_project_setup(REQUIRES 6.8)

# Shown in the About page; packaging passes the package version
# (e.g. 0.8.0~git20261210.abc1234).
set(VPN_PROTECTOR_VERSION "${PROJECT_VERSION}" CACHE STRING "Version shown by the tray app")
option(VPN_PROTECTOR_BUILD_TESTS "Build the tests and the screenshot tool" ON)

enable_testing()

add_subdirectory(VpnProtector)
add_subdirectory(app)
if(VPN_PROTECTOR_BUILD_TESTS)
    add_subdirectory(tests)
endif()
