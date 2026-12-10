cmake_minimum_required(VERSION 3.21)

project(vpn-protector-tray
    VERSION 0.7.0
    DESCRIPTION "Tray app for vpn-protectord"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Qt6 6.8 REQUIRED COMPONENTS Core Gui Widgets DBus Svg Qml Quick QuickControls2 Test)
qt_standard_project_setup(REQUIRES 6.8)

enable_testing()

add_subdirectory(VpnProtector)
add_subdirectory(app)
add_subdirectory(tests)
