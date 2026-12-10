qt_add_executable(tst_policy tst_policy.cpp)
target_link_libraries(tst_policy
    PRIVATE
        vpntray
        Qt6::Test
)
add_test(NAME tst_policy COMMAND tst_policy)

qt_add_executable(tst_models tst_models.cpp)
target_link_libraries(tst_models
    PRIVATE
        vpntray
        Qt6::Test
)
add_test(NAME tst_models COMMAND tst_models)

# Loads every page with a fake (absent) daemon: catches QML errors.
qt_add_executable(tst_qml tst_qml.cpp)
target_link_libraries(tst_qml
    PRIVATE
        vpntray
        vpntrayplugin
        Qt6::Test
        Qt6::QuickControls2
)
add_test(NAME tst_qml COMMAND tst_qml)
set_tests_properties(tst_policy tst_models tst_qml PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software"
)

# Development tool (not run by ctest): screenshots of every page.
qt_add_executable(tray-shots shots.cpp)
target_link_libraries(tray-shots
    PRIVATE
        vpntray
        vpntrayplugin
        Qt6::Test
        Qt6::QuickControls2
)
