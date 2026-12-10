qt_add_executable(vpn-protector-tray
    main.cpp
)

target_link_libraries(vpn-protector-tray
    PRIVATE
        vpntray
        vpntrayplugin
        Qt6::Widgets
        Qt6::QuickControls2
)

install(TARGETS vpn-protector-tray RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES ../vpn-protector-tray.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
install(FILES ../icons/vpn-protector.svg DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps)
# Starts the tray hidden at login; the Settings toggle overrides it per user.
install(FILES ../autostart/vpn-protector-tray.desktop DESTINATION ${CMAKE_INSTALL_FULL_SYSCONFDIR}/xdg/autostart)
