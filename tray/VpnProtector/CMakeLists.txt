qt_add_library(vpntray STATIC)

set_source_files_properties(Theme.qml StatusInfo.qml PROPERTIES
    QT_QML_SINGLETON_TYPE TRUE
)

qt_add_qml_module(vpntray
    URI VpnProtector
    SOURCES
        appsmodel.cpp appsmodel.h
        backend.cpp backend.h
        daemon.cpp daemon.h
        desktopentries.cpp desktopentries.h
        iconrenderer.cpp iconrenderer.h
        logmodel.cpp logmodel.h
        notifier.cpp notifier.h
        policy.cpp policy.h
        rulesmodel.cpp rulesmodel.h
        themeiconprovider.cpp themeiconprovider.h
        trayicon.cpp trayicon.h
        traysettings.cpp traysettings.h
    QML_FILES
        Main.qml
        Theme.qml
        StatusInfo.qml
        Card.qml
        AppButton.qml
        Toggle.qml
        Segmented.qml
        Pill.qml
        Field.qml
        NavItem.qml
        ShieldIcon.qml
        ShapeIcon.qml
        StatusBadge.qml
        GlowCard.qml
        AboutPage.qml
        Banner.qml
        StatusPage.qml
        RulesPage.qml
        AppsPage.qml
        SettingsPage.qml
        LogPage.qml
        RuleDialog.qml
        AddDomainDialog.qml
        ImportDialog.qml
        AppDialog.qml
)

target_compile_definitions(vpntray
    PRIVATE
        VPN_PROTECTOR_TRAY_VERSION="${VPN_PROTECTOR_VERSION}"
)

target_include_directories(vpntray
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}
)

target_link_libraries(vpntray
    PUBLIC
        Qt6::Core
        Qt6::Gui
        Qt6::Widgets
        Qt6::DBus
        Qt6::Svg
        Qt6::Qml
        Qt6::Quick
)
