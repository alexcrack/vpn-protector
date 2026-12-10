// vpn-protector-tray: tray icon and settings window for vpn-protectord
// (docs/PLAN.md §9).
#include <QApplication>
#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusMessage>
#include <QLoggingCategory>
#include <QQmlApplicationEngine>
#include <QQmlExtensionPlugin>
#include <QQuickStyle>
#include <QQuickWindow>

#include "backend.h"
#include "iconrenderer.h"
#include "themeiconprovider.h"

Q_IMPORT_QML_PLUGIN(VpnProtectorPlugin)

using namespace Qt::StringLiterals;

static const auto TrayService = u"org.local.VpnProtector.Tray"_s;
static const auto TrayPath = u"/org/local/VpnProtector/Tray"_s;

// Activator lets a second start raise the running instance's window.
class Activator : public QObject
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.local.VpnProtector.Tray")
public:
    using QObject::QObject;
    Q_SCRIPTABLE void Activate() { emit activated(); }
signals:
    void activated();
};

int main(int argc, char *argv[])
{
    // App icons come from other packages' SVGs; Qt SVG warns about some of
    // them (e.g. nested masks over its buffer limit) and still draws them.
    QLoggingCategory::setFilterRules(u"qt.svg.draw.warning=false"_s);
    QApplication app(argc, argv);
    app.setApplicationName(u"vpn-protector-tray"_s);
    app.setApplicationDisplayName(u"VPN Protector"_s);
    app.setDesktopFileName(u"vpn-protector-tray"_s);
    app.setWindowIcon(IconRenderer::appIcon());
    app.setQuitOnLastWindowClosed(false);

    // Single instance: the session-bus name is the lock.
    QDBusConnection session = QDBusConnection::sessionBus();
    if (session.isConnected() && !session.registerService(TrayService)) {
        session.call(QDBusMessage::createMethodCall(TrayService, TrayPath, TrayService, u"Activate"_s));
        return 0;
    }
    Activator activator;
    session.registerObject(TrayPath, &activator, QDBusConnection::ExportScriptableSlots);

    Backend backend{Backend::Options{}};
    Backend::setInstance(&backend);
    QObject::connect(&activator, &Activator::activated, &backend, [&backend] { emit backend.showWindow(QString()); });

    QQuickStyle::setStyle(u"Basic"_s);
    QQmlApplicationEngine engine;
    engine.addImageProvider(u"icon"_s, new ThemeIconProvider);
    QObject::connect(&engine, &QQmlApplicationEngine::objectCreationFailed, &app, [] { QCoreApplication::exit(1); },
                     Qt::QueuedConnection);
    engine.loadFromModule("VpnProtector", "Main");
    // Started by the user (not by autostart): show the window.
    if (!app.arguments().contains(u"--hidden"_s))
        emit backend.showWindow(QString());
    return app.exec();
}

#include "main.moc"
