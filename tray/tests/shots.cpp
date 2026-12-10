// Development tool, not a test: renders every page to PNG files, talking to
// whatever answers org.local.VpnProtector on the session bus (a fake
// daemon). Usage: tray-shots <dir> [dark]
#include <QApplication>
#include <QPalette>
#include <QDBusConnection>
#include <QQmlApplicationEngine>
#include <QQmlExtensionPlugin>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QStyleHints>
#include <QTemporaryDir>
#include <QTest>

#include "backend.h"
#include "themeiconprovider.h"

Q_IMPORT_QML_PLUGIN(VpnProtectorPlugin)

using namespace Qt::StringLiterals;

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    const QString out = app.arguments().value(1, u"."_s);
    const bool dark = app.arguments().contains(u"dark"_s);
    app.styleHints()->setColorScheme(dark ? Qt::ColorScheme::Dark : Qt::ColorScheme::Light);
    if (dark) { // the offscreen platform ignores the scheme: a dark palette
        QPalette p;
        p.setColor(QPalette::Window, QColor(0x20, 0x22, 0x26));
        p.setColor(QPalette::WindowText, Qt::white);
        QGuiApplication::setPalette(p);
    }
    QTemporaryDir dir;
    Backend::Options o;
    o.system = QDBusConnection::sessionBus();
    o.session = QDBusConnection(u"none"_s);
    o.tray = false;
    o.settingsFile = dir.filePath(u"tray.conf"_s);
    o.autostartDir = dir.filePath(u"autostart"_s);
    Backend backend(o);
    Backend::setInstance(&backend);
    QQuickStyle::setStyle(u"Basic"_s);
    QQmlApplicationEngine engine;
    engine.addImageProvider(u"icon"_s, new ThemeIconProvider);
    engine.loadFromModule("VpnProtector", "Main");
    auto *win = qobject_cast<QQuickWindow *>(engine.rootObjects().value(0));
    if (!win)
        return 1;
    QTest::qWait(500);
    const QString suffix = dark ? u"-dark"_s : QString();
    for (const char *page : {"status", "rules", "apps", "settings", "log", "about"}) {
        emit backend.showWindow(QString::fromLatin1(page));
        QTest::qWait(400);
        win->grabWindow().save(out + u'/' + QString::fromLatin1(page) + suffix + u".png"_s);
    }
    if (app.arguments().contains(u"frames"_s)) { // the Status page's animation
        emit backend.showWindow(u"status"_s);
        for (int i = 0; i < 20; ++i) {
            QTest::qWait(120);
            win->grabWindow().copy(234, 87, 140, 125).save(out + u"/frame%1.png"_s.arg(i, 2, 10, QChar(u'0')));
        }
    }
    emit backend.addDomainRequested();
    QTest::qWait(300);
    win->grabWindow().save(out + u"/add-domain"_s + suffix + u".png"_s);
    return 0;
}
