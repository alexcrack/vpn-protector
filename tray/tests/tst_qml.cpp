// Loads the window with no daemon on a private (empty) bus and visits every
// page and dialog: any QML error or warning fails the test.
#include <QApplication>
#include <QDBusConnection>
#include <QQmlApplicationEngine>
#include <QQmlExtensionPlugin>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QTemporaryDir>
#include <QTest>

#include "backend.h"
#include "themeiconprovider.h"

Q_IMPORT_QML_PLUGIN(VpnProtectorPlugin)

using namespace Qt::StringLiterals;

static QStringList g_warnings;
static QtMessageHandler g_prev;

static void handler(QtMsgType type, const QMessageLogContext &ctx, const QString &msg)
{
    if (type != QtDebugMsg && type != QtInfoMsg
        && (msg.contains(u".qml"_s) || msg.contains(u"QML"_s) || msg.contains(u"qrc:"_s)))
        g_warnings << msg;
    g_prev(type, ctx, msg);
}

class TestQml : public QObject
{
    Q_OBJECT
private slots:
    void loadsAllPages()
    {
        g_prev = qInstallMessageHandler(handler);
        QTemporaryDir dir;
        Backend::Options o;
        // Not connected: the daemon is "not running", notifications are dropped.
        o.system = QDBusConnection(u"none"_s);
        o.session = QDBusConnection(u"none"_s);
        o.tray = false;
        o.settingsFile = dir.filePath(u"tray.conf"_s);
        o.autostartDir = dir.filePath(u"autostart"_s);
        o.dataDirs = {dir.path()};
        Backend backend(o);
        Backend::setInstance(&backend);

        QQuickStyle::setStyle(u"Basic"_s);
        QQmlApplicationEngine engine;
        engine.addImageProvider(u"icon"_s, new ThemeIconProvider);
        engine.loadFromModule("VpnProtector", "Main");
        QCOMPARE(engine.rootObjects().size(), 1);
        auto *win = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
        QVERIFY(win);
        emit backend.showWindow(u"status"_s);
        QVERIFY(win->isVisible());
        for (const char *page : {"rules", "apps", "settings", "log", "about", "status"}) {
            emit backend.showWindow(QString::fromLatin1(page));
            QTest::qWait(50);
        }
        emit backend.addDomainRequested();
        QTest::qWait(50);
        QMetaObject::invokeMethod(win, "close");
        QVERIFY(!win->isVisible()); // closing hides
        qInstallMessageHandler(g_prev);
        QVERIFY2(g_warnings.isEmpty(), qPrintable(g_warnings.join(u'\n')));
    }
};

QTEST_MAIN(TestQml)
#include "tst_qml.moc"
