#include <QAbstractItemModelTester>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTest>

#include "appsmodel.h"
#include "desktopentries.h"
#include "logmodel.h"
#include "rulesmodel.h"
#include "traysettings.h"

using namespace Qt::StringLiterals;

static QVariantMap rule(const QString &type, const QString &value, const QString &action, bool enabled = true)
{
    return {{u"type"_s, type}, {u"value"_s, value}, {u"action"_s, action}, {u"enabled"_s, enabled}};
}

static void write(const QString &path, const QByteArray &text)
{
    QDir().mkpath(QFileInfo(path).path());
    QFile f(path);
    QVERIFY(f.open(QIODevice::WriteOnly));
    f.write(text);
}

class TestModels : public QObject
{
    Q_OBJECT
private slots:
    void rulesFilter()
    {
        RulesModel m;
        const QVariantMap cfg{{u"rules"_s, QVariantList{rule(u"domain"_s, u"vk.com"_s, u"direct"_s),
                                                        rule(u"country"_s, u"RU"_s, u"direct"_s),
                                                        rule(u"app"_s, u"firefox"_s, u"vpn"_s)}}};
        const QVariantMap st{{u"geoip"_s, QVariantMap{{u"countries"_s, QVariantList{QVariantMap{
                                  {u"code"_s, u"RU"_s}, {u"v4_prefixes"_s, 12000}, {u"v6_prefixes"_s, 900}}}}}}};
        m.reset(cfg, st);
        QCOMPARE(m.rowCount(), 3);
        m.setFilterType(u"country"_s);
        QCOMPARE(m.rowCount(), 1);
        QVERIFY(m.data(m.index(0), RulesModel::NoteRole).toString().contains(u"IPv4"_s));
        m.setFilterType({});
        m.setFilterText(u"FIRE"_s);
        QCOMPARE(m.rowCount(), 1);
        QCOMPARE(m.data(m.index(0), RulesModel::ValueRole).toString(), u"firefox"_s);
        m.setFilterText(u"vpn"_s); // matches the action
        QCOMPARE(m.rowCount(), 1);
        QCOMPARE(m.totalCount(), 3);
    }

    void rulesImport()
    {
        QString err;
        QVERIFY(RulesModel::parseImport(u"nope"_s, &err).isEmpty());
        QVERIFY(!err.isEmpty());
        err.clear();
        QVERIFY(RulesModel::parseImport(uR"([{"type":"domain"}])"_s, &err).isEmpty());
        QVERIFY(!err.isEmpty());

        const QVariantList current{rule(u"domain"_s, u"vk.com"_s, u"direct"_s), rule(u"app"_s, u"curl"_s, u"vpn"_s)};
        const QString file = RulesModel::exportJson(
            {rule(u"domain"_s, u"VK.com"_s, u"vpn"_s), rule(u"cidr"_s, u"10.0.0.0/8"_s, u"direct"_s)});
        const QVariantMap p = RulesModel::importPreview(file, current);
        QCOMPARE(p.value(u"error"_s).toString(), QString());
        QCOMPARE(p.value(u"count"_s).toInt(), 2);
        QCOMPARE(p.value(u"duplicates"_s).toInt(), 1);
        const QVariantList merged = RulesModel::merged(current, p.value(u"rules"_s).toList());
        QCOMPARE(merged.size(), 3);
        QCOMPARE(merged[0].toMap().value(u"action"_s).toString(), u"vpn"_s); // replaced in place
        QCOMPARE(merged[2].toMap().value(u"type"_s).toString(), u"cidr"_s);
        // A bare array without "enabled" works too.
        const auto bare = RulesModel::parseImport(uR"([{"type":"domain","value":"a.b","action":"direct"}])"_s);
        QCOMPARE(bare.size(), 1);
        QCOMPARE(bare[0].toMap().value(u"enabled"_s).toBool(), true);
    }

    void logModel()
    {
        LogModel m;
        for (int i = 0; i < LogModel::MaxEvents + 5; ++i)
            m.append({{u"time"_s, u"2026-12-10T10:00:00Z"_s},
                      {u"level"_s, i % 2 ? u"WARN"_s : u"INFO"_s},
                      {u"message"_s, u"event %1"_s.arg(i)},
                      {u"attrs"_s, QVariantMap{{u"n"_s, i}}}});
        QCOMPARE(m.rowCount(), LogModel::MaxEvents);
        // Newest first.
        QCOMPARE(m.data(m.index(0), LogModel::MessageRole).toString(), u"event %1"_s.arg(LogModel::MaxEvents + 4));
        m.setLevel(u"warn"_s);
        QCOMPARE(m.rowCount(), LogModel::MaxEvents / 2);
        m.setSearch(u"event 1003"_s);
        QCOMPARE(m.rowCount(), 1);
        QVERIFY(m.text().contains(u"n=1003"_s));
        QCOMPARE(LogModel::normalLevel(u"ERROR"_s), u"error"_s);
        QCOMPARE(LogModel::normalLevel(u"debug"_s), u"info"_s);
    }

    void desktopEntries()
    {
        QTemporaryDir home, sys;
        write(sys.filePath(u"applications/org.telegram.desktop.desktop"_s),
              "[Desktop Entry]\nType=Application\nName=Telegram\nIcon=telegram\nExec=Telegram -- %u\n"
              "[Desktop Action quit]\nName=Quit\n");
        write(sys.filePath(u"applications/kde/org.kde.dolphin.desktop"_s),
              "[Desktop Entry]\nType=Application\nName=Dolphin\nExec=dolphin\n");
        write(sys.filePath(u"applications/hidden.desktop"_s),
              "[Desktop Entry]\nType=Application\nName=Hidden\nNoDisplay=true\n");
        write(sys.filePath(u"applications/link.desktop"_s), "[Desktop Entry]\nType=Link\nName=Link\n");
        write(sys.filePath(u"applications/firefox.desktop"_s), "[Desktop Entry]\nType=Application\nName=Firefox\n");
        // The user's copy hides Firefox.
        write(home.filePath(u"applications/firefox.desktop"_s), "[Desktop Entry]\nType=Application\nName=Firefox\nHidden=true\n");

        DesktopEntries e;
        e.load({home.path(), sys.path()});
        QStringList ids;
        for (const auto &d : e.entries())
            ids << d.id;
        QCOMPARE(ids, (QStringList{u"kde-org.kde.dolphin"_s, u"org.telegram.desktop"_s}));
        QCOMPARE(e.find(u"org.telegram.desktop"_s)->name, u"Telegram"_s); // the action's Name is ignored
        QCOMPARE(e.find(u"org.telegram.desktop"_s)->icon, u"telegram"_s);
    }

    void appsModel()
    {
        QTemporaryDir sys;
        write(sys.filePath(u"applications/org.telegram.desktop.desktop"_s),
              "[Desktop Entry]\nType=Application\nName=Telegram\nIcon=telegram\n");
        write(sys.filePath(u"applications/org.kde.kate.desktop"_s), "[Desktop Entry]\nType=Application\nName=Kate\n");
        DesktopEntries e;
        e.load({sys.path()});

        AppsModel m;
        m.setEntries(&e);
        m.setConfig({{u"mode"_s, u"direct-default"_s},
                     {u"rules"_s, QVariantList{rule(u"app"_s, u"desktop:org.telegram.desktop"_s, u"vpn"_s),
                                               rule(u"app"_s, u"script:bot.py"_s, u"direct"_s)}}});
        m.setProcesses({QVariantMap{{u"comm"_s, u"Telegram"_s}, {u"exe"_s, u"/opt/telegram/Telegram"_s},
                                    {u"app_id"_s, u"org.telegram.desktop"_s}, {u"user"_s, u"me"_s},
                                    {u"pids"_s, QVariantList{10, 11}}, {u"verdict"_s, u"vpn"_s}},
                        QVariantMap{{u"comm"_s, u"python3"_s}, {u"exe"_s, u"/usr/bin/python3.13"_s},
                                    {u"script"_s, u"/home/me/bot.py"_s}, {u"user"_s, u"me"_s},
                                    {u"pids"_s, QVariantList{20}}, {u"verdict"_s, u"direct"_s}},
                        QVariantMap{{u"comm"_s, u"curl"_s}, {u"exe"_s, u"/usr/bin/curl"_s}, {u"user"_s, u"me"_s},
                                    {u"pids"_s, QVariantList{30}}}});

        // Menu apps: rules first.
        QCOMPARE(m.rowCount(), 2);
        QCOMPARE(m.rows()[0].name, u"Telegram"_s);
        QCOMPARE(m.rows()[0].route, u"vpn"_s);
        QCOMPARE(m.rows()[0].live, u"2 processes · via VPN"_s);
        QCOMPARE(m.rows()[1].live, u"not running"_s);

        m.setShowRunning(true);
        QCOMPARE(m.rowCount(), 3);
        QCOMPARE(m.rows()[0].ruleValue, u"script:bot.py"_s);
        QCOMPARE(m.rows()[0].route, u"direct"_s);
        QCOMPARE(m.rows()[1].ruleValue, u"curl"_s); // no rule: by name
        QCOMPARE(m.rows()[2].ruleValue, u"Telegram"_s);
        QCOMPARE(m.rows()[2].icon, u"telegram"_s);
        m.setSearch(u"usr/bin"_s);
        QCOMPARE(m.rowCount(), 2);

        QCOMPARE(m.displayName(u"desktop:org.telegram.desktop"_s), u"Telegram"_s);
        QCOMPARE(m.displayName(u"/usr/bin/curl"_s), u"curl"_s);
        QCOMPARE(m.displayName(u"script:bot.py"_s), u"bot.py"_s);
    }

    // A process refresh updates rows in place (no reset: the list keeps its
    // scroll position); a search or mode change resets.
    void appsRefreshKeepsRows()
    {
        QTemporaryDir sys;
        for (const char *n : {"a", "b", "c", "d"})
            write(sys.filePath(u"applications/%1.desktop"_s.arg(QLatin1StringView(n))),
                  "[Desktop Entry]\nType=Application\nName=" + QByteArray(n).toUpper() + "\n");
        DesktopEntries e;
        e.load({sys.path()});
        AppsModel m;
        QAbstractItemModelTester tester(&m, QAbstractItemModelTester::FailureReportingMode::QtTest);
        m.setEntries(&e);
        m.setShowRunning(true);
        QSignalSpy resets(&m, &QAbstractItemModel::modelAboutToBeReset);
        QSignalSpy changed(&m, &QAbstractItemModel::dataChanged);

        const auto proc = [](const QString &comm, int pids) {
            QVariantList p;
            for (int i = 0; i < pids; ++i)
                p << i + 1;
            return QVariant(QVariantMap{{u"comm"_s, comm}, {u"user"_s, u"me"_s}, {u"pids"_s, p}});
        };
        m.setProcesses({proc(u"zsh"_s, 1), proc(u"curl"_s, 1), proc(u"mpv"_s, 1)});
        m.setProcesses({proc(u"zsh"_s, 1), proc(u"curl"_s, 1), proc(u"mpv"_s, 1)}); // same: no signals
        const int changes = changed.count();
        m.setProcesses({proc(u"zsh"_s, 2), proc(u"curl"_s, 1), proc(u"mpv"_s, 1)});  // one row's text
        QCOMPARE(changed.count(), changes + 1);
        m.setProcesses({proc(u"zsh"_s, 2), proc(u"aria2c"_s, 1), proc(u"mpv"_s, 1)}); // replace one
        m.setConfig({{u"rules"_s, QVariantList{rule(u"app"_s, u"mpv"_s, u"vpn"_s)}}}); // mpv moves to the top
        QCOMPARE(resets.count(), 0);
        QStringList order;
        for (const auto &r : m.rows())
            order << r.ruleValue;
        QCOMPARE(order, (QStringList{u"mpv"_s, u"aria2c"_s, u"zsh"_s}));

        m.setSearch(u"zsh"_s);
        QCOMPARE(resets.count(), 1);
        QCOMPARE(m.rowCount(), 1);
    }

    void rulesStatusKeepsRows()
    {
        RulesModel m;
        const QVariantMap cfg{{u"rules"_s, QVariantList{rule(u"country"_s, u"DE"_s, u"direct"_s)}}};
        m.reset(cfg, {});
        QSignalSpy resets(&m, &QAbstractItemModel::modelAboutToBeReset);
        m.reset(cfg, {{u"geoip"_s, QVariantMap{{u"countries"_s, QVariantList{QVariantMap{
                           {u"code"_s, u"DE"_s}, {u"missing"_s, true}}}}}}});
        QCOMPARE(resets.count(), 0);
        QVERIFY(m.data(m.index(0), RulesModel::WarnRole).toBool());
    }

    void settings()
    {
        QTemporaryDir dir;
        TraySettings s(dir.filePath(u"tray.conf"_s), dir.filePath(u"autostart"_s));
        QVERIFY(s.notifyBlocks()); // on by default
        QSignalSpy spy(&s, &TraySettings::changed);
        s.setNotifyBlocks(false);
        QCOMPARE(spy.count(), 1);
        s.setNotifyBlocks(false);
        QCOMPARE(spy.count(), 1);
        {
            TraySettings again(dir.filePath(u"tray.conf"_s), dir.filePath(u"autostart"_s));
            QVERIFY(!again.notifyBlocks());
        }
        if (!QFile::exists(QString::fromLatin1(TraySettings::SystemAutostart))) {
            QVERIFY(!s.autostart());
            s.setAutostart(true);
            QVERIFY(s.autostart());
            QVERIFY(QFile::exists(dir.filePath(u"autostart/vpn-protector-tray.desktop"_s)));
            s.setAutostart(false);
            QVERIFY(!s.autostart());
        }
    }
};

QTEST_GUILESS_MAIN(TestModels)
#include "tst_models.moc"
