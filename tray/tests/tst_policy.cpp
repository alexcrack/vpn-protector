#include <QTest>

#include "iconrenderer.h"
#include "policy.h"

using namespace Qt::StringLiterals;
using namespace Policy;

static QVariantMap status(bool enabled, bool vpn, QStringList problems = {})
{
    QVariantList vpns;
    if (vpn)
        vpns << QVariantMap{{u"name"_s, u"tun0"_s}, {u"active"_s, true}};
    return {{u"enabled"_s, enabled},
            {u"mode"_s, u"direct-default"_s},
            {u"problems"_s, problems},
            {u"network"_s, QVariantMap{{u"vpn_active"_s, vpn}, {u"vpns"_s, vpns}}}};
}

class TestPolicy : public QObject
{
    Q_OBJECT
private slots:
    void iconStates()
    {
        QCOMPARE(iconState(false, status(true, true), true), IconState::DaemonDown);
        QCOMPARE(iconState(true, status(false, true), true), IconState::Disabled);
        QCOMPARE(iconState(true, status(true, false), true), IconState::Blocking);
        QCOMPARE(iconState(true, status(true, false), false), IconState::VpnDown);
        QCOMPARE(iconState(true, status(true, true), false), IconState::VpnUp);
        QCOMPARE(activeVpns(status(true, true)), QStringList{u"tun0"_s});
    }

    void hostFromInput_data()
    {
        QTest::addColumn<QString>("in");
        QTest::addColumn<QString>("out");
        QTest::newRow("plain") << u"Example.org"_s << u"example.org"_s;
        QTest::newRow("url") << u"https://www.Example.org:8443/x?y#z"_s << u"www.example.org"_s;
        QTest::newRow("hostport") << u"vk.com:443"_s << u"vk.com"_s;
        QTest::newRow("wildcard") << u"*.yandex.ru"_s << u"yandex.ru"_s;
        QTest::newRow("dot") << u".ya.ru."_s << u"ya.ru"_s;
        QTest::newRow("spaces") << u"  ozon.ru  "_s << u"ozon.ru"_s;
        QTest::newRow("bad") << u"not a host"_s << QString();
        QTest::newRow("empty") << QString() << QString();
        QTest::newRow("single label") << u"localhost"_s << QString();
    }
    void hostFromInput()
    {
        QFETCH(QString, in);
        QFETCH(QString, out);
        QCOMPARE(Policy::hostFromInput(in), out);
    }

    void routes()
    {
        const QVariantMap cfg{{u"rules"_s, QVariantList{
            QVariantMap{{u"type"_s, u"app"_s}, {u"value"_s, u"firefox"_s}, {u"action"_s, u"vpn"_s}, {u"enabled"_s, true}},
            QVariantMap{{u"type"_s, u"app"_s}, {u"value"_s, u"curl"_s}, {u"action"_s, u"direct"_s}, {u"enabled"_s, false}},
            QVariantMap{{u"type"_s, u"domain"_s}, {u"value"_s, u"vk.com"_s}, {u"action"_s, u"direct"_s}, {u"enabled"_s, true}},
        }}};
        QCOMPARE(routeOf(cfg, u"app"_s, u"firefox"_s), u"vpn"_s);
        QCOMPARE(routeOf(cfg, u"app"_s, u"curl"_s), QString());
        QCOMPARE(routeOf(cfg, u"domain"_s, u"vk.com"_s), u"direct"_s);
        QCOMPARE(routeOf(cfg, u"app"_s, u"vk.com"_s), QString());
        QCOMPARE(vpnOnlyApps(cfg), QStringList{u"firefox"_s});
    }

    void statusNotesVpn()
    {
        const auto name = [](const QString &s) { return s; };
        const QVariantMap cfg;
        // First status after start: no VPN note.
        QVERIFY(statusNotes({}, status(true, true), cfg, name).isEmpty());
        auto notes = statusNotes(status(true, true), status(true, false, {u"VPN is not connected: …"_s}), cfg, name);
        QCOMPARE(notes.size(), 1); // the VPN problem is covered by the VPN note
        QCOMPARE(notes[0].kind, Note::Vpn);
        notes = statusNotes(status(true, false), status(true, true), cfg, name);
        QCOMPARE(notes.size(), 1);
        QCOMPARE(notes[0].kind, Note::Vpn);
    }

    void statusNotesProblems()
    {
        const auto name = [](const QString &s) { return s; };
        const auto old = status(true, true, {u"a"_s});
        const auto now = status(true, true, {u"a"_s, u"systemd-resolved does not use the proxy"_s});
        const auto notes = statusNotes(old, now, {}, name);
        QCOMPARE(notes.size(), 1);
        QCOMPARE(notes[0].kind, Note::Problem);
        QVERIFY(notes[0].actions.contains(u"open-status"_s));
        QVERIFY(statusNotes(now, now, {}, name).isEmpty());
    }

    void blockNotes()
    {
        QVariantMap report{{u"kind"_s, u"app"_s}, {u"name"_s, u"firefox"_s}, {u"count"_s, 3},
                           {u"rules"_s, QVariantList{QVariantMap{{u"type"_s, u"app"_s}, {u"value"_s, u"firefox"_s}}}}};
        Note n = blockNote(report, u"Firefox"_s);
        QCOMPARE(n.kind, Note::Block);
        QVERIFY(n.title.contains(u"Firefox"_s) || n.body.contains(u"Firefox"_s));
        QVERIFY(n.actions.contains(u"route-direct"_s));
        QVERIFY(n.actions.contains(u"open-rules"_s));
        report[u"rules"_s] = QVariantList{};
        n = blockNote(report, u"Firefox"_s);
        QVERIFY(!n.actions.contains(u"route-direct"_s));
    }

    void rateLimiter()
    {
        RateLimiter r(1000);
        QVERIFY(r.allow(u"a"_s, 0));
        QVERIFY(!r.allow(u"a"_s, 500));
        QVERIFY(r.allow(u"b"_s, 500));
        QVERIFY(r.allow(u"a"_s, 1000));
    }

    void icons()
    {
        for (auto s : {IconState::VpnUp, IconState::VpnDown, IconState::Disabled, IconState::Blocking, IconState::DaemonDown}) {
            const QImage img = IconRenderer::render(IconRenderer::traySvg(s, Qt::black), 22);
            QVERIFY2(!img.isNull(), qPrintable(iconStateName(s)));
            // Something was drawn.
            bool any = false;
            for (int y = 0; y < img.height() && !any; ++y)
                for (int x = 0; x < img.width() && !any; ++x)
                    any = qAlpha(img.pixel(x, y)) > 0;
            QVERIFY(any);
        }
        const QImage app = IconRenderer::render(IconRenderer::appSvg(), 64);
        QCOMPARE(QColor(app.pixel(4, 32)).name(), u"#4f46e5"_s); // the rounded square
        QCOMPARE(QColor(app.pixel(24, 30)).name(), u"#ffffff"_s); // the shield
    }
};

QTEST_MAIN(TestPolicy)
#include "tst_policy.moc"
