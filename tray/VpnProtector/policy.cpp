#include "policy.h"

#include <QRegularExpression>
#include <QUrl>

using namespace Qt::StringLiterals;

namespace Policy {

QStringList activeVpns(const QVariantMap &status)
{
    QStringList out;
    const QVariantList vpns = status.value(u"network"_s).toMap().value(u"vpns"_s).toList();
    for (const QVariant &v : vpns) {
        const QVariantMap m = v.toMap();
        if (m.value(u"active"_s).toBool())
            out << m.value(u"name"_s).toString();
    }
    return out;
}

bool vpnActive(const QVariantMap &status)
{
    return status.value(u"network"_s).toMap().value(u"vpn_active"_s).toBool();
}

IconState iconState(bool running, const QVariantMap &status, bool blockedRecently)
{
    if (!running)
        return IconState::DaemonDown;
    if (!status.value(u"enabled"_s, true).toBool())
        return IconState::Disabled;
    if (blockedRecently)
        return IconState::Blocking;
    return vpnActive(status) ? IconState::VpnUp : IconState::VpnDown;
}

QString iconStateName(IconState s)
{
    switch (s) {
    case IconState::VpnUp: return u"vpn-up"_s;
    case IconState::VpnDown: return u"vpn-down"_s;
    case IconState::Disabled: return u"disabled"_s;
    case IconState::Blocking: return u"blocking"_s;
    case IconState::DaemonDown: return u"daemon-down"_s;
    }
    return {};
}

static QString modeText(const QVariantMap &status)
{
    return status.value(u"mode"_s).toString() == u"vpn-default"_s ? u"VPN by default"_s
                                                                    : u"direct by default"_s;
}

QString summary(bool running, const QVariantMap &status)
{
    if (!running)
        return u"Daemon not running"_s;
    if (!status.value(u"enabled"_s, true).toBool())
        return u"Rerouting off"_s;
    const QStringList vpns = activeVpns(status);
    QString s = vpnActive(status) ? u"VPN up"_s : u"VPN down"_s;
    if (!vpns.isEmpty())
        s += u" — "_s + vpns.join(u", "_s);
    s += u" · "_s + modeText(status);
    const int problems = status.value(u"problems"_s).toList().size();
    s += problems ? u" · %1 problem%2"_s.arg(problems).arg(problems == 1 ? "" : "s")
                  : u" · no problems"_s;
    return s;
}

QString hostFromInput(const QString &input)
{
    QString s = input.trimmed();
    if (s.isEmpty())
        return {};
    if (s.contains(u"://"_s)) {
        s = QUrl(s).host();
    } else {
        // "example.org/path", "example.org:443"
        s = s.section(u'/', 0, 0).section(u'?', 0, 0);
        if (s.count(u':') == 1)
            s = s.section(u':', 0, 0);
    }
    s = s.toLower();
    while (s.endsWith(u'.'))
        s.chop(1);
    if (s.startsWith(u"*."_s))
        s = s.mid(2);
    while (s.startsWith(u'.'))
        s.remove(0, 1);
    static const QRegularExpression valid(
        uR"(^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)(\.[a-z0-9_]([a-z0-9-]{0,61}[a-z0-9])?)+$)"_s);
    if (!valid.match(s).hasMatch())
        return {};
    return s;
}

QString routeOf(const QVariantMap &config, const QString &type, const QString &value)
{
    const QVariantList rules = config.value(u"rules"_s).toList();
    for (const QVariant &v : rules) {
        const QVariantMap r = v.toMap();
        if (r.value(u"type"_s).toString() == type && r.value(u"value"_s).toString() == value
            && r.value(u"enabled"_s).toBool())
            return r.value(u"action"_s).toString();
    }
    return {};
}

QStringList vpnOnlyApps(const QVariantMap &config)
{
    QStringList out;
    const QVariantList rules = config.value(u"rules"_s).toList();
    for (const QVariant &v : rules) {
        const QVariantMap r = v.toMap();
        if (r.value(u"type"_s).toString() == u"app"_s && r.value(u"action"_s).toString() == u"vpn"_s
            && r.value(u"enabled"_s).toBool())
            out << r.value(u"value"_s).toString();
    }
    return out;
}

QList<Note> statusNotes(const QVariantMap &oldStatus, const QVariantMap &status,
                        const QVariantMap &config,
                        const std::function<QString(const QString &)> &appName)
{
    QList<Note> out;
    if (oldStatus.isEmpty() || status.isEmpty())
        return out; // first status after start: nothing changed yet

    const bool wasUp = vpnActive(oldStatus), isUp = vpnActive(status);
    const bool enabled = status.value(u"enabled"_s, true).toBool();
    if (wasUp != isUp && oldStatus.value(u"network"_s).isValid()) {
        Note n;
        n.kind = Note::Vpn;
        n.key = u"vpn"_s;
        n.urgency = u"normal"_s;
        if (isUp) {
            n.title = u"VPN connected"_s;
            const QStringList vpns = activeVpns(status);
            n.body = vpns.isEmpty() ? u"VPN-only apps work again."_s
                                    : u"%1 is up. VPN-only apps work again."_s.arg(vpns.join(u", "_s));
        } else {
            n.title = u"VPN disconnected"_s;
            QStringList names;
            for (const QString &a : vpnOnlyApps(config))
                names << (appName ? appName(a) : a);
            if (!enabled)
                n.body = u"Rerouting is off, so nothing is blocked."_s;
            else if (names.isEmpty())
                n.body = u"VPN-only sites are blocked until it is back. Direct traffic still works."_s;
            else
                n.body = u"%1 VPN-only app%2 now blocked: %3. Direct traffic still works."_s
                             .arg(names.size())
                             .arg(names.size() == 1 ? u" is"_s : u"s are"_s)
                             .arg(names.join(u", "_s));
        }
        out << n;
    }

    const QStringList before = oldStatus.value(u"problems"_s).toStringList();
    const QStringList now = status.value(u"problems"_s).toStringList();
    for (const QString &p : now) {
        if (before.contains(p) || p.startsWith(u"VPN is not connected"_s))
            continue; // the VPN notification covers that one
        Note n;
        n.kind = Note::Problem;
        n.key = u"problem:"_s + p;
        n.title = u"New problem"_s;
        n.body = p;
        n.urgency = u"normal"_s;
        n.actions = {u"open-status"_s, u"Open status"_s};
        out << n;
    }
    return out;
}

Note daemonNote(bool running)
{
    Note n;
    n.kind = Note::Problem;
    n.key = u"daemon"_s;
    n.urgency = running ? u"low"_s : u"critical"_s;
    if (running) {
        n.title = u"VPN Protector daemon started"_s;
        n.body = u"Routing rules and the kill switch are active again."_s;
    } else {
        n.title = u"VPN Protector daemon stopped"_s;
        n.body = u"Routing rules and the kill switch are off until it starts again."_s;
        n.actions = {u"open-status"_s, u"Open status"_s};
    }
    return n;
}

Note blockNote(const QVariantMap &report, const QString &displayName)
{
    Note n;
    n.kind = Note::Block;
    n.key = u"block:"_s + report.value(u"kind"_s).toString() + u':' + report.value(u"name"_s).toString();
    n.title = u"Kill switch blocked %1"_s.arg(displayName);
    n.urgency = u"normal"_s;
    n.data = report;
    const int count = report.value(u"count"_s).toInt();
    const QString packets = count == 1 ? u"1 packet"_s : u"%1 packets"_s.arg(count);
    if (report.value(u"kind"_s).toString() == u"app"_s)
        n.body = u"%1 — %2 may use only the VPN, and the VPN is down."_s.arg(packets, displayName);
    else
        n.body = u"A VPN-only site was blocked (%1). Reconnect the VPN, or route it direct."_s.arg(packets);
    if (!report.value(u"rules"_s).toList().isEmpty())
        n.actions << u"route-direct"_s << u"Route direct"_s;
    n.actions << u"open-rules"_s << u"Open rules"_s;
    return n;
}

bool RateLimiter::allow(const QString &key, qint64 nowMs)
{
    auto it = m_last.find(key);
    if (it != m_last.end() && nowMs - *it < m_window)
        return false;
    m_last.insert(key, nowMs);
    if (m_last.size() > 512) { // forget old keys
        for (auto i = m_last.begin(); i != m_last.end();)
            i = nowMs - *i >= m_window ? m_last.erase(i) : std::next(i);
    }
    return true;
}

} // namespace Policy
