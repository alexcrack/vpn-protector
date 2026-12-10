#include "appsmodel.h"

#include "policy.h"

#include <QFileInfo>
#include <QHash>

#include <algorithm>

using namespace Qt::StringLiterals;

AppsModel::AppsModel(QObject *parent) : QAbstractListModel(parent) {}

void AppsModel::setEntries(const DesktopEntries *entries)
{
    m_entries = entries;
    rebuild();
}

void AppsModel::setProcesses(const QVariantList &processes)
{
    m_processes = processes;
    rebuild();
}

void AppsModel::setConfig(const QVariantMap &config)
{
    m_config = config;
    rebuild();
}

void AppsModel::setShowRunning(bool on)
{
    if (on == m_running)
        return;
    m_running = on;
    emit modeChanged();
    rebuild();
}

void AppsModel::setSearch(const QString &s)
{
    if (s == m_search)
        return;
    m_search = s;
    emit searchChanged();
    rebuild();
}

QString AppsModel::ruleValueForProcess(const QVariantMap &p)
{
    const QString script = p.value(u"script"_s).toString();
    if (!script.isEmpty())
        return u"script:"_s + QFileInfo(script).fileName();
    const QString exe = p.value(u"exe"_s).toString();
    return exe.isEmpty() ? p.value(u"comm"_s).toString() : QFileInfo(exe).fileName();
}

QString AppsModel::defaultRoute() const
{
    return m_config.value(u"mode"_s).toString() == u"vpn-default"_s ? u"via VPN"_s : u"direct"_s;
}

QString AppsModel::displayName(const QString &appIdOrRule) const
{
    QString id = appIdOrRule;
    if (id.startsWith(u"desktop:"_s))
        id = id.mid(8);
    if (m_entries)
        if (const DesktopEntry *e = m_entries->find(id))
            return e->name;
    if (id.startsWith(u"script:"_s))
        id = id.mid(7);
    return QFileInfo(id).fileName();
}

namespace {
struct Live {
    int procs = 0;
    bool vpn = false, direct = false;
};

QString liveText(const Live &l, const QString &route, const QString &defaultRoute)
{
    if (l.procs == 0)
        return u"not running"_s;
    const QString n = l.procs == 1 ? u"1 process"_s : u"%1 processes"_s.arg(l.procs);
    if (l.vpn)
        return n + u" · via VPN"_s;
    if (l.direct)
        return n + u" · direct"_s;
    return n + u" · "_s + (route.isEmpty() ? defaultRoute : route == u"vpn"_s ? u"via VPN"_s : u"direct"_s);
}
} // namespace

void AppsModel::rebuild()
{
    beginResetModel();
    m_rows.clear();
    const QString def = defaultRoute();

    if (!m_running) {
        QHash<QString, Live> live; // by app ID
        for (const QVariant &v : std::as_const(m_processes)) {
            const QVariantMap p = v.toMap();
            const QString id = p.value(u"app_id"_s).toString();
            if (id.isEmpty())
                continue;
            Live &l = live[id];
            l.procs += p.value(u"pids"_s).toList().size();
            l.vpn |= p.value(u"verdict"_s).toString() == u"vpn"_s;
            l.direct |= p.value(u"verdict"_s).toString() == u"direct"_s;
        }
        if (m_entries) {
            for (const DesktopEntry &e : m_entries->entries()) {
                Row r;
                r.name = e.name;
                r.ruleValue = u"desktop:"_s + e.id;
                r.detail = r.ruleValue;
                r.icon = e.icon;
                r.route = Policy::routeOf(m_config, u"app"_s, r.ruleValue);
                const Live l = live.value(e.id);
                r.live = liveText(l, r.route, def);
                r.liveVpn = l.procs && (l.vpn || (!l.direct && (r.route == u"vpn"_s)));
                m_rows << r;
            }
        }
    } else {
        QHash<QString, int> at; // by rule value
        QHash<QString, Live> live;
        for (const QVariant &v : std::as_const(m_processes)) {
            const QVariantMap p = v.toMap();
            const QString value = ruleValueForProcess(p);
            Live &l = live[value];
            l.procs += p.value(u"pids"_s).toList().size();
            l.vpn |= p.value(u"verdict"_s).toString() == u"vpn"_s;
            l.direct |= p.value(u"verdict"_s).toString() == u"direct"_s;
            if (at.contains(value))
                continue;
            Row r;
            r.ruleValue = value;
            const QString script = p.value(u"script"_s).toString();
            const QString exe = p.value(u"exe"_s).toString();
            r.name = script.isEmpty() ? value : QFileInfo(script).fileName();
            QStringList detail;
            detail << (exe.isEmpty() ? p.value(u"comm"_s).toString() : exe);
            if (!script.isEmpty())
                detail << u"script "_s + script;
            detail << u"user "_s + p.value(u"user"_s).toString();
            r.detail = detail.join(u" · "_s);
            const QString appId = p.value(u"app_id"_s).toString();
            const DesktopEntry *e = m_entries && !appId.isEmpty() ? m_entries->find(appId) : nullptr;
            r.icon = e ? e->icon : (script.isEmpty() ? u"application-x-executable"_s : u"text-x-script"_s);
            r.route = Policy::routeOf(m_config, u"app"_s, value);
            at.insert(value, m_rows.size());
            m_rows << r;
        }
        for (Row &r : m_rows) {
            const Live l = live.value(r.ruleValue);
            r.live = liveText(l, r.route, def);
            r.liveVpn = l.vpn;
        }
    }

    if (!m_search.isEmpty()) {
        m_rows.removeIf([this](const Row &r) {
            return !r.name.contains(m_search, Qt::CaseInsensitive) && !r.detail.contains(m_search, Qt::CaseInsensitive);
        });
    }
    // Apps with a rule first, then by name.
    std::stable_sort(m_rows.begin(), m_rows.end(), [](const Row &a, const Row &b) {
        if (a.route.isEmpty() != b.route.isEmpty())
            return !a.route.isEmpty();
        return a.name.compare(b.name, Qt::CaseInsensitive) < 0;
    });
    endResetModel();
    emit rowsChanged();
}

int AppsModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : m_rows.size();
}

QVariant AppsModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() >= m_rows.size())
        return {};
    const Row &r = m_rows[index.row()];
    switch (role) {
    case NameRole: return r.name;
    case DetailRole: return r.detail;
    case IconRole: return r.icon;
    case RuleValueRole: return r.ruleValue;
    case RouteRole: return r.route;
    case LiveRole: return r.live;
    case LiveVpnRole: return r.liveVpn;
    }
    return {};
}

QHash<int, QByteArray> AppsModel::roleNames() const
{
    return {{NameRole, "name"}, {DetailRole, "detail"}, {IconRole, "iconName"}, {RuleValueRole, "ruleValue"},
            {RouteRole, "route"}, {LiveRole, "live"}, {LiveVpnRole, "liveVpn"}};
}
