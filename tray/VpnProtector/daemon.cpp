#include "daemon.h"

#include <QDBusConnectionInterface>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDBusServiceWatcher>
#include <QJSEngine>
#include <QJsonArray>
#include <QJsonDocument>

using namespace Qt::StringLiterals;

static QVariantMap parseMap(const QString &json)
{
    return QJsonDocument::fromJson(json.toUtf8()).object().toVariantMap();
}

Daemon::Daemon(const QDBusConnection &bus, QObject *parent)
    : QObject(parent), m_bus(bus)
{
    m_watcher = new QDBusServiceWatcher(QString::fromLatin1(Service), m_bus,
                                        QDBusServiceWatcher::WatchForOwnerChange, this);
    connect(m_watcher, &QDBusServiceWatcher::serviceOwnerChanged, this,
            [this](const QString &, const QString &, const QString &newOwner) {
                setRunning(!newOwner.isEmpty());
            });
    const QString svc = QString::fromLatin1(Service), path = QString::fromLatin1(Path),
                  iface = QString::fromLatin1(Interface);
    m_bus.connect(svc, path, iface, u"StatusChanged"_s, this, SLOT(onStatusChanged(QString)));
    m_bus.connect(svc, path, iface, u"Event"_s, this, SLOT(onEvent(QString)));
    m_bus.connect(svc, path, iface, u"ConfigChanged"_s, this, SLOT(onConfigChanged()));
    m_bus.connect(svc, path, iface, u"Blocked"_s, this, SLOT(onBlocked(QString)));

    if (m_bus.isConnected() && m_bus.interface()->isServiceRegistered(svc).value())
        setRunning(true);
}

void Daemon::setRunning(bool on)
{
    if (on)
        connected(); // also after a restart: everything is fetched again
    if (on == m_running)
        return;
    m_running = on;
    if (!on && m_canModify) {
        m_canModify = false;
        emit canModifyChanged();
    }
    emit runningChanged();
}

void Daemon::connected()
{
    m_lastEventId = 0;
    emit eventsReset();
    refreshStatus();
    fetchConfig();
    fetchEvents();
    call(u"CanModify"_s, {}, [this](const QDBusMessage &m) {
        const bool can = !m.arguments().isEmpty() && m.arguments().first().toBool();
        if (can != m_canModify) {
            m_canModify = can;
            emit canModifyChanged();
        }
    });
}

void Daemon::call(const QString &method, const QVariantList &args,
                  std::function<void(const QDBusMessage &)> ok, Done done)
{
    QDBusMessage msg = QDBusMessage::createMethodCall(QString::fromLatin1(Service), QString::fromLatin1(Path),
                                                      QString::fromLatin1(Interface), method);
    msg.setArguments(args);
    auto *w = new QDBusPendingCallWatcher(m_bus.asyncCall(msg, 15000), this);
    connect(w, &QDBusPendingCallWatcher::finished, this, [this, w, ok, done, method] {
        w->deleteLater();
        const QDBusMessage reply = w->reply();
        if (reply.type() == QDBusMessage::ErrorMessage) {
            QString err = reply.errorMessage();
            if (reply.errorName() == u"org.freedesktop.DBus.Error.AccessDenied"_s)
                err = u"Not allowed to change settings: join the vpn-protector group."_s;
            if (reply.errorName() == u"org.freedesktop.DBus.Error.ServiceUnknown"_s)
                err = u"The daemon is not running."_s;
            if (m_lastError != err) {
                m_lastError = err;
                emit lastErrorChanged();
            }
            if (done)
                done(err);
            else if (method != u"GetEvents"_s)
                emit actionFailed(err);
            return;
        }
        if (ok)
            ok(reply);
        if (done)
            done(QString());
    });
}

void Daemon::refreshStatus()
{
    call(u"GetStatus"_s, {}, [this](const QDBusMessage &m) {
        if (!m.arguments().isEmpty())
            onStatusChanged(m.arguments().first().toString());
    });
}

void Daemon::fetchConfig()
{
    call(u"GetConfig"_s, {}, [this](const QDBusMessage &m) {
        if (m.arguments().isEmpty())
            return;
        m_configJson = QJsonDocument::fromJson(m.arguments().first().toString().toUtf8()).object();
        m_config = m_configJson.toVariantMap();
        emit configChanged();
    });
}

void Daemon::fetchEvents()
{
    call(u"GetEvents"_s, {QVariant::fromValue<qulonglong>(m_lastEventId)}, [this](const QDBusMessage &m) {
        if (m.arguments().isEmpty())
            return;
        const QJsonArray evs = QJsonDocument::fromJson(m.arguments().first().toString().toUtf8()).array();
        for (const QJsonValue &e : evs)
            onEvent(QString::fromUtf8(QJsonDocument(e.toObject()).toJson(QJsonDocument::Compact)));
    });
}

void Daemon::onStatusChanged(const QString &json)
{
    m_status = parseMap(json);
    emit statusChanged();
}

void Daemon::onEvent(const QString &json)
{
    const QVariantMap e = parseMap(json);
    const quint64 id = e.value(u"id"_s).toULongLong();
    if (id != 0 && id <= m_lastEventId)
        return; // already seen (backfill overlapping the live signal)
    m_lastEventId = id;
    emit eventReceived(e);
}

void Daemon::onConfigChanged() { fetchConfig(); }

void Daemon::onBlocked(const QString &json) { emit blocked(parseMap(json)); }

void Daemon::listProcesses()
{
    call(u"ListProcesses"_s, {}, [this](const QDBusMessage &m) {
        if (!m.arguments().isEmpty())
            emit processesReady(QJsonDocument::fromJson(m.arguments().first().toString().toUtf8()).array().toVariantList());
    });
}

QString Daemon::configJson() const
{
    return QString::fromUtf8(QJsonDocument(m_configJson).toJson(QJsonDocument::Indented));
}

QJsonObject Daemon::withValue(QJsonObject root, const QString &path, const QJsonValue &value)
{
    const int dot = path.indexOf(u'.');
    if (dot < 0) {
        root.insert(path, value);
        return root;
    }
    const QString head = path.left(dot);
    root.insert(head, withValue(root.value(head).toObject(), path.mid(dot + 1), value));
    return root;
}

void Daemon::setConfigJson(const QJsonObject &cfg, Done done)
{
    call(u"SetConfig"_s, {QString::fromUtf8(QJsonDocument(cfg).toJson(QJsonDocument::Compact))}, {}, done);
}

void Daemon::setEnabled(bool on, Done done) { call(u"SetEnabled"_s, {on}, {}, done); }

void Daemon::addRule(const QVariantMap &rule, Done done)
{
    call(u"AddRule"_s, {QString::fromUtf8(QJsonDocument(QJsonObject::fromVariantMap(rule)).toJson(QJsonDocument::Compact))},
         {}, done);
}

void Daemon::removeRule(const QString &type, const QString &value, Done done)
{
    const QJsonObject r{{u"type"_s, type}, {u"value"_s, value}};
    call(u"RemoveRule"_s, {QString::fromUtf8(QJsonDocument(r).toJson(QJsonDocument::Compact))}, {}, done);
}

void Daemon::setRules(const QVariantList &rules, Done done)
{
    setConfigJson(withValue(m_configJson, u"rules"_s, QJsonArray::fromVariantList(rules)), done);
}

void Daemon::updateConfig(const QString &path, const QVariant &value, Done done)
{
    setConfigJson(withValue(m_configJson, path, QJsonValue::fromVariant(value)), done);
}

Daemon::Done Daemon::fromJs(QJSValue cb)
{
    if (!cb.isCallable())
        return {};
    return [cb](const QString &err) mutable { cb.call({QJSValue(err)}); };
}

void Daemon::setEnabled(bool on, const QJSValue &done) { setEnabled(on, fromJs(done)); }
void Daemon::addRule(const QVariantMap &rule, const QJSValue &done) { addRule(rule, fromJs(done)); }
void Daemon::removeRule(const QString &type, const QString &value, const QJSValue &done)
{
    removeRule(type, value, fromJs(done));
}
void Daemon::setRules(const QVariantList &rules, const QJSValue &done) { setRules(rules, fromJs(done)); }
void Daemon::updateConfig(const QString &path, const QVariant &value, const QJSValue &done)
{
    updateConfig(path, value, fromJs(done));
}
void Daemon::refreshGeoIP(const QJSValue &done) { call(u"RefreshGeoIP"_s, {}, {}, fromJs(done)); }
