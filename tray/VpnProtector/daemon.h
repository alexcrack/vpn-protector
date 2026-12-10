// Client of vpn-protectord on the system bus (org.local.VpnProtector,
// docs/PLAN.md §8). Mirrors status, config and access rights, follows the
// daemon's signals and reconnects when it restarts.
#pragma once

#include <QDBusConnection>
#include <QJSValue>
#include <QJsonObject>
#include <QObject>
#include <QVariantMap>
#include <QtQmlIntegration/qqmlintegration.h>

#include <functional>

class QDBusServiceWatcher;
class QTimer;

class Daemon : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("Use Backend.daemon")
    Q_PROPERTY(bool running READ running NOTIFY runningChanged)
    Q_PROPERTY(bool canModify READ canModify NOTIFY canModifyChanged)
    Q_PROPERTY(QVariantMap status READ status NOTIFY statusChanged)
    Q_PROPERTY(QVariantMap config READ config NOTIFY configChanged)
    Q_PROPERTY(QString lastError READ lastError NOTIFY lastErrorChanged)

public:
    static constexpr auto Service = "org.local.VpnProtector";
    static constexpr auto Path = "/org/local/VpnProtector";
    static constexpr auto Interface = "org.local.VpnProtector";

    using Done = std::function<void(const QString &error)>;

    explicit Daemon(const QDBusConnection &bus, QObject *parent = nullptr);

    bool running() const { return m_running; }
    bool canModify() const { return m_canModify; }
    QVariantMap status() const { return m_status; }
    QVariantMap config() const { return m_config; }
    QString lastError() const { return m_lastError; }

    // Changes. done (C++) or the QJSValue callback (QML) receives "" on
    // success or the daemon's error message.
    void setEnabled(bool on, Done done);
    void addRule(const QVariantMap &rule, Done done);
    void removeRule(const QString &type, const QString &value, Done done);
    void setRules(const QVariantList &rules, Done done);
    void updateConfig(const QString &path, const QVariant &value, Done done);

    Q_INVOKABLE void setEnabled(bool on, const QJSValue &done = QJSValue());
    Q_INVOKABLE void addRule(const QVariantMap &rule, const QJSValue &done = QJSValue());
    Q_INVOKABLE void removeRule(const QString &type, const QString &value, const QJSValue &done = QJSValue());
    Q_INVOKABLE void setRules(const QVariantList &rules, const QJSValue &done = QJSValue());
    // updateConfig("vpn_only.allow_lan", true): one SetConfig with the change.
    Q_INVOKABLE void updateConfig(const QString &path, const QVariant &value, const QJSValue &done = QJSValue());
    Q_INVOKABLE void refreshGeoIP(const QJSValue &done = QJSValue());
    Q_INVOKABLE void refreshStatus();
    Q_INVOKABLE void listProcesses();
    // Raw config JSON (for export).
    Q_INVOKABLE QString configJson() const;

    // Sets a dotted path in a JSON object ("dns.upstreams").
    static QJsonObject withValue(QJsonObject root, const QString &path, const QJsonValue &value);

signals:
    void runningChanged();
    void canModifyChanged();
    void statusChanged();
    void configChanged();
    void lastErrorChanged();
    void eventReceived(const QVariantMap &event);
    void eventsReset(); // the daemon restarted: event ids start over
    void blocked(const QVariantMap &report);
    void processesReady(const QVariantList &processes);
    void actionFailed(const QString &error);

private slots:
    void onStatusChanged(const QString &json);
    void onEvent(const QString &json);
    void onConfigChanged();
    void onBlocked(const QString &json);

private:
    void setRunning(bool on);
    void connected();
    void fetchConfig();
    void fetchEvents();
    void call(const QString &method, const QVariantList &args, std::function<void(const QDBusMessage &)> ok,
              Done done = {});
    void setConfigJson(const QJsonObject &cfg, Done done);
    static Done fromJs(QJSValue cb);

    QDBusConnection m_bus;
    QDBusServiceWatcher *m_watcher = nullptr;
    bool m_running = false;
    bool m_canModify = false;
    QVariantMap m_status;
    QVariantMap m_config;
    QJsonObject m_configJson;
    QString m_lastError;
    quint64 m_lastEventId = 0;
};
