// The object QML talks to: owns the daemon client, the models, settings,
// notifications and the tray icon, and turns daemon signals into
// notifications and icon states.
#pragma once

#include <QElapsedTimer>
#include <QObject>
#include <QTimer>
#include <QtQmlIntegration/qqmlintegration.h>

#include "appsmodel.h"
#include "daemon.h"
#include "desktopentries.h"
#include "logmodel.h"
#include "policy.h"
#include "rulesmodel.h"
#include "traysettings.h"

class QQmlEngine;
class QJSEngine;
class Notifier;
class TrayIcon;

class Backend : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_SINGLETON
    Q_PROPERTY(Daemon *daemon READ daemon CONSTANT)
    Q_PROPERTY(RulesModel *rules READ rules CONSTANT)
    Q_PROPERTY(AppsModel *apps READ apps CONSTANT)
    Q_PROPERTY(LogModel *log READ log CONSTANT)
    Q_PROPERTY(TraySettings *settings READ settings CONSTANT)
    Q_PROPERTY(QString iconState READ iconState NOTIFY stateChanged)
    Q_PROPERTY(QString summary READ summary NOTIFY stateChanged)
    Q_PROPERTY(QString version READ version CONSTANT)
    Q_PROPERTY(QString qtVersion READ qtVersion CONSTANT)
    Q_PROPERTY(int blockedLastHour READ blockedLastHour NOTIFY blocksChanged)
    Q_PROPERTY(QStringList recentBlocks READ recentBlocks NOTIFY blocksChanged)
    // The Apps page is visible: running processes are refreshed every 5 s.
    Q_PROPERTY(bool appsVisible READ appsVisible WRITE setAppsVisible NOTIFY appsVisibleChanged)

public:
    struct Options {
        QDBusConnection system = QDBusConnection::systemBus();
        QDBusConnection session = QDBusConnection::sessionBus();
        bool tray = true;
        QString settingsFile = TraySettings::defaultFile();
        QString autostartDir = TraySettings::defaultAutostartDir();
        QStringList dataDirs = DesktopEntries::defaultDataDirs();
    };
    explicit Backend(const Options &o, QObject *parent = nullptr);
    ~Backend() override;

    // QML singleton: the instance main() created.
    static Backend *create(QQmlEngine *, QJSEngine *);
    static void setInstance(Backend *b) { s_instance = b; }

    Daemon *daemon() const { return m_daemon; }
    RulesModel *rules() const { return m_rules; }
    AppsModel *apps() const { return m_apps; }
    LogModel *log() const { return m_log; }
    TraySettings *settings() const { return m_settings; }
    QString iconState() const { return Policy::iconStateName(m_iconState); }
    QString summary() const;
    static QString version();
    static QString qtVersion() { return QString::fromLatin1(qVersion()); }
    // Versions, desktop and daemon state as text, for bug reports.
    Q_INVOKABLE QString systemInfo() const;
    int blockedLastHour() const;
    QStringList recentBlocks() const;
    bool appsVisible() const { return m_appsVisible; }
    void setAppsVisible(bool on);

    Q_INVOKABLE QString hostFromInput(const QString &input) const { return Policy::hostFromInput(input); }
    Q_INVOKABLE QString appName(const QString &appIdOrRule) const { return m_apps->displayName(appIdOrRule); }
    // Switch the rules behind a Blocked report to direct.
    Q_INVOKABLE void routeDirect(const QVariantMap &report);
    Q_INVOKABLE void copyText(const QString &text) const;
    Q_INVOKABLE QString saveText(const QUrl &file, const QString &text) const; // "" or an error
    QString readText(const QUrl &file, QString *error = nullptr) const;
    Q_INVOKABLE QVariantMap importFile(const QUrl &file) const;
    Q_INVOKABLE void quit();

signals:
    void stateChanged();
    void blocksChanged();
    void appsVisibleChanged();
    // Requests for the window: show it on a page ("status", "rules", "apps",
    // "settings", "log"), or with the add-domain dialog open.
    void showWindow(const QString &page);
    void addDomainRequested();
    void toast(const QString &message, bool error);

private:
    void onStatus();
    void onRunning();
    void onBlocked(const QVariantMap &report);
    void onNoteAction(const Policy::Note &note, const QString &action);
    void notify(const Policy::Note &note);
    void updateTray();

    static inline Backend *s_instance = nullptr;

    Daemon *m_daemon;
    RulesModel *m_rules;
    AppsModel *m_apps;
    LogModel *m_log;
    TraySettings *m_settings;
    DesktopEntries m_entries;
    Notifier *m_notifier;
    TrayIcon *m_tray = nullptr;

    QVariantMap m_lastStatus;
    bool m_wasRunning = false;
    bool m_startup = true;
    Policy::IconState m_iconState = Policy::IconState::DaemonDown;
    Policy::RateLimiter m_blockLimiter{60000};
    QElapsedTimer m_clock;
    QList<QPair<qint64, int>> m_blocks; // (time ms, packets) for the last hour
    QList<QPair<qint64, QString>> m_recent; // recent blocked names
    qint64 m_lastBlockMs = -1;
    QTimer m_blockTimer, m_procTimer;
    bool m_appsVisible = false;
};
