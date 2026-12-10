// The system tray entry (KDE StatusNotifierItem via QSystemTrayIcon) and
// its right-click menu.
#pragma once

#include <QColor>
#include <QObject>
#include <QVariantMap>

#include "policy.h"

class QAction;
class QMenu;
class QSystemTrayIcon;

class TrayIcon : public QObject
{
    Q_OBJECT
public:
    explicit TrayIcon(QObject *parent = nullptr);
    ~TrayIcon() override;

    void update(Policy::IconState state, const QString &summary, const QString &tooltip, bool enabled,
                bool running, bool canModify);

signals:
    void activated();            // left click
    void enabledToggled(bool on);
    void addDomainRequested();
    void logRequested();
    void quitRequested();

private:
    QSystemTrayIcon *m_tray;
    QMenu *m_menu;
    QAction *m_status, *m_enabled, *m_addDomain, *m_log;
    Policy::IconState m_state = Policy::IconState::DaemonDown;
    QColor m_fg;
};
