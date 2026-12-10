// Desktop notifications over org.freedesktop.Notifications (session bus).
#pragma once

#include <QDBusConnection>
#include <QHash>
#include <QObject>

#include "policy.h"

class Notifier : public QObject
{
    Q_OBJECT
public:
    explicit Notifier(const QDBusConnection &session, QObject *parent = nullptr);
    void show(const Policy::Note &note);

signals:
    // action: an id from Note::actions, or "default" (the notification was clicked).
    void actionInvoked(const Policy::Note &note, const QString &action);

private slots:
    void onActionInvoked(uint id, const QString &action);
    void onClosed(uint id, uint reason);

private:
    QDBusConnection m_bus;
    QHash<uint, Policy::Note> m_open;
    QHash<QString, uint> m_byKey; // replace the previous notification of the same key
};
