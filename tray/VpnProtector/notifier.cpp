#include "notifier.h"

#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QVariantMap>

using namespace Qt::StringLiterals;

static const auto Service = u"org.freedesktop.Notifications"_s;
static const auto Path = u"/org/freedesktop/Notifications"_s;

Notifier::Notifier(const QDBusConnection &session, QObject *parent) : QObject(parent), m_bus(session)
{
    m_bus.connect(Service, Path, Service, u"ActionInvoked"_s, this, SLOT(onActionInvoked(uint, QString)));
    m_bus.connect(Service, Path, Service, u"NotificationClosed"_s, this, SLOT(onClosed(uint, uint)));
}

void Notifier::show(const Policy::Note &note)
{
    if (!m_bus.isConnected())
        return;
    QStringList actions{u"default"_s, u"Open"_s};
    actions << note.actions;
    const uchar urgency = note.urgency == u"low"_s ? 0 : note.urgency == u"critical"_s ? 2 : 1;
    const QVariantMap hints{{u"urgency"_s, QVariant::fromValue(urgency)},
                            {u"desktop-entry"_s, u"vpn-protector-tray"_s}};
    QDBusMessage msg = QDBusMessage::createMethodCall(Service, Path, Service, u"Notify"_s);
    msg << u"VPN Protector"_s << m_byKey.value(note.key, 0u) << u"vpn-protector"_s << note.title << note.body
        << actions << hints << int(note.kind == Policy::Note::Block ? 10000 : -1);
    auto *w = new QDBusPendingCallWatcher(m_bus.asyncCall(msg), this);
    connect(w, &QDBusPendingCallWatcher::finished, this, [this, w, note] {
        w->deleteLater();
        QDBusPendingReply<uint> r = *w;
        if (r.isError())
            return;
        m_open.insert(r.value(), note);
        m_byKey.insert(note.key, r.value());
    });
}

void Notifier::onActionInvoked(uint id, const QString &action)
{
    auto it = m_open.find(id);
    if (it != m_open.end())
        emit actionInvoked(*it, action);
}

void Notifier::onClosed(uint id, uint)
{
    const Policy::Note n = m_open.take(id);
    if (m_byKey.value(n.key) == id)
        m_byKey.remove(n.key);
}
