// Pure decision logic of the tray app (no D-Bus, no widgets): icon state,
// which notifications a status change produces, rate limiting, input
// normalisation and rule lookups. Unit-tested in tests/tst_policy.cpp.
#pragma once

#include <QHash>
#include <QList>
#include <QString>
#include <QStringList>
#include <QVariantMap>

#include <functional>

namespace Policy {

enum class IconState { VpnUp, VpnDown, Disabled, Blocking, DaemonDown };

// iconState: daemon gone > disabled > blocking now > VPN up/down.
IconState iconState(bool running, const QVariantMap &status, bool blockedRecently);
QString iconStateName(IconState s);

// One line describing the state, for the tooltip and the menu.
QString summary(bool running, const QVariantMap &status);

// Active VPN interface names from a status.
QStringList activeVpns(const QVariantMap &status);
bool vpnActive(const QVariantMap &status);

// Domain from user input: "https://www.Example.org:8443/x?y" → "www.example.org".
// Empty if the input is not a plausible host name.
QString hostFromInput(const QString &input);

// Route of a rule value in the config: "direct", "vpn" or "" (no enabled rule).
QString routeOf(const QVariantMap &config, const QString &type, const QString &value);

// Enabled VPN-only app rules (their values), for "N apps are now blocked".
QStringList vpnOnlyApps(const QVariantMap &config);

// A notification to show.
struct Note {
    enum Kind { Vpn, Problem, Block };
    Kind kind = Vpn;
    QString key;         // rate-limit / dedupe key
    QString title;
    QString body;
    QStringList actions; // id, label, id, label, …
    QString urgency;     // "low", "normal", "critical"
    QVariantMap data;    // payload for actions (Blocked report)
};

// Notifications caused by a status change (old → now). appName maps a
// VPN-only app rule value to a display name.
QList<Note> statusNotes(const QVariantMap &oldStatus, const QVariantMap &status,
                        const QVariantMap &config,
                        const std::function<QString(const QString &)> &appName);

// Notification for the daemon starting or stopping.
Note daemonNote(bool running);

// Notification for a Blocked report. displayName is the app's or site's
// readable name.
Note blockNote(const QVariantMap &report, const QString &displayName);

// RateLimiter allows one event per key per window.
class RateLimiter
{
public:
    explicit RateLimiter(qint64 windowMs = 60000) : m_window(windowMs) {}
    bool allow(const QString &key, qint64 nowMs);

private:
    qint64 m_window;
    QHash<QString, qint64> m_last;
};

} // namespace Policy
