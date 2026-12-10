// Tray-only settings (~/.config/vpn-protector/tray.conf); the daemon does
// not see them.
#pragma once

#include <QObject>
#include <QSettings>
#include <QtQmlIntegration/qqmlintegration.h>

class TraySettings : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("Use Backend.settings")
    Q_PROPERTY(bool notifyVpn READ notifyVpn WRITE setNotifyVpn NOTIFY changed)
    Q_PROPERTY(bool notifyProblems READ notifyProblems WRITE setNotifyProblems NOTIFY changed)
    Q_PROPERTY(bool notifyBlocks READ notifyBlocks WRITE setNotifyBlocks NOTIFY changed)
    Q_PROPERTY(bool autostart READ autostart WRITE setAutostart NOTIFY changed)
    Q_PROPERTY(int lastPage READ lastPage WRITE setLastPage NOTIFY changed)

public:
    // file: settings path (tests use a temporary one); autostartDir: the
    // user's autostart directory.
    explicit TraySettings(const QString &file = defaultFile(), const QString &autostartDir = defaultAutostartDir(),
                          QObject *parent = nullptr);

    static QString defaultFile();
    static QString defaultAutostartDir();
    static constexpr auto SystemAutostart = "/etc/xdg/autostart/vpn-protector-tray.desktop";

    bool notifyVpn() const { return value("notify/vpn"); }
    bool notifyProblems() const { return value("notify/problems"); }
    bool notifyBlocks() const { return value("notify/blocks"); }
    void setNotifyVpn(bool on) { set("notify/vpn", on); }
    void setNotifyProblems(bool on) { set("notify/problems", on); }
    void setNotifyBlocks(bool on) { set("notify/blocks", on); }

    bool autostart() const;
    void setAutostart(bool on);

    int lastPage() const { return m_s.value("window/page", 0).toInt(); }
    void setLastPage(int p);

    QByteArray geometry() const { return m_s.value("window/geometry").toByteArray(); }
    void setGeometry(const QByteArray &g) { m_s.setValue("window/geometry", g); }

signals:
    void changed();

private:
    bool value(const char *key) const { return m_s.value(key, true).toBool(); }
    void set(const char *key, bool on);
    QString userAutostartFile() const;

    QSettings m_s;
    QString m_autostartDir;
};
