#include "traysettings.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QStandardPaths>

using namespace Qt::StringLiterals;

TraySettings::TraySettings(const QString &file, const QString &autostartDir, QObject *parent)
    : QObject(parent), m_s(file, QSettings::IniFormat), m_autostartDir(autostartDir)
{
}

QString TraySettings::defaultFile()
{
    return QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation) + u"/vpn-protector/tray.conf"_s;
}

QString TraySettings::defaultAutostartDir()
{
    return QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation) + u"/autostart"_s;
}

void TraySettings::set(const char *key, bool on)
{
    if (value(key) == on)
        return;
    m_s.setValue(key, on);
    emit changed();
}

void TraySettings::setLastPage(int p)
{
    if (p == lastPage())
        return;
    m_s.setValue("window/page", p);
    emit changed();
}

QString TraySettings::userAutostartFile() const
{
    return m_autostartDir + u"/vpn-protector-tray.desktop"_s;
}

bool TraySettings::autostart() const
{
    QFile f(userAutostartFile());
    if (f.open(QIODevice::ReadOnly)) // the user's file overrides the system one
        return !QString::fromUtf8(f.readAll()).contains(u"\nHidden=true"_s);
    return QFile::exists(QString::fromLatin1(SystemAutostart));
}

void TraySettings::setAutostart(bool on)
{
    if (on == autostart())
        return;
    QDir().mkpath(m_autostartDir);
    QFile f(userAutostartFile());
    if (on && QFile::exists(QString::fromLatin1(SystemAutostart))) {
        f.remove(); // the system entry starts it
    } else if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        const QString exe = QCoreApplication::applicationFilePath();
        f.write(u"[Desktop Entry]\nType=Application\nName=VPN Protector\nExec=%1 --hidden\nIcon=vpn-protector\n"
                "X-GNOME-Autostart-enabled=%2\nHidden=%3\n"_s
                    .arg(exe.isEmpty() ? u"vpn-protector-tray"_s : exe, on ? u"true"_s : u"false"_s,
                         on ? u"false"_s : u"true"_s)
                    .toUtf8());
    }
    emit changed();
}
