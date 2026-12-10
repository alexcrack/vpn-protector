// Applications from the menu: .desktop files in the XDG data dirs. The
// desktop file ID is what systemd app units carry (app-<id>-….scope), so
// `desktop:<id>` rules match apps started from the menu.
#pragma once

#include <QHash>
#include <QList>
#include <QString>
#include <QStringList>

struct DesktopEntry {
    QString id;   // desktop file ID without ".desktop", e.g. "org.telegram.desktop"
    QString name;
    QString icon; // theme icon name or absolute path
    QString exec;
};

class DesktopEntries
{
public:
    // dataDirs: XDG data directories, highest priority first; default
    // $XDG_DATA_HOME then $XDG_DATA_DIRS.
    static QStringList defaultDataDirs();
    void load(const QStringList &dataDirs = defaultDataDirs());

    const QList<DesktopEntry> &entries() const { return m_entries; }
    const DesktopEntry *find(const QString &id) const;

    // Parses one .desktop file's text; false if it is not a visible
    // application.
    static bool parse(const QString &text, DesktopEntry *out);
    // "kde/org.kde.dolphin.desktop" → "kde-org.kde.dolphin"
    static QString idFromRelativePath(const QString &rel);

private:
    QList<DesktopEntry> m_entries; // sorted by name
    QHash<QString, int> m_byId;
};
