#include "desktopentries.h"

#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QSet>
#include <QStandardPaths>

#include <algorithm>

using namespace Qt::StringLiterals;

QStringList DesktopEntries::defaultDataDirs()
{
    QStringList dirs;
    QString home = qEnvironmentVariable("XDG_DATA_HOME");
    if (home.isEmpty())
        home = QDir::homePath() + u"/.local/share"_s;
    dirs << home;
    QString sys = qEnvironmentVariable("XDG_DATA_DIRS");
    if (sys.isEmpty())
        sys = u"/usr/local/share:/usr/share"_s;
    dirs << sys.split(u':', Qt::SkipEmptyParts);
    return dirs;
}

QString DesktopEntries::idFromRelativePath(const QString &rel)
{
    QString id = rel;
    if (id.endsWith(u".desktop"_s))
        id.chop(8);
    return id.replace(u'/', u'-');
}

bool DesktopEntries::parse(const QString &text, DesktopEntry *out)
{
    bool inEntry = false, app = false, hidden = false;
    const QStringList lines = text.split(u'\n');
    for (QString line : lines) {
        line = line.trimmed();
        if (line.isEmpty() || line.startsWith(u'#'))
            continue;
        if (line.startsWith(u'[')) {
            inEntry = line == u"[Desktop Entry]"_s;
            continue;
        }
        if (!inEntry)
            continue;
        const int eq = line.indexOf(u'=');
        if (eq < 0)
            continue;
        const QString key = line.left(eq).trimmed(), value = line.mid(eq + 1).trimmed();
        if (key == u"Type"_s)
            app = value == u"Application"_s;
        else if (key == u"Name"_s)
            out->name = value;
        else if (key == u"Icon"_s)
            out->icon = value;
        else if (key == u"Exec"_s)
            out->exec = value;
        else if ((key == u"NoDisplay"_s || key == u"Hidden"_s) && value == u"true"_s)
            hidden = true;
        else if (key == u"NotShowIn"_s && value.split(u';').contains(u"KDE"_s))
            hidden = true;
    }
    return app && !hidden && !out->name.isEmpty();
}

void DesktopEntries::load(const QStringList &dataDirs)
{
    m_entries.clear();
    m_byId.clear();
    QSet<QString> seen; // a higher-priority dir shadows the same ID, even if hidden there
    for (const QString &d : dataDirs) {
        const QString base = d + u"/applications"_s;
        QDirIterator it(base, {u"*.desktop"_s}, QDir::Files, QDirIterator::Subdirectories);
        while (it.hasNext()) {
            const QString path = it.next();
            const QString id = idFromRelativePath(QDir(base).relativeFilePath(path));
            if (seen.contains(id))
                continue;
            seen.insert(id);
            QFile f(path);
            if (!f.open(QIODevice::ReadOnly))
                continue;
            DesktopEntry e;
            e.id = id;
            if (parse(QString::fromUtf8(f.readAll()), &e))
                m_entries << e;
        }
    }
    std::sort(m_entries.begin(), m_entries.end(), [](const DesktopEntry &a, const DesktopEntry &b) {
        return a.name.compare(b.name, Qt::CaseInsensitive) < 0;
    });
    for (int i = 0; i < m_entries.size(); ++i)
        m_byId.insert(m_entries[i].id, i);
}

const DesktopEntry *DesktopEntries::find(const QString &id) const
{
    auto it = m_byId.find(id);
    return it == m_byId.end() ? nullptr : &m_entries[*it];
}
