#include "logmodel.h"

#include <QDateTime>
#include <QJsonDocument>
#include <QStringList>

using namespace Qt::StringLiterals;

LogModel::LogModel(QObject *parent) : QAbstractListModel(parent) {}

QString LogModel::normalLevel(const QString &l)
{
    const QString s = l.toLower();
    if (s.startsWith(u"warn"_s))
        return u"warn"_s;
    if (s.startsWith(u"err"_s))
        return u"error"_s;
    return u"info"_s;
}

QString LogModel::attrsText(const QVariantMap &attrs)
{
    QStringList parts;
    for (auto it = attrs.cbegin(); it != attrs.cend(); ++it) {
        QString v;
        if (it.value().typeId() == QMetaType::QVariantList || it.value().typeId() == QMetaType::QVariantMap)
            v = QString::fromUtf8(QJsonDocument::fromVariant(it.value()).toJson(QJsonDocument::Compact));
        else
            v = it.value().toString();
        parts << it.key() + u'=' + v;
    }
    return parts.join(u' ');
}

void LogModel::append(const QVariantMap &event)
{
    Entry e{QDateTime::fromString(event.value(u"time"_s).toString(), Qt::ISODateWithMs).toLocalTime(),
            normalLevel(event.value(u"level"_s).toString()), event.value(u"message"_s).toString(),
            attrsText(event.value(u"attrs"_s).toMap())};
    m_all << e;
    if (m_all.size() > MaxEvents) {
        m_all.removeFirst();
        refilter();
        return;
    }
    if (matches(e)) {
        beginInsertRows({}, 0, 0);
        m_rows.prepend(m_all.size() - 1);
        endInsertRows();
        emit countChanged();
    }
}

void LogModel::clear()
{
    beginResetModel();
    m_all.clear();
    m_rows.clear();
    endResetModel();
    emit countChanged();
}

bool LogModel::matches(const Entry &e) const
{
    if (!m_level.isEmpty() && e.level != m_level)
        return false;
    if (!m_search.isEmpty() && !e.message.contains(m_search, Qt::CaseInsensitive)
        && !e.attrs.contains(m_search, Qt::CaseInsensitive))
        return false;
    return true;
}

void LogModel::refilter()
{
    beginResetModel();
    m_rows.clear();
    for (int i = m_all.size() - 1; i >= 0; --i)
        if (matches(m_all[i]))
            m_rows << i;
    endResetModel();
    emit countChanged();
}

void LogModel::setLevel(const QString &l)
{
    if (l == m_level)
        return;
    m_level = l;
    emit filterChanged();
    refilter();
}

void LogModel::setSearch(const QString &s)
{
    if (s == m_search)
        return;
    m_search = s;
    emit filterChanged();
    refilter();
}

int LogModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : m_rows.size();
}

QVariant LogModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() >= m_rows.size())
        return {};
    const Entry &e = m_all[m_rows[index.row()]];
    switch (role) {
    case TimeRole: return e.time.toString(u"HH:mm:ss"_s);
    case LevelRole: return e.level;
    case MessageRole: return e.message;
    case AttrsRole: return e.attrs;
    }
    return {};
}

QHash<int, QByteArray> LogModel::roleNames() const
{
    return {{TimeRole, "time"}, {LevelRole, "level"}, {MessageRole, "message"}, {AttrsRole, "attrs"}};
}

QString LogModel::text() const
{
    QStringList lines;
    for (int i = m_rows.size() - 1; i >= 0; --i) { // oldest first
        const Entry &e = m_all[m_rows[i]];
        lines << u"%1 %2 %3 %4"_s.arg(e.time.toString(Qt::ISODate), e.level.toUpper(), e.message, e.attrs).trimmed();
    }
    return lines.join(u'\n') + u'\n';
}
