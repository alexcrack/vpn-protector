#include "rulesmodel.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocale>

using namespace Qt::StringLiterals;

RulesModel::RulesModel(QObject *parent) : QAbstractListModel(parent) {}

void RulesModel::reset(const QVariantMap &config, const QVariantMap &status)
{
    const QVariantList rules = config.value(u"rules"_s).toList();
    if (rules == m_rules) { // only the status changed: refresh notes, keep the scroll position
        m_status = status;
        if (!m_rows.isEmpty())
            emit dataChanged(index(0), index(m_rows.size() - 1), {NoteRole, WarnRole});
        return;
    }
    beginResetModel();
    m_rules = config.value(u"rules"_s).toList();
    m_status = status;
    m_rows.clear();
    for (int i = 0; i < m_rules.size(); ++i)
        m_rows << i;
    endResetModel();
    refilter();
}

void RulesModel::setFilterText(const QString &t)
{
    if (t == m_text)
        return;
    m_text = t;
    emit filterChanged();
    refilter();
}

void RulesModel::setFilterType(const QString &t)
{
    if (t == m_type)
        return;
    m_type = t;
    emit filterChanged();
    refilter();
}

void RulesModel::refilter()
{
    beginResetModel();
    m_rows.clear();
    const QString q = m_text.trimmed().toLower();
    for (int i = 0; i < m_rules.size(); ++i) {
        const QVariantMap r = m_rules[i].toMap();
        if (!m_type.isEmpty() && r.value(u"type"_s).toString() != m_type)
            continue;
        if (!q.isEmpty()) {
            const QString hay = (r.value(u"type"_s).toString() + u' ' + r.value(u"value"_s).toString() + u' '
                                 + r.value(u"comment"_s).toString() + u' ' + r.value(u"action"_s).toString())
                                    .toLower();
            if (!hay.contains(q))
                continue;
        }
        m_rows << i;
    }
    endResetModel();
    emit countsChanged();
}

int RulesModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : m_rows.size();
}

QString RulesModel::noteFor(const QVariantMap &rule, bool *warn) const
{
    *warn = false;
    if (rule.value(u"type"_s).toString() != u"country"_s)
        return {};
    const QString cc = rule.value(u"value"_s).toString().toUpper();
    const QVariantList countries = m_status.value(u"geoip"_s).toMap().value(u"countries"_s).toList();
    for (const QVariant &v : countries) {
        const QVariantMap c = v.toMap();
        if (c.value(u"code"_s).toString().toUpper() != cc)
            continue;
        if (c.value(u"missing"_s).toBool()) {
            *warn = true;
            return u"No GeoIP data yet — refresh in Settings"_s;
        }
        const QLocale loc;
        return u"%1 IPv4 · %2 IPv6 prefixes"_s.arg(loc.toString(c.value(u"v4_prefixes"_s).toInt()),
                                                   loc.toString(c.value(u"v6_prefixes"_s).toInt()));
    }
    return {};
}

QVariant RulesModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() >= m_rows.size())
        return {};
    const QVariantMap r = m_rules[m_rows[index.row()]].toMap();
    switch (role) {
    case TypeRole: return r.value(u"type"_s);
    case ValueRole: return r.value(u"value"_s);
    case ActionRole: return r.value(u"action"_s);
    case EnabledRole: return r.value(u"enabled"_s).toBool();
    case CommentRole: return r.value(u"comment"_s);
    case NoteRole:
    case WarnRole: {
        bool warn = false;
        const QString note = noteFor(r, &warn);
        return role == WarnRole ? QVariant(warn) : QVariant(note);
    }
    }
    return {};
}

QHash<int, QByteArray> RulesModel::roleNames() const
{
    return {{TypeRole, "type"}, {ValueRole, "value"}, {ActionRole, "action"}, {EnabledRole, "enabled"},
            {CommentRole, "comment"}, {NoteRole, "note"}, {WarnRole, "warn"}};
}

QVariantMap RulesModel::get(int row) const
{
    if (row < 0 || row >= m_rows.size())
        return {};
    return m_rules[m_rows[row]].toMap();
}

QVariantList RulesModel::parseImport(const QString &json, QString *error)
{
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(json.toUtf8(), &pe);
    if (pe.error != QJsonParseError::NoError) {
        if (error)
            *error = u"Not a JSON file: %1"_s.arg(pe.errorString());
        return {};
    }
    QJsonArray arr = doc.isArray() ? doc.array() : doc.object().value(u"rules"_s).toArray();
    QVariantList out;
    for (const QJsonValue &v : arr) {
        QJsonObject o = v.toObject();
        if (!o.contains(u"type"_s) || !o.contains(u"value"_s) || !o.contains(u"action"_s)) {
            if (error)
                *error = u"Every rule needs a type, a value and an action."_s;
            return {};
        }
        if (!o.contains(u"enabled"_s))
            o.insert(u"enabled"_s, true);
        out << o.toVariantMap();
    }
    if (out.isEmpty() && error)
        *error = u"The file contains no rules."_s;
    return out;
}

static QString keyOf(const QVariantMap &r)
{
    return r.value(u"type"_s).toString() + u':' + r.value(u"value"_s).toString().toLower();
}

QVariantMap RulesModel::importPreview(const QString &json, const QVariantList &current)
{
    QString err;
    const QVariantList rules = parseImport(json, &err);
    QVariantMap counts;
    QSet<QString> have;
    for (const QVariant &v : current)
        have.insert(keyOf(v.toMap()));
    int dup = 0;
    for (const QVariant &v : rules) {
        const QVariantMap r = v.toMap();
        const QString t = r.value(u"type"_s).toString();
        counts[t] = counts.value(t).toInt() + 1;
        if (have.contains(keyOf(r)))
            ++dup;
    }
    return {{u"error"_s, err}, {u"rules"_s, rules}, {u"count"_s, rules.size()}, {u"byType"_s, counts},
            {u"duplicates"_s, dup}};
}

QVariantList RulesModel::merged(const QVariantList &current, const QVariantList &imported)
{
    QVariantList out = current;
    QHash<QString, int> at;
    for (int i = 0; i < out.size(); ++i)
        at.insert(keyOf(out[i].toMap()), i);
    for (const QVariant &v : imported) {
        const QString k = keyOf(v.toMap());
        if (at.contains(k)) {
            out[at.value(k)] = v;
        } else {
            at.insert(k, out.size());
            out << v;
        }
    }
    return out;
}

QString RulesModel::exportJson(const QVariantList &rules)
{
    const QJsonObject o{{u"rules"_s, QJsonArray::fromVariantList(rules)}};
    return QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Indented));
}
