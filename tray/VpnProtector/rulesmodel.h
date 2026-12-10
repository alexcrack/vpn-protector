// The config's rules as a filterable list (Rules page).
#pragma once

#include <QAbstractListModel>
#include <QVariantMap>
#include <QtQmlIntegration/qqmlintegration.h>

class RulesModel : public QAbstractListModel
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("Use Backend.rules")
    Q_PROPERTY(QString filterText READ filterText WRITE setFilterText NOTIFY filterChanged)
    // "" (all), "domain", "cidr", "country", "app"
    Q_PROPERTY(QString filterType READ filterType WRITE setFilterType NOTIFY filterChanged)
    Q_PROPERTY(int totalCount READ totalCount NOTIFY countsChanged)
    Q_PROPERTY(int count READ rowCount NOTIFY countsChanged)

public:
    enum Role { TypeRole = Qt::UserRole + 1, ValueRole, ActionRole, EnabledRole, CommentRole, NoteRole, WarnRole };
    Q_ENUM(Role)

    explicit RulesModel(QObject *parent = nullptr);

    // config: GetConfig as a map; status: for GeoIP notes on country rules.
    void reset(const QVariantMap &config, const QVariantMap &status);

    int rowCount(const QModelIndex &parent = {}) const override;
    QVariant data(const QModelIndex &index, int role) const override;
    QHash<int, QByteArray> roleNames() const override;

    QString filterText() const { return m_text; }
    void setFilterText(const QString &t);
    QString filterType() const { return m_type; }
    void setFilterType(const QString &t);
    int totalCount() const { return m_rules.size(); }

    Q_INVOKABLE QVariantMap get(int row) const;
    // All rules (for export).
    Q_INVOKABLE QVariantList all() const { return m_rules; }

    // Parses an exported/imported rules file: {"rules":[…]} or a bare array.
    // Returns the rules, or sets *error.
    static QVariantList parseImport(const QString &json, QString *error = nullptr);
    Q_INVOKABLE static QVariantMap importPreview(const QString &json, const QVariantList &current);
    // merge: imported rules replace existing ones with the same type and value.
    Q_INVOKABLE static QVariantList merged(const QVariantList &current, const QVariantList &imported);
    Q_INVOKABLE static QString exportJson(const QVariantList &rules);

signals:
    void filterChanged();
    void countsChanged();

private:
    void refilter();
    QString noteFor(const QVariantMap &rule, bool *warn) const;

    QVariantList m_rules;
    QVariantMap m_status;
    QList<int> m_rows; // indexes into m_rules after filtering
    QString m_text, m_type;
};
