// Apps page: menu apps (.desktop files → desktop:<id> rules) or running
// programs (ListProcesses → program name / script: rules), each with its
// current rule and live routing.
#pragma once

#include <QAbstractListModel>
#include <QVariantMap>
#include <QtQmlIntegration/qqmlintegration.h>

#include "desktopentries.h"

class AppsModel : public QAbstractListModel
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("Use Backend.apps")
    Q_PROPERTY(bool running READ showRunning WRITE setShowRunning NOTIFY modeChanged)
    Q_PROPERTY(QString search READ search WRITE setSearch NOTIFY searchChanged)
    Q_PROPERTY(int count READ rowCount NOTIFY rowsChanged)

public:
    enum Role { NameRole = Qt::UserRole + 1, DetailRole, IconRole, RuleValueRole, RouteRole, LiveRole, LiveVpnRole };

    explicit AppsModel(QObject *parent = nullptr);

    void setEntries(const DesktopEntries *entries);
    void setProcesses(const QVariantList &processes);
    void setConfig(const QVariantMap &config);

    int rowCount(const QModelIndex &parent = {}) const override;
    QVariant data(const QModelIndex &index, int role) const override;
    QHash<int, QByteArray> roleNames() const override;

    bool showRunning() const { return m_running; }
    void setShowRunning(bool on);
    QString search() const { return m_search; }
    void setSearch(const QString &s);

    // Display name for an app rule value or Blocked report (desktop entry
    // name when known).
    QString displayName(const QString &appIdOrRule) const;

    struct Row {
        QString name, detail, icon, ruleValue, route, live;
        bool liveVpn = false;
        bool operator==(const Row &) const = default;
    };
    // Exposed for tests.
    static QString ruleValueForProcess(const QVariantMap &p);
    const QList<Row> &rows() const { return m_rows; }

signals:
    void modeChanged();
    void searchChanged();
    void rowsChanged();

private:
    // reset: the user changed the view (mode, search): start from the top.
    // Otherwise rows are updated in place so the list keeps its scroll
    // position across process refreshes.
    void rebuild(bool reset = false);
    QList<Row> computeRows() const;
    void applyRows(const QList<Row> &rows);
    QString defaultRoute() const;

    const DesktopEntries *m_entries = nullptr;
    QVariantList m_processes;
    QVariantMap m_config;
    QList<Row> m_rows;
    bool m_running = false;
    QString m_search;
};
