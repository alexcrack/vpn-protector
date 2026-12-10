// Daemon events (GetEvents backfill + Event signal), filterable (Log page).
#pragma once

#include <QAbstractListModel>
#include <QDateTime>
#include <QVariantMap>
#include <QtQmlIntegration/qqmlintegration.h>

class LogModel : public QAbstractListModel
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("Use Backend.log")
    // "" (all), "info", "warn", "error"
    Q_PROPERTY(QString level READ level WRITE setLevel NOTIFY filterChanged)
    Q_PROPERTY(QString search READ search WRITE setSearch NOTIFY filterChanged)
    Q_PROPERTY(int count READ rowCount NOTIFY countChanged)

public:
    enum Role { TimeRole = Qt::UserRole + 1, LevelRole, MessageRole, AttrsRole };
    static constexpr int MaxEvents = 1000; // the daemon keeps as many

    explicit LogModel(QObject *parent = nullptr);

    void append(const QVariantMap &event);
    void clear();

    int rowCount(const QModelIndex &parent = {}) const override;
    QVariant data(const QModelIndex &index, int role) const override;
    QHash<int, QByteArray> roleNames() const override;

    QString level() const { return m_level; }
    void setLevel(const QString &l);
    QString search() const { return m_search; }
    void setSearch(const QString &s);

    // The visible events as text (Copy / Save as).
    Q_INVOKABLE QString text() const;

    // "warn"/"warning"/"WARN" → "warn"; anything unknown → "info".
    static QString normalLevel(const QString &l);
    static QString attrsText(const QVariantMap &attrs);

signals:
    void filterChanged();
    void countChanged();

private:
    struct Entry {
        QDateTime time;
        QString level, message, attrs;
    };
    bool matches(const Entry &e) const;
    void refilter();

    QList<Entry> m_all;   // oldest first
    QList<int> m_rows;    // newest first, filtered
    QString m_level, m_search;
};
