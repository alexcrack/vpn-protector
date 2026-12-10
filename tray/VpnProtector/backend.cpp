#include "backend.h"

#include <QClipboard>
#include <QCoreApplication>
#include <QDateTime>
#include <QFile>
#include <QGuiApplication>
#include <QJSEngine>
#include <QQmlEngine>
#include <QSysInfo>
#include <QUrl>

#include "notifier.h"
#include "trayicon.h"

using namespace Qt::StringLiterals;

static constexpr qint64 BlockingWindowMs = 60 * 1000; // "blocking now" icon
static constexpr qint64 HourMs = 60 * 60 * 1000;

Backend::Backend(const Options &o, QObject *parent)
    : QObject(parent),
      m_daemon(new Daemon(o.system, this)),
      m_rules(new RulesModel(this)),
      m_apps(new AppsModel(this)),
      m_log(new LogModel(this)),
      m_settings(new TraySettings(o.settingsFile, o.autostartDir, this)),
      m_notifier(new Notifier(o.session, this))
{
    m_clock.start();
    m_entries.load(o.dataDirs);
    m_apps->setEntries(&m_entries);

    connect(m_daemon, &Daemon::statusChanged, this, &Backend::onStatus);
    connect(m_daemon, &Daemon::configChanged, this, [this] {
        m_rules->reset(m_daemon->config(), m_daemon->status());
        m_apps->setConfig(m_daemon->config());
    });
    connect(m_daemon, &Daemon::runningChanged, this, &Backend::onRunning);
    connect(m_daemon, &Daemon::canModifyChanged, this, &Backend::updateTray);
    connect(m_daemon, &Daemon::eventReceived, m_log, &LogModel::append);
    connect(m_daemon, &Daemon::eventsReset, m_log, &LogModel::clear);
    connect(m_daemon, &Daemon::blocked, this, &Backend::onBlocked);
    connect(m_daemon, &Daemon::processesReady, m_apps, &AppsModel::setProcesses);
    connect(m_daemon, &Daemon::actionFailed, this, [this](const QString &e) { emit toast(e, true); });
    connect(m_notifier, &Notifier::actionInvoked, this, &Backend::onNoteAction);

    // The "blocking now" state ends a minute after the last report.
    m_blockTimer.setSingleShot(true);
    connect(&m_blockTimer, &QTimer::timeout, this, [this] {
        updateTray();
        emit blocksChanged();
    });
    m_procTimer.setInterval(5000);
    connect(&m_procTimer, &QTimer::timeout, m_daemon, &Daemon::listProcesses);

    if (o.tray) {
        m_tray = new TrayIcon(this);
        connect(m_tray, &TrayIcon::activated, this, [this] { emit showWindow(QString()); });
        connect(m_tray, &TrayIcon::logRequested, this, [this] { emit showWindow(u"log"_s); });
        connect(m_tray, &TrayIcon::addDomainRequested, this, &Backend::addDomainRequested);
        connect(m_tray, &TrayIcon::enabledToggled, this, [this](bool on) { m_daemon->setEnabled(on, Daemon::Done{}); });
        connect(m_tray, &TrayIcon::quitRequested, this, &Backend::quit);
    }
    m_wasRunning = m_daemon->running();
    m_daemon->listProcesses();
    updateTray();
    // Startup is over once the first status arrived (or the daemon is gone).
    QTimer::singleShot(3000, this, [this] { m_startup = false; });
}

Backend::~Backend() = default;

Backend *Backend::create(QQmlEngine *, QJSEngine *)
{
    QJSEngine::setObjectOwnership(s_instance, QJSEngine::CppOwnership);
    return s_instance;
}

QString Backend::version() { return QStringLiteral(VPN_PROTECTOR_TRAY_VERSION); }

QString Backend::systemInfo() const
{
    const QVariantMap st = m_daemon->status();
    QStringList l;
    l << u"vpn-protector-tray %1 (Qt %2)"_s.arg(version(), qtVersion());
    l << u"vpn-protectord %1"_s.arg(m_daemon->running() ? st.value(u"version"_s).toString() : u"not running"_s);
    l << u"OS: %1, kernel %2"_s.arg(QSysInfo::prettyProductName(), QSysInfo::kernelVersion());
    l << u"Desktop: %1 (%2)"_s.arg(qEnvironmentVariable("XDG_CURRENT_DESKTOP"), QGuiApplication::platformName());
    l << u"State: %1"_s.arg(summary());
    l << u"Can modify: %1"_s.arg(m_daemon->canModify() ? u"yes"_s : u"no"_s);
    const QStringList problems = st.value(u"problems"_s).toStringList();
    for (const QString &p : problems)
        l << u"Problem: "_s + p;
    return l.join(u'\n') + u'\n';
}

QString Backend::summary() const { return Policy::summary(m_daemon->running(), m_daemon->status()); }

int Backend::blockedLastHour() const
{
    const qint64 now = m_clock.elapsed();
    int n = 0;
    for (const auto &b : m_blocks)
        if (now - b.first < HourMs)
            n += b.second;
    return n;
}

QStringList Backend::recentBlocks() const
{
    const qint64 now = m_clock.elapsed();
    QStringList out;
    for (auto it = m_recent.crbegin(); it != m_recent.crend(); ++it)
        if (now - it->first < HourMs && !out.contains(it->second))
            out << it->second;
    return out;
}

void Backend::setAppsVisible(bool on)
{
    if (on == m_appsVisible)
        return;
    m_appsVisible = on;
    if (on) {
        m_daemon->listProcesses();
        m_procTimer.start();
    } else {
        m_procTimer.stop();
    }
    emit appsVisibleChanged();
}

void Backend::onStatus()
{
    const QVariantMap st = m_daemon->status();
    m_rules->reset(m_daemon->config(), st);
    const auto notes = Policy::statusNotes(m_lastStatus, st, m_daemon->config(),
                                           [this](const QString &a) { return m_apps->displayName(a); });
    for (const Policy::Note &n : notes)
        notify(n);
    m_lastStatus = st;
    updateTray();
}

void Backend::onRunning()
{
    const bool running = m_daemon->running();
    if (running != m_wasRunning && !m_startup)
        notify(Policy::daemonNote(running));
    m_wasRunning = running;
    if (!running)
        m_lastStatus.clear(); // the next status is a fresh start, not a change
    updateTray();
}

void Backend::onBlocked(const QVariantMap &report)
{
    const qint64 now = m_clock.elapsed();
    const bool isApp = report.value(u"kind"_s).toString() == u"app"_s;
    const QString id = report.value(u"app_id"_s).toString();
    const QString name = isApp ? m_apps->displayName(id.isEmpty() ? report.value(u"name"_s).toString() : id)
                               : report.value(u"name"_s).toString();
    m_blocks.append({now, report.value(u"count"_s).toInt()});
    m_recent.append({now, name});
    while (!m_blocks.isEmpty() && now - m_blocks.first().first > HourMs)
        m_blocks.removeFirst();
    while (m_recent.size() > 50)
        m_recent.removeFirst();
    m_lastBlockMs = now;
    m_blockTimer.start(BlockingWindowMs);
    emit blocksChanged();
    updateTray();
    if (m_settings->notifyBlocks()) {
        const Policy::Note n = Policy::blockNote(report, name);
        if (m_blockLimiter.allow(n.key, now))
            m_notifier->show(n);
    }
}

void Backend::notify(const Policy::Note &n)
{
    const bool on = n.kind == Policy::Note::Vpn       ? m_settings->notifyVpn()
                    : n.kind == Policy::Note::Problem ? m_settings->notifyProblems()
                                                      : m_settings->notifyBlocks();
    if (on)
        m_notifier->show(n);
}

void Backend::onNoteAction(const Policy::Note &note, const QString &action)
{
    if (action == u"route-direct"_s)
        routeDirect(note.data);
    else if (action == u"open-rules"_s)
        emit showWindow(u"rules"_s);
    else if (action == u"open-status"_s)
        emit showWindow(u"status"_s);
    else
        emit showWindow(note.kind == Policy::Note::Block ? u"rules"_s : u"status"_s);
}

void Backend::routeDirect(const QVariantMap &report)
{
    const QVariantList rules = report.value(u"rules"_s).toList();
    for (const QVariant &v : rules) {
        QVariantMap r = v.toMap();
        // Upsert keeps the type and value: the same rule, now direct.
        QVariantMap rule{{u"type"_s, r.value(u"type"_s)}, {u"value"_s, r.value(u"value"_s)},
                         {u"action"_s, u"direct"_s}, {u"enabled"_s, true}};
        const QString label = r.value(u"value"_s).toString();
        m_daemon->addRule(rule, [this, label](const QString &err) {
            emit toast(err.isEmpty() ? u"%1 is now routed direct"_s.arg(label) : err, !err.isEmpty());
        });
    }
}

void Backend::updateTray()
{
    const qint64 now = m_clock.elapsed();
    const bool blocking = m_lastBlockMs >= 0 && now - m_lastBlockMs < BlockingWindowMs;
    const auto state = Policy::iconState(m_daemon->running(), m_daemon->status(), blocking);
    m_iconState = state;
    if (m_tray) {
        QString tip = u"VPN Protector\n"_s + summary();
        if (blocking)
            tip += u"\nBlocking: "_s + recentBlocks().mid(0, 3).join(u", "_s);
        m_tray->update(state, summary(), tip, m_daemon->status().value(u"enabled"_s, true).toBool(),
                       m_daemon->running(), m_daemon->canModify());
    }
    emit stateChanged();
}

void Backend::copyText(const QString &text) const { QGuiApplication::clipboard()->setText(text); }

QString Backend::saveText(const QUrl &file, const QString &text) const
{
    QFile f(file.isLocalFile() ? file.toLocalFile() : file.toString());
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate))
        return f.errorString();
    f.write(text.toUtf8());
    return QString();
}

QString Backend::readText(const QUrl &file, QString *error) const
{
    QFile f(file.isLocalFile() ? file.toLocalFile() : file.toString());
    if (!f.open(QIODevice::ReadOnly)) {
        if (error)
            *error = f.errorString();
        return {};
    }
    return QString::fromUtf8(f.read(4 << 20));
}

QVariantMap Backend::importFile(const QUrl &file) const
{
    QString err;
    const QString text = readText(file, &err);
    if (!err.isEmpty())
        return {{u"error"_s, err}};
    QVariantMap p = RulesModel::importPreview(text, m_rules->all());
    p.insert(u"file"_s, file.fileName());
    return p;
}

void Backend::quit() { QCoreApplication::quit(); }
