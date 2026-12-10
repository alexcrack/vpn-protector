#include "trayicon.h"

#include <QGuiApplication>
#include <QMenu>
#include <QPalette>
#include <QSystemTrayIcon>

#include "iconrenderer.h"

using namespace Qt::StringLiterals;

TrayIcon::TrayIcon(QObject *parent) : QObject(parent), m_tray(new QSystemTrayIcon(this)), m_menu(new QMenu)
{
    m_status = m_menu->addAction(u"Daemon not running"_s);
    m_status->setEnabled(false);
    m_menu->addSeparator();
    m_enabled = m_menu->addAction(u"Rerouting enabled"_s);
    m_enabled->setCheckable(true);
    connect(m_enabled, &QAction::triggered, this, &TrayIcon::enabledToggled);
    m_addDomain = m_menu->addAction(QIcon::fromTheme(u"list-add"_s), u"Add domain…"_s);
    connect(m_addDomain, &QAction::triggered, this, &TrayIcon::addDomainRequested);
    m_log = m_menu->addAction(QIcon::fromTheme(u"view-list-text"_s), u"Open log"_s);
    connect(m_log, &QAction::triggered, this, &TrayIcon::logRequested);
    m_menu->addSeparator();
    connect(m_menu->addAction(u"Open window"_s), &QAction::triggered, this, &TrayIcon::activated);
    connect(m_menu->addAction(QIcon::fromTheme(u"application-exit"_s), u"Quit"_s), &QAction::triggered, this,
            &TrayIcon::quitRequested);
    m_tray->setContextMenu(m_menu);
    connect(m_tray, &QSystemTrayIcon::activated, this, [this](QSystemTrayIcon::ActivationReason r) {
        if (r == QSystemTrayIcon::Trigger)
            emit activated();
    });
    m_tray->setIcon(IconRenderer::trayIcon(m_state, qGuiApp->palette().color(QPalette::WindowText)));
    m_tray->setToolTip(u"VPN Protector"_s);
    m_tray->show();
}

TrayIcon::~TrayIcon() { delete m_menu; }

void TrayIcon::update(Policy::IconState state, const QString &summary, const QString &tooltip, bool enabled,
                      bool running, bool canModify)
{
    const QColor fg = qGuiApp->palette().color(QPalette::WindowText);
    if (state != m_state || fg != m_fg) {
        m_state = state, m_fg = fg;
        m_tray->setIcon(IconRenderer::trayIcon(state, fg));
    }
    m_tray->setToolTip(tooltip);
    m_status->setText(running && !canModify ? u"Join the vpn-protector group to change settings"_s : summary);
    m_enabled->setChecked(enabled);
    m_enabled->setEnabled(running && canModify);
    m_addDomain->setEnabled(running && canModify);
    m_log->setEnabled(true);
}
