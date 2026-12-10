#include "iconrenderer.h"

#include <QPainter>
#include <QSvgRenderer>

using namespace Qt::StringLiterals;

namespace IconRenderer {

QByteArray traySvg(Policy::IconState state, const QColor &fg)
{
    QString color, glyph, slash;
    double opacity = 1.0;
    switch (state) {
    case Policy::IconState::VpnUp:
        color = u"#16a34a"_s, glyph = u"M15.6 18.1l1.6 1.5 3-3.2"_s;
        break;
    case Policy::IconState::VpnDown:
        color = u"#ea580c"_s, glyph = u"M18 15.3v2.6M18 20.3v.1"_s;
        break;
    case Policy::IconState::Disabled:
        color = u"#6b7280"_s, glyph = u"M16.8 16v4M19.2 16v4"_s, opacity = 0.5;
        break;
    case Policy::IconState::Blocking:
        color = u"#dc2626"_s, glyph = u"M16.1 16.1l3.8 3.8M19.9 16.1l-3.8 3.8"_s;
        break;
    case Policy::IconState::DaemonDown:
        slash = u"M3.5 3.5l17 17"_s, opacity = 0.45;
        break;
    }
    const QString f = fg.name();
    QString svg = uR"(<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">)"_s
                  + uR"(<path d="%1" fill="none" stroke="%2" stroke-width="1.9" stroke-linejoin="round" opacity="%3"/>)"_s
                        .arg(QLatin1StringView(ShieldPath), f).arg(opacity)
                  + uR"(<path d="%1" fill="%2" opacity="%3"/>)"_s.arg(QLatin1StringView(BoltPath), f).arg(opacity);
    if (!slash.isEmpty())
        svg += uR"(<path d="%1" stroke="%2" stroke-width="2" stroke-linecap="round"/>)"_s.arg(slash, f);
    if (!color.isEmpty())
        svg += uR"(<circle cx="18" cy="18" r="5.5" fill="%1"/>)"_s.arg(color)
               + uR"(<path d="%1" fill="none" stroke="#fff" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>)"_s
                     .arg(glyph);
    svg += u"</svg>"_s;
    return svg.toUtf8();
}

QByteArray appSvg()
{
    return uR"(<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">)"
           uR"(<rect x="0.5" y="0.5" width="23" height="23" rx="5.5" fill="#4f46e5"/>)"
           uR"svg(<g transform="translate(2.4 2.4) scale(0.8)"><path d="%1" fill="#fff"/><path d="%2" fill="#4f46e5"/></g></svg>)svg"_s
        .arg(QLatin1StringView(ShieldPath), QLatin1StringView(BoltPath))
        .toUtf8();
}

QImage render(const QByteArray &svg, int size)
{
    QImage img(size, size, QImage::Format_ARGB32_Premultiplied);
    img.fill(Qt::transparent);
    QSvgRenderer r(svg);
    QPainter p(&img);
    p.setRenderHint(QPainter::Antialiasing);
    r.render(&p);
    return img;
}

QIcon trayIcon(Policy::IconState state, const QColor &fg)
{
    const QByteArray svg = traySvg(state, fg);
    QIcon icon;
    for (int s : {16, 22, 24, 32, 48, 64})
        icon.addPixmap(QPixmap::fromImage(render(svg, s)));
    return icon;
}

QIcon appIcon()
{
    const QByteArray svg = appSvg();
    QIcon icon;
    for (int s : {16, 22, 24, 32, 48, 64, 128, 256})
        icon.addPixmap(QPixmap::fromImage(render(svg, s)));
    return icon;
}

} // namespace IconRenderer
