// The shield-with-bolt icon (docs/PLAN.md §9): the app icon and the tray
// icon states, drawn from SVG.
#pragma once

#include <QColor>
#include <QIcon>
#include <QImage>

#include "policy.h"

namespace IconRenderer {

inline constexpr auto ShieldPath = "M12 2.5l8 3v6c0 5-3.5 8.6-8 10-4.5-1.4-8-5-8-10v-6z";
inline constexpr auto BoltPath = "M13.3 6.2L8.4 13h3.2l-1 4.8 4.9-6.9h-3.3z";

// SVG of a tray state: outline shield and bolt in fg, a coloured state mark.
QByteArray traySvg(Policy::IconState state, const QColor &fg);
// SVG of the app icon: white shield, accent bolt on an accent rounded square.
QByteArray appSvg();

QImage render(const QByteArray &svg, int size);
QIcon trayIcon(Policy::IconState state, const QColor &fg);
QIcon appIcon();

} // namespace IconRenderer
