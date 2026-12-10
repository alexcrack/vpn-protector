#include "themeiconprovider.h"

#include <QFileInfo>
#include <QIcon>
#include <QUrl>

#include "iconrenderer.h"

using namespace Qt::StringLiterals;

QPixmap ThemeIconProvider::requestPixmap(const QString &rawId, QSize *size, const QSize &requestedSize)
{
    const QString id = QUrl::fromPercentEncoding(rawId.toUtf8());
    const int side = requestedSize.width() > 0 ? requestedSize.width() : 32;
    QIcon icon;
    if (id == u"vpn-protector"_s)
        icon = IconRenderer::appIcon();
    else if (id.startsWith(u'/') && QFileInfo::exists(id))
        icon = QIcon(id);
    else
        icon = QIcon::fromTheme(id);
    QPixmap pm = icon.isNull() ? QPixmap() : icon.pixmap(side, side);
    if (pm.isNull()) { // no such icon: 1×1 transparent, the view shows a letter tile
        pm = QPixmap(1, 1);
        pm.fill(Qt::transparent);
    }
    if (size)
        *size = pm.size();
    return pm;
}
