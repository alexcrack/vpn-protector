// image://icon/<name>: icons from the desktop's icon theme (or an absolute
// path), for menu apps in QML.
#pragma once

#include <QQuickImageProvider>

class ThemeIconProvider : public QQuickImageProvider
{
public:
    ThemeIconProvider() : QQuickImageProvider(QQuickImageProvider::Pixmap) {}
    QPixmap requestPixmap(const QString &id, QSize *size, const QSize &requestedSize) override;
};
