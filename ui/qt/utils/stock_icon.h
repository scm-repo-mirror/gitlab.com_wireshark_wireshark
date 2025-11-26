/** @file
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef STOCK_ICON_H
#define STOCK_ICON_H

#include <QIcon>
#include <QString>

/** @file
 *  Goal: Beautiful icons appropriate for each of our supported platforms.
 */

// Icon name constants for consistency and type safety
namespace StockIconNames
{
// Standard FreeDesktop icon names
static constexpr const char *DocumentOpen = "document-open";
static constexpr const char *EditClear = "edit-clear";
static constexpr const char *EditFind = "edit-find";
static constexpr const char *Folder = "folder";
static constexpr const char *GoFirst = "go-first";
static constexpr const char *GoJump = "go-jump";
static constexpr const char *GoLast = "go-last";
static constexpr const char *GoNext = "go-next";
static constexpr const char *GoPrevious = "go-previous";
static constexpr const char *MediaPlaybackPause = "media-playback-pause";
static constexpr const char *MediaPlaybackStart = "media-playback-start";
static constexpr const char *MediaPlaybackStop = "media-playback-stop";
static constexpr const char *TextXGeneric = "text-x-generic";
static constexpr const char *ViewRefresh = "view-refresh";

// Custom Wireshark icon names
static constexpr const char *CaptureFileClose = "x-capture-file-close";
static constexpr const char *CaptureFileSave = "x-capture-file-save";
static constexpr const char *CaptureOptions = "x-capture-options";
static constexpr const char *CaptureRestart = "x-capture-restart";
static constexpr const char *CaptureStart = "x-capture-start";
static constexpr const char *CaptureStop = "x-capture-stop";
static constexpr const char *StayLast = "x-stay-last";
} // namespace StockIconNames

// Supported standard names:
// document-open

// Supported custom names (see images/toolbar):
// x-capture-file-close
// x-capture-file-save

class StockIcon : public QIcon
{
public:
    explicit StockIcon(const QString icon_name);

    static QIcon colorIcon(const QRgb bg_color, const QRgb fg_color, const QString glyph = QString());
    static QIcon colorIconTriangle(const QRgb bg_color, const QRgb fg_color);
    static QIcon colorIconCross(const QRgb bg_color, const QRgb fg_color);
    static QIcon colorIconCircle(const QRgb bg_color, const QRgb fg_color);

private:
    void fillIconNameMap();
};

#endif // STOCK_ICON_H
