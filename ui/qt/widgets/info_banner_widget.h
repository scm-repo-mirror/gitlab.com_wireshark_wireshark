/** @file
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef INFO_BANNER_WIDGET_H
#define INFO_BANNER_WIDGET_H

#include <QFrame>
#include <QColor>
#include <QString>
#include <QList>
#include <QPair>
#include <QTimer>

enum BannerSlideType {
    BannerEvents,
    BannerSponsorship,
    BannerTips,
};

struct BannerSlide {
    BannerSlideType type;
    QString tag;            // e.g. "Conference", "Sponsors", "Tip of the Day"
    QString title;          // e.g. "SharkFest'26 US"
    QString subtitle;       // e.g. "Nashville, Tennessee"
    QString date;           // e.g. "June 18-23, 2026"
    QString url;            // click target
};

class InfoBannerWidget : public QFrame {
    Q_OBJECT
public:
    explicit InfoBannerWidget(QWidget *parent = nullptr);

    void updateStyleSheets();

protected:
    void paintEvent(QPaintEvent *event) override;
    void mousePressEvent(QMouseEvent *event) override;
    void mouseMoveEvent(QMouseEvent *event) override;

private:
    QList<BannerSlide> slides_;
    int current_slide_;
    QTimer *auto_advance_timer_;

    void setupSlides();
    void advanceSlide();
    static QPair<QColor, QColor> gradientForType(BannerSlideType type);
    int dotHitTest(const QPoint &pos) const;
    QRect dotRect(int index) const;

    // Layout constants
    static constexpr int kDotRadius = 4;
    static constexpr int kDotSpacing = 12;
    static constexpr int kDotBottomMargin = 16;
    static constexpr int kContentLeftMargin = 20;
    static constexpr int kContentTopMargin = 20;
    static constexpr int kAutoAdvanceMs = 8000;
};

#endif // INFO_BANNER_WIDGET_H
