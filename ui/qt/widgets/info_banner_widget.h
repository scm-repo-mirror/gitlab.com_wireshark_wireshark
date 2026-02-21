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
#include <QDate>
#include <QString>
#include <QList>
#include <QMap>
#include <QPair>
#include <QTimer>

enum BannerSlideType {
    BannerEvents,
    BannerSponsorship,
    BannerTips,
};

struct BannerSlide {
    BannerSlideType type;
    QString tag;              // type label shown as subheader, e.g. "Tip of the Day"
    QString title;            // main heading, e.g. "Quick Filter Shortcut"
    QString description;      // primary text shown in highlight box
    QString description_sub;  // secondary line in highlight box
    QString body_text;        // additional text below the highlight box
    QString button_label;     // action button text, e.g. "More Tips"
    QString url;              // click/button target
    QString image;            // banner image filename, resolved under :/json/banners/
    QDate date_from;          // slide visible from this date (inclusive), invalid = always
    QDate date_until;         // slide visible until this date (inclusive), invalid = always
};

class InfoBannerWidget : public QFrame {
    Q_OBJECT
public:
    explicit InfoBannerWidget(QWidget *parent = nullptr);

    void updateStyleSheets();
    void setCompactMode(bool compact);
    bool isCompactMode() const;
    void setSlideTypeVisible(BannerSlideType type, bool visible);
    void applySlideFilter();

    QSize sizeHint() const override;

protected:
    void paintEvent(QPaintEvent *event) override;
    void mousePressEvent(QMouseEvent *event) override;
    void mouseMoveEvent(QMouseEvent *event) override;

private:
    QList<BannerSlide> all_slides_;
    QList<BannerSlide> slides_;
    int current_slide_;
    bool compact_mode_;
    QMap<BannerSlideType, bool> slide_type_visible_;
    QTimer *auto_advance_timer_;

    void setupSlides();
    void loadSlidesFromResource(const QString &resource_path);
    void advanceSlide();
    static QPair<QColor, QColor> gradientForType(BannerSlideType type);
    int dotHitTest(const QPoint &pos) const;
    QRect dotRect(int index) const;
    QRect buttonRect() const;

    // Layout constants
    static constexpr int kCardWidth = 300;
    static constexpr int kCardHeight = 360;
    static constexpr int kCardHeightCompact = 180;
    static constexpr int kIllustrationHeight = 120;
    static constexpr int kContentLeftMargin = 16;
    static constexpr int kContentRightMargin = 16;
    static constexpr int kDotRadius = 4;
    static constexpr int kDotSpacing = 12;
    static constexpr int kDotBottomMargin = 14;
    static constexpr int kAutoAdvanceMs = 10000;
};

#endif // INFO_BANNER_WIDGET_H
