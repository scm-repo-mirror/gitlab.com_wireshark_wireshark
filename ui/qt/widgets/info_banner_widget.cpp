/* info_banner_widget.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <ui/qt/widgets/info_banner_widget.h>

#include <QPainter>
#include <QLinearGradient>
#include <QMouseEvent>
#include <QDesktopServices>
#include <QUrl>
#include <QFont>
#include <QFontMetrics>
#include <QtMath>

InfoBannerWidget::InfoBannerWidget(QWidget *parent) :
    QFrame(parent)
    , current_slide_(0)
    , auto_advance_timer_(new QTimer(this))
{
    setupSlides();

    setMouseTracking(true);
    setCursor(Qt::PointingHandCursor);
    setFrameShape(QFrame::NoFrame);

    connect(auto_advance_timer_, &QTimer::timeout, this, &InfoBannerWidget::advanceSlide);
    auto_advance_timer_->start(kAutoAdvanceMs);
}

QPair<QColor, QColor> InfoBannerWidget::gradientForType(BannerSlideType type)
{
    switch (type) {
    case BannerEvents:
        return { QColor(0x1a, 0x4a, 0x6e), QColor(0x23, 0x4d, 0x6e) };
    case BannerSponsorship:
        return { QColor(0x2d, 0x4a, 0x3e), QColor(0x1e, 0x3a, 0x32) };
    case BannerTips:
        return { QColor(0x4a, 0x3d, 0x6e), QColor(0x3a, 0x2d, 0x5e) };
    }
    return { QColor(0x33, 0x33, 0x33), QColor(0x22, 0x22, 0x22) };
}

void InfoBannerWidget::setupSlides()
{
    slides_ = {
        {
            BannerEvents,
            tr("Conference"),
            tr("SharkFest'26 US"),
            tr("Nashville, Tennessee"),
            tr("June 18-23, 2026"),
            QStringLiteral("https://sharkfest.wireshark.org/sfus/")
        },
        {
            BannerSponsorship,
            tr("Sponsors"),
            tr("Support Wireshark"),
            tr("Help keep Wireshark free and open source"),
            tr("Become a sponsor today"),
            QStringLiteral("https://wiresharkfoundation.org/donate/")
        },
        {
            BannerTips,
            tr("Tip of the Day"),
            tr("Display Filters"),
            tr("Use the expression builder to craft complex filters"),
            tr("Try: tcp.analysis.flags"),
            QStringLiteral("https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html")
        }
    };
}

void InfoBannerWidget::advanceSlide()
{
    if (slides_.isEmpty()) return;
    current_slide_ = (current_slide_ + 1) % slides_.size();
    update();
}

void InfoBannerWidget::updateStyleSheets()
{
    // Gradient backgrounds are self-contained; no palette dependency.
    // Trigger a repaint in case the widget needs visual refresh.
    update();
}

void InfoBannerWidget::paintEvent(QPaintEvent * /* event */)
{
    if (slides_.isEmpty()) return;

    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);

    const BannerSlide &slide = slides_[current_slide_];
    const QRectF r = rect();

    // --- Background gradient at 145 degrees ---
    // Convert CSS angle (145deg, measured clockwise from top) to gradient endpoints
    double angle_rad = qDegreesToRadians(145.0);
    double cx = r.width() / 2.0;
    double cy = r.height() / 2.0;
    double dx = qCos(angle_rad - M_PI / 2.0) * r.width();
    double dy = qSin(angle_rad - M_PI / 2.0) * r.height();

    QPair<QColor, QColor> colors = gradientForType(slide.type);

    QLinearGradient gradient(
        QPointF(cx - dx / 2.0, cy - dy / 2.0),
        QPointF(cx + dx / 2.0, cy + dy / 2.0)
    );
    gradient.setColorAt(0, colors.first);
    gradient.setColorAt(1, colors.second);

    painter.setPen(Qt::NoPen);
    painter.setBrush(gradient);
    painter.drawRoundedRect(r, 6, 6);

    // --- Tag pill ---
    QFont tag_font = font();
    tag_font.setPixelSize(10);
    tag_font.setBold(true);
    tag_font.setCapitalization(QFont::AllUppercase);
    painter.setFont(tag_font);

    QString tag_text = slide.tag.toUpper();
    QFontMetrics tag_fm(tag_font);
    int tag_text_width = tag_fm.horizontalAdvance(tag_text);
    int pill_h = tag_fm.height() + 6;
    int pill_w = tag_text_width + 16;
    QRectF pill_rect(kContentLeftMargin, kContentTopMargin, pill_w, pill_h);

    painter.setBrush(QColor(255, 255, 255, 50));
    painter.setPen(Qt::NoPen);
    painter.drawRoundedRect(pill_rect, pill_h / 2.0, pill_h / 2.0);

    painter.setPen(QColor(255, 255, 255, 220));
    painter.drawText(pill_rect, Qt::AlignCenter, tag_text);

    // --- Title ---
    QFont title_font = font();
    title_font.setPixelSize(16);
    title_font.setBold(true);
    painter.setFont(title_font);
    painter.setPen(Qt::white);

    int text_y = kContentTopMargin + pill_h + 14;
    QRectF title_rect(kContentLeftMargin, text_y, r.width() - kContentLeftMargin * 2, 22);
    painter.drawText(title_rect, Qt::AlignLeft | Qt::AlignVCenter, slide.title);

    // --- Subtitle ---
    QFont sub_font = font();
    sub_font.setPixelSize(12);
    painter.setFont(sub_font);
    painter.setPen(QColor(255, 255, 255, 217)); // ~85% opacity

    text_y += 26;
    QRectF sub_rect(kContentLeftMargin, text_y, r.width() - kContentLeftMargin * 2, 18);
    painter.drawText(sub_rect, Qt::AlignLeft | Qt::AlignVCenter, slide.subtitle);

    // --- Date / info line ---
    QFont date_font = font();
    date_font.setPixelSize(11);
    painter.setFont(date_font);
    painter.setPen(QColor(255, 255, 255, 166)); // ~65% opacity

    text_y += 20;
    QRectF date_rect(kContentLeftMargin, text_y, r.width() - kContentLeftMargin * 2, 16);
    painter.drawText(date_rect, Qt::AlignLeft | Qt::AlignVCenter, slide.date);

    // --- Navigation dots ---
    int num_slides = static_cast<int>(slides_.size());
    int total_dots_width = num_slides * (kDotRadius * 2) + (num_slides - 1) * (kDotSpacing - kDotRadius * 2);
    int dots_x = static_cast<int>((r.width() - total_dots_width) / 2);
    int dots_y = static_cast<int>(r.height()) - kDotBottomMargin;

    for (int i = 0; i < num_slides; ++i) {
        QRectF dot(dots_x + i * kDotSpacing, dots_y - kDotRadius, kDotRadius * 2, kDotRadius * 2);
        if (i == current_slide_) {
            painter.setBrush(QColor(255, 255, 255, 230));
        } else {
            painter.setBrush(QColor(255, 255, 255, 100));
        }
        painter.setPen(Qt::NoPen);
        painter.drawEllipse(dot);
    }
}

QRect InfoBannerWidget::dotRect(int index) const
{
    const QRectF r = rect();
    int num_slides = static_cast<int>(slides_.size());
    int total_dots_width = num_slides * (kDotRadius * 2) + (num_slides - 1) * (kDotSpacing - kDotRadius * 2);
    int dots_x = static_cast<int>((r.width() - total_dots_width) / 2);
    int dots_y = static_cast<int>(r.height()) - kDotBottomMargin;

    int hit_margin = 6;
    return QRect(
        dots_x + index * kDotSpacing - hit_margin,
        dots_y - kDotRadius - hit_margin,
        kDotRadius * 2 + hit_margin * 2,
        kDotRadius * 2 + hit_margin * 2
    );
}

int InfoBannerWidget::dotHitTest(const QPoint &pos) const
{
    int num_slides = static_cast<int>(slides_.size());
    for (int i = 0; i < num_slides; ++i) {
        if (dotRect(i).contains(pos)) {
            return i;
        }
    }
    return -1;
}

void InfoBannerWidget::mousePressEvent(QMouseEvent *event)
{
    if (event->button() != Qt::LeftButton) {
        QFrame::mousePressEvent(event);
        return;
    }

    int dot_index = dotHitTest(event->pos());
    if (dot_index >= 0 && dot_index != current_slide_) {
        current_slide_ = dot_index;
        auto_advance_timer_->start(kAutoAdvanceMs); // reset timer
        update();
        return;
    }

    // Click anywhere else opens the slide URL
    if (current_slide_ >= 0 && current_slide_ < slides_.size()) {
        const QString &url = slides_[current_slide_].url;
        if (!url.isEmpty()) {
            QDesktopServices::openUrl(QUrl(url));
        }
    }
}

void InfoBannerWidget::mouseMoveEvent(QMouseEvent *event)
{
    int dot_index = dotHitTest(event->pos());
    if (dot_index >= 0) {
        setCursor(Qt::PointingHandCursor);
    } else {
        setCursor(Qt::PointingHandCursor);
    }
    QFrame::mouseMoveEvent(event);
}
