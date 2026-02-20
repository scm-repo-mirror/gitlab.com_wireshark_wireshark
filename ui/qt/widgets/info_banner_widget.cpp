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
#include <QPainterPath>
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
    , compact_mode_(false)
    , auto_advance_timer_(new QTimer(this))
{
    slide_type_visible_[BannerEvents] = true;
    slide_type_visible_[BannerSponsorship] = true;
    slide_type_visible_[BannerTips] = true;
    setupSlides();
    applySlideFilter();

    setMouseTracking(true);
    setCursor(Qt::PointingHandCursor);
    setFrameShape(QFrame::NoFrame);
    setFixedWidth(kCardWidth);
    setMinimumHeight(kCardHeight);
    setMaximumHeight(kCardHeight);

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
    all_slides_ = {
        {
            BannerEvents,
            tr("Conference"),
            tr("SharkFest'26 US"),
            tr("Nashville, Tennessee"),
            tr("June 18-23, 2026"),
            tr("Join the annual Wireshark developer and user conference for talks, training, and community."),
            tr("Learn More"),
            QStringLiteral("https://sharkfest.wireshark.org/sfus/")
        },
        {
            BannerSponsorship,
            tr("Sponsors"),
            tr("Support Wireshark"),
            tr("Help keep Wireshark free"),
            tr("and open source"),
            tr("Your sponsorship funds development, infrastructure, and community events."),
            tr("Become a Sponsor"),
            QStringLiteral("https://wiresharkfoundation.org/donate/")
        },
        {
            BannerTips,
            tr("Tip of the Day"),
            tr("Quick Filter Shortcut"),
            tr("Right-click any field to apply as filter"),
            tr("Press Ctrl+/ for more shortcuts"),
            tr("You can also middle-click to append to the current filter, or Shift+click to create a negated filter."),
            tr("More Tips"),
            QStringLiteral("https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html")
        }
    };
}

void InfoBannerWidget::setSlideTypeVisible(BannerSlideType type, bool visible)
{
    slide_type_visible_[type] = visible;
    applySlideFilter();
}

void InfoBannerWidget::applySlideFilter()
{
    slides_.clear();
    for (const BannerSlide &slide : all_slides_) {
        if (slide_type_visible_.value(slide.type, true)) {
            slides_.append(slide);
        }
    }
    if (current_slide_ >= slides_.size()) {
        current_slide_ = 0;
    }
    setVisible(!slides_.isEmpty());
    update();
}

void InfoBannerWidget::advanceSlide()
{
    if (slides_.isEmpty()) return;
    current_slide_ = (current_slide_ + 1) % static_cast<int>(slides_.size());
    update();
}

void InfoBannerWidget::updateStyleSheets()
{
    update();
}

void InfoBannerWidget::setCompactMode(bool compact)
{
    if (compact_mode_ == compact)
        return;
    compact_mode_ = compact;
    int h = compact_mode_ ? kCardHeightCompact : kCardHeight;
    setMinimumHeight(h);
    setMaximumHeight(h);
    updateGeometry();
    update();
}

bool InfoBannerWidget::isCompactMode() const
{
    return compact_mode_;
}

QSize InfoBannerWidget::sizeHint() const
{
    return QSize(kCardWidth, compact_mode_ ? kCardHeightCompact : kCardHeight);
}

void InfoBannerWidget::paintEvent(QPaintEvent * /* event */)
{
    if (slides_.isEmpty()) return;

    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setRenderHint(QPainter::TextAntialiasing);

    const BannerSlide &slide = slides_[current_slide_];
    const QRectF r = rect();
    const int content_width = static_cast<int>(r.width()) - kContentLeftMargin - kContentRightMargin;

    QPair<QColor, QColor> colors = gradientForType(slide.type);

    // --- Card background gradient (145 degrees) ---
    double angle_rad = qDegreesToRadians(145.0);
    double cx = r.width() / 2.0;
    double cy = r.height() / 2.0;
    double dx = qCos(angle_rad - M_PI / 2.0) * r.width();
    double dy = qSin(angle_rad - M_PI / 2.0) * r.height();

    QLinearGradient gradient(
        QPointF(cx - dx / 2.0, cy - dy / 2.0),
        QPointF(cx + dx / 2.0, cy + dy / 2.0)
    );
    gradient.setColorAt(0, colors.first);
    gradient.setColorAt(1, colors.second);

    painter.setPen(Qt::NoPen);
    painter.setBrush(gradient);
    painter.drawRoundedRect(r, 8, 8);

    int y;
    if (!compact_mode_) {
        // --- Illustration placeholder area ---
        QRectF illus_rect(0, 0, r.width(), kIllustrationHeight);
        painter.setBrush(QColor(255, 255, 255, 15));
        painter.setPen(Qt::NoPen);
        QPainterPath illus_path;
        illus_path.addRoundedRect(illus_rect, 8, 8);
        illus_path.addRect(QRectF(0, kIllustrationHeight - 8, r.width(), 8));
        painter.drawPath(illus_path.simplified());

        QFont illus_font = font();
        illus_font.setPixelSize(11);
        illus_font.setCapitalization(QFont::AllUppercase);
        illus_font.setLetterSpacing(QFont::AbsoluteSpacing, 2.0);
        painter.setFont(illus_font);
        painter.setPen(QColor(255, 255, 255, 80));
        painter.drawText(illus_rect, Qt::AlignCenter, slide.tag.toUpper() + QStringLiteral(" ILLUSTRATION"));

        y = kIllustrationHeight + 12;
    } else {
        y = 12;
    }

    // Tag / subheader pill
    QFont tag_font = font();
    tag_font.setPixelSize(9);
    tag_font.setBold(true);
    tag_font.setCapitalization(QFont::AllUppercase);
    tag_font.setLetterSpacing(QFont::AbsoluteSpacing, 0.5);
    painter.setFont(tag_font);

    QString tag_text = slide.tag.toUpper();
    QFontMetrics tag_fm(tag_font);
    int pill_h = tag_fm.height() + 6;
    int pill_w = tag_fm.horizontalAdvance(tag_text) + 14;
    QRectF pill_rect(kContentLeftMargin, y, pill_w, pill_h);

    painter.setBrush(QColor(0, 0, 0, 60));
    painter.setPen(Qt::NoPen);
    painter.drawRoundedRect(pill_rect, 3, 3);

    painter.setPen(QColor(255, 255, 255, 200));
    painter.drawText(pill_rect, Qt::AlignCenter, tag_text);

    y += pill_h + 8;

    // --- Title ---
    QFont title_font = font();
    title_font.setPixelSize(15);
    title_font.setBold(true);
    painter.setFont(title_font);
    painter.setPen(Qt::white);

    QRectF title_rect(kContentLeftMargin, y, content_width, 20);
    painter.drawText(title_rect, Qt::AlignLeft | Qt::AlignVCenter, slide.title);

    y += 24;

    // --- Description highlight box ---
    QFont desc_font = font();
    desc_font.setPixelSize(11);
    painter.setFont(desc_font);
    QFontMetrics desc_fm(desc_font);

    int box_padding = 10;
    int box_inner_width = content_width - box_padding * 2;
    int line1_h = desc_fm.height();
    int line2_h = slide.description_sub.isEmpty() ? 0 : desc_fm.height();
    int box_h = box_padding * 2 + line1_h + (line2_h > 0 ? line2_h + 3 : 0);

    QRectF desc_box(kContentLeftMargin, y, content_width, box_h);
    painter.setBrush(QColor(255, 255, 255, 25));
    painter.setPen(Qt::NoPen);
    painter.drawRoundedRect(desc_box, 6, 6);

    painter.setPen(QColor(255, 255, 255, 230));
    int text_y = y + box_padding;
    painter.drawText(QRectF(kContentLeftMargin + box_padding, text_y, box_inner_width, line1_h),
                     Qt::AlignLeft | Qt::AlignVCenter,
                     desc_fm.elidedText(slide.description, Qt::ElideRight, box_inner_width));
    if (line2_h > 0) {
        painter.setPen(QColor(255, 255, 255, 170));
        text_y += line1_h + 3;
        painter.drawText(QRectF(kContentLeftMargin + box_padding, text_y, box_inner_width, line2_h),
                         Qt::AlignLeft | Qt::AlignVCenter,
                         desc_fm.elidedText(slide.description_sub, Qt::ElideRight, box_inner_width));
    }

    y += box_h + 8;

    // --- Body text (skip in compact mode) ---
    if (!compact_mode_ && !slide.body_text.isEmpty()) {
        QFont body_font = font();
        body_font.setPixelSize(10);
        painter.setFont(body_font);
        painter.setPen(QColor(255, 255, 255, 160));

        QRectF body_rect(kContentLeftMargin, y, content_width, 48);
        painter.drawText(body_rect, Qt::AlignLeft | Qt::TextWordWrap, slide.body_text);

        y += 52;
    }

    // --- Action button ---
    if (!slide.button_label.isEmpty()) {
        QFont btn_font = font();
        btn_font.setPixelSize(11);
        btn_font.setBold(true);
        painter.setFont(btn_font);
        QFontMetrics btn_fm(btn_font);

        int btn_h = btn_fm.height() + 12;
        int btn_w = btn_fm.horizontalAdvance(slide.button_label) + 24;
        QRectF btn_rect(kContentLeftMargin, y, btn_w, btn_h);

        painter.setBrush(Qt::NoBrush);
        painter.setPen(QPen(QColor(255, 255, 255, 180), 1.0));
        painter.drawRoundedRect(btn_rect, 4, 4);

        painter.setPen(QColor(255, 255, 255, 220));
        painter.drawText(btn_rect, Qt::AlignCenter, slide.button_label);
    }

    // --- Navigation dots ---
    int num_slides = static_cast<int>(slides_.size());
    int total_dots_width = num_slides * (kDotRadius * 2) + (num_slides - 1) * (kDotSpacing - kDotRadius * 2);
    int dots_x = (static_cast<int>(r.width()) - total_dots_width) / 2;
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

QRect InfoBannerWidget::buttonRect() const
{
    if (slides_.isEmpty() || current_slide_ < 0) return QRect();

    const BannerSlide &slide = slides_[current_slide_];
    if (slide.button_label.isEmpty()) return QRect();

    // Approximate button position by replaying the layout logic
    QFont tag_font = font();
    tag_font.setPixelSize(9);
    tag_font.setBold(true);
    QFontMetrics tag_fm(tag_font);
    int pill_h = tag_fm.height() + 6;

    int y_start = compact_mode_ ? 12 : (kIllustrationHeight + 12);
    int y = y_start + pill_h + 8 + 24; // after tag + title

    QFont desc_font = font();
    desc_font.setPixelSize(11);
    QFontMetrics desc_fm(desc_font);
    int line1_h = desc_fm.height();
    int line2_h = slide.description_sub.isEmpty() ? 0 : desc_fm.height();
    int box_h = 10 * 2 + line1_h + (line2_h > 0 ? line2_h + 3 : 0);
    y += box_h + 8;

    if (!compact_mode_ && !slide.body_text.isEmpty()) {
        y += 52;
    }

    QFont btn_font = font();
    btn_font.setPixelSize(11);
    btn_font.setBold(true);
    QFontMetrics btn_fm(btn_font);
    int btn_h = btn_fm.height() + 12;
    int btn_w = btn_fm.horizontalAdvance(slide.button_label) + 24;

    return QRect(kContentLeftMargin, y, btn_w, btn_h);
}

QRect InfoBannerWidget::dotRect(int index) const
{
    const QRectF r = rect();
    int num_slides = static_cast<int>(slides_.size());
    int total_dots_width = num_slides * (kDotRadius * 2) + (num_slides - 1) * (kDotSpacing - kDotRadius * 2);
    int dots_x = (static_cast<int>(r.width()) - total_dots_width) / 2;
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

    // Check navigation dots first
    int dot_index = dotHitTest(event->pos());
    if (dot_index >= 0 && dot_index != current_slide_) {
        current_slide_ = dot_index;
        auto_advance_timer_->start(kAutoAdvanceMs);
        update();
        return;
    }

    // Check button
    QRect btn = buttonRect();
    if (btn.isValid() && btn.contains(event->pos())) {
        if (current_slide_ >= 0 && current_slide_ < static_cast<int>(slides_.size())) {
            const QString &url = slides_[current_slide_].url;
            if (!url.isEmpty()) {
                QDesktopServices::openUrl(QUrl(url));
            }
        }
        return;
    }

    // Click anywhere else also opens the URL
    if (current_slide_ >= 0 && current_slide_ < static_cast<int>(slides_.size())) {
        const QString &url = slides_[current_slide_].url;
        if (!url.isEmpty()) {
            QDesktopServices::openUrl(QUrl(url));
        }
    }
}

void InfoBannerWidget::mouseMoveEvent(QMouseEvent *event)
{
    QRect btn = buttonRect();
    if ((btn.isValid() && btn.contains(event->pos())) || dotHitTest(event->pos()) >= 0) {
        setCursor(Qt::PointingHandCursor);
    } else {
        setCursor(Qt::PointingHandCursor);
    }
    QFrame::mouseMoveEvent(event);
}
