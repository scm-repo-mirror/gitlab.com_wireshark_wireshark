/* learn_card_widget.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <ui/qt/widgets/learn_card_widget.h>
#include <ui/qt/utils/tango_colors.h>

#include <QLabel>
#include <QPushButton>
#include <QDesktopServices>
#include <QUrl>
#include <QHBoxLayout>

LearnCardWidget::LearnCardWidget(QWidget *parent) :
    QFrame(parent)
    , main_layout_(new QVBoxLayout(this))
{
    links_ = {
        {
            "https://www.wireshark.org/docs/wsug_html_chunked/",
            tr("User's Guide"),
            tr("Read the Wireshark User's Guide online.")
        },
        {
            "https://gitlab.com/wireshark/wireshark/-/wikis/",
            tr("Wiki"),
            tr("Browse the Wireshark Wiki for how-tos and other information.")
        },
        {
            "https://ask.wireshark.org/",
            tr("Questions and Answers"),
            tr("Get answers to your Wireshark questions from the community.")
        },
        {
            "https://www.wireshark.org/lists/",
            tr("Mailing Lists"),
            tr("Join the Wireshark mailing lists to discuss Wireshark with other users and developers.")
        },
        {
            "https://sharkfest.wireshark.org/",
            tr("SharkFest"),
            tr("Learn more about SharkFest, the annual Wireshark developer and user conference.")
        }
    };

    setLayout(main_layout_);

    QLabel * learnLabel = new QLabel(this);
    learnLabel->setText(tr("<h2>Learn</h2>"));
    learnLabel->setStyleSheet(QStringLiteral(
            "QLabel {"
            "  color: %1;"
            "}"
            "QLabel::hover {"
            "  color: %2;"
            "}"
            )
            .arg(QColor(tango_aluminium_4).name())   // Text color
            .arg(QColor(tango_sky_blue_4).name())    // Hover color
    );
    main_layout_->addWidget(learnLabel);

    setupLinks();
    setupActionButtons();

    setStyleSheet(QStringLiteral(
            "LearnCardWidget {"
            "  background-color: %1;"
            "  border-radius: 0.5em;"
            "  padding: 0.1em;"
            "}"
            )
            .arg(QColor(tango_aluminium_1).name())    // Background color
    );
}

void LearnCardWidget::setupLinks()
{
    QVBoxLayout * linkLayout = new QVBoxLayout();

    foreach (const learn_link_t & link, links_) {
        QLabel * linkLabel = new QLabel(this);
        linkLabel->setTextFormat(Qt::RichText);
        linkLabel->setTextInteractionFlags(Qt::TextBrowserInteraction);
        linkLabel->setOpenExternalLinks(true);
        linkLabel->setText(QString("<a href=\"%1\" title=\"%2\">%3</a>")
                           .arg(link.url, link.tooltip, link.label));
        linkLayout->addWidget(linkLabel);
    }
    main_layout_->addLayout(linkLayout);
}

void LearnCardWidget::setupActionButtons()
{
    QWidget * buttonWidget = new QWidget(this);
    buttonWidget->setStyleSheet(QStringLiteral(
            "QPushButton {"
            "  background-color: %1;"
            "  color: %2;"
            "  border-radius: 0.33em;"
            "  padding: 0.5em;"
            "}"
            "QPushButton::hover {"
            "  background-color: %3;"
            "  color: %4;"
            "}"
            )
            .arg(QColor(tango_sky_blue_2).name())    // Background color
            .arg(QColor(tango_aluminium_6).name())   // Text color
            .arg(QColor(tango_sky_blue_3).name())    // Hover background color
            .arg(QColor(tango_aluminium_4).name())   // Hover text color
    );

    QHBoxLayout * buttonLayout = new QHBoxLayout();

    QPushButton * btn1 = new QPushButton(tr("Discord"), this);
    btn1->setToolTip(tr("Join the Wireshark Discord server to chat with other users and developers."));
    connect(btn1, &QPushButton::clicked, this, []() {
        QDesktopServices::openUrl(QUrl("https://discord.gg/fT2jvkawGj"));
    });
    btn1->setStyleSheet(QStringLiteral(
            "QPushButton {"
            "  background-color: %1;"
            "  color: %2;"
            "  border-radius: 0.33em;"
            "  padding: 0.5em;"
            "}"
            "QPushButton::hover {"
            "  background-color: %3;"
            "  color: %4;"
            "}"
            )
            .arg(QColor(tango_sky_blue_2).name())    // Background color
            .arg(QColor(tango_aluminium_2).name())   // Text color
            .arg(QColor(tango_sky_blue_3).name())    // Hover background color
            .arg(QColor(tango_aluminium_4).name())   // Hover text color
    );
    buttonLayout->addWidget(btn1);

    QPushButton * btn2 = new QPushButton(tr("Donate"), this);
    btn2->setToolTip(tr("Support the Wireshark project by making a donation to the Wireshark Foundation."));
    connect(btn2, &QPushButton::clicked, this, []() {
            QDesktopServices::openUrl(QUrl("https://wiresharkfoundation.org/donate/"));
    });
    btn2->setStyleSheet(QStringLiteral(
            "QPushButton {"
            "  background-color: %1;"
            "  color: %2;"
            "  border-radius: 0.33em;"
            "  padding: 0.5em;"
            "}"
            "QPushButton::hover {"
            "  background-color: %3;"
            "  color: %4;"
            "}"
            )
            .arg(QColor(tango_chameleon_2).name())    // Background color
            .arg(QColor(tango_aluminium_6).name())   // Text color
            .arg(QColor(tango_chameleon_3).name())    // Hover background color
            .arg(QColor(tango_aluminium_4).name())   // Hover text color
    );
    buttonLayout->addWidget(btn2);
    buttonWidget->setLayout(buttonLayout);

    main_layout_->addWidget(buttonWidget);
}
