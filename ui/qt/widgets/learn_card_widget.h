/** @file
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef LEARN_CARD_WIDGET_H
#define LEARN_CARD_WIDGET_H

#include <QWidget>
#include <QFrame>
#include <QVBoxLayout>
#include <QEvent>

class QLabel;
class QPushButton;

struct learn_link_t {
    QString url;
    QString label;
    QString tooltip;
};

class LearnCardWidget : public QFrame {
    Q_OBJECT
public:
    explicit LearnCardWidget(QWidget *parent = nullptr);

protected:
    bool event(QEvent *event) override;

private:
    QVBoxLayout *main_layout_;
    QLabel *header_label_;
    QPushButton *discord_button_;
    QPushButton *donate_button_;
    QList<learn_link_t> links_;

    void setupHeader();
    void setupLinks();
    void setupActionButtons();
    void updateStyleSheets();
};

#endif //LEARN_CARD_WIDGET_H
