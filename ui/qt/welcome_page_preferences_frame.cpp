/* welcome_page_preferences_frame.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <config.h>

#include "welcome_page_preferences_frame.h"
#include <ui_welcome_page_preferences_frame.h>

#include <epan/prefs-int.h>
#include <ui/qt/models/pref_models.h>

WelcomePagePreferencesFrame::WelcomePagePreferencesFrame(QWidget *parent) :
    QFrame(parent),
    ui(new Ui::WelcomePagePreferencesFrame)
{
    ui->setupUi(this);

    pref_learn_visible_ = prefFromPrefPtr(&prefs.gui_welcome_page_sidebar_learn_visible);
    pref_tips_visible_ = prefFromPrefPtr(&prefs.gui_welcome_page_sidebar_tips_visible);
    pref_tips_events_ = prefFromPrefPtr(&prefs.gui_welcome_page_sidebar_tips_events);
    pref_tips_sponsorship_ = prefFromPrefPtr(&prefs.gui_welcome_page_sidebar_tips_sponsorship);
    pref_tips_tips_ = prefFromPrefPtr(&prefs.gui_welcome_page_sidebar_tips_tips);
    pref_tips_interval_ = prefFromPrefPtr(&prefs.gui_welcome_page_sidebar_tips_interval);

    ui->learnVisibleCheckBox->setChecked(prefs_get_bool_value(pref_learn_visible_, pref_stashed));
    ui->tipsVisibleCheckBox->setChecked(prefs_get_bool_value(pref_tips_visible_, pref_stashed));
    ui->tipsEventsCheckBox->setChecked(prefs_get_bool_value(pref_tips_events_, pref_stashed));
    ui->tipsSponsorshipCheckBox->setChecked(prefs_get_bool_value(pref_tips_sponsorship_, pref_stashed));
    ui->tipsTipsCheckBox->setChecked(prefs_get_bool_value(pref_tips_tips_, pref_stashed));
    ui->tipsIntervalSpinBox->setValue(prefs_get_uint_value(pref_tips_interval_, pref_stashed));

    updateTipsSubCheckboxes();
}

WelcomePagePreferencesFrame::~WelcomePagePreferencesFrame()
{
    delete ui;
}

void WelcomePagePreferencesFrame::updateTipsSubCheckboxes()
{
    bool tips_enabled = ui->tipsVisibleCheckBox->isChecked();
    ui->tipsEventsCheckBox->setEnabled(tips_enabled);
    ui->tipsSponsorshipCheckBox->setEnabled(tips_enabled);
    ui->tipsTipsCheckBox->setEnabled(tips_enabled);
}

void WelcomePagePreferencesFrame::on_learnVisibleCheckBox_toggled(bool checked)
{
    prefs_set_bool_value(pref_learn_visible_, checked, pref_stashed);
}

void WelcomePagePreferencesFrame::on_tipsVisibleCheckBox_toggled(bool checked)
{
    prefs_set_bool_value(pref_tips_visible_, checked, pref_stashed);
    ui->tipsSlidesSectionLayout->setEnabled(checked);
    updateTipsSubCheckboxes();
}

void WelcomePagePreferencesFrame::on_tipsEventsCheckBox_toggled(bool checked)
{
    prefs_set_bool_value(pref_tips_events_, checked, pref_stashed);
}

void WelcomePagePreferencesFrame::on_tipsSponsorshipCheckBox_toggled(bool checked)
{
    prefs_set_bool_value(pref_tips_sponsorship_, checked, pref_stashed);
}

void WelcomePagePreferencesFrame::on_tipsTipsCheckBox_toggled(bool checked)
{
    prefs_set_bool_value(pref_tips_tips_, checked, pref_stashed);
}

void WelcomePagePreferencesFrame::on_tipsIntervalSpinBox_valueChanged(int value)
{
    prefs_set_uint_value(pref_tips_interval_, static_cast<unsigned>(value), pref_stashed);
}

void WelcomePagePreferencesFrame::on_restoreButtonBox_clicked(QAbstractButton *)
{
    reset_stashed_pref(pref_learn_visible_);
    reset_stashed_pref(pref_tips_visible_);
    reset_stashed_pref(pref_tips_events_);
    reset_stashed_pref(pref_tips_sponsorship_);
    reset_stashed_pref(pref_tips_tips_);
    reset_stashed_pref(pref_tips_interval_);

    ui->learnVisibleCheckBox->setChecked(prefs_get_bool_value(pref_learn_visible_, pref_stashed));
    ui->tipsVisibleCheckBox->setChecked(prefs_get_bool_value(pref_tips_visible_, pref_stashed));
    ui->tipsEventsCheckBox->setChecked(prefs_get_bool_value(pref_tips_events_, pref_stashed));
    ui->tipsSponsorshipCheckBox->setChecked(prefs_get_bool_value(pref_tips_sponsorship_, pref_stashed));
    ui->tipsTipsCheckBox->setChecked(prefs_get_bool_value(pref_tips_tips_, pref_stashed));
    ui->tipsIntervalSpinBox->setValue(prefs_get_uint_value(pref_tips_interval_, pref_stashed));

    updateTipsSubCheckboxes();
}
