/* expert_info_view.cpp
 * Tree view of Expert Info data.
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "expert_info_view.h"
#include <ui/qt/models/expert_info_model.h>
#include <ui/qt/models/expert_info_proxy_model.h>

#include <QHeaderView>

ExpertInfoTreeView::ExpertInfoTreeView(QWidget *parent) : QTreeView(parent)
{
}

void ExpertInfoTreeView::currentChanged(const QModelIndex &current, const QModelIndex &previous)
{
    if (current.isValid())
    {
        ExpertInfoGroupingProxyModel *proxyModel =
            qobject_cast<ExpertInfoGroupingProxyModel*>(model());

        if (proxyModel && proxyModel->isEntryIndex(current)) {
            uint32_t packet_num = proxyModel->packetNumForIndex(current);
            int hf_id = proxyModel->hfIdForIndex(current);
            if (packet_num > 0) {
                emit goToPacket(static_cast<int>(packet_num), hf_id);
            }
        }
    }

    QTreeView::currentChanged(current, previous);
}
