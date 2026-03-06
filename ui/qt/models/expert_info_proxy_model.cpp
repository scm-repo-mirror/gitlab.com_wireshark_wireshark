/* expert_info_proxy_model.cpp
 * Grouping proxy model for Expert Info tap data.
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <ui/qt/models/expert_info_model.h>
#include <ui/qt/models/expert_info_proxy_model.h>
#include <ui/qt/utils/color_utils.h>

#include <epan/proto.h>

#include <QBrush>
#include <QRegularExpression>

#include <algorithm>

ExpertInfoGroupingProxyModel::ExpertInfoGroupingProxyModel(QObject *parent)
    : QAbstractProxyModel(parent)
{
}

ExpertInfoGroupingProxyModel::~ExpertInfoGroupingProxyModel()
{
}

void ExpertInfoGroupingProxyModel::setGroupingMode(GroupingMode mode)
{
    if (grouping_mode_ == mode)
        return;

    grouping_mode_ = mode;
    rebuildGrouping();
}

void ExpertInfoGroupingProxyModel::setSeverityFilter(int severity, bool hidden)
{
    if (hidden) {
        if (hidden_severities_.contains(severity))
            return;
        hidden_severities_.insert(severity);
    } else {
        if (!hidden_severities_.contains(severity))
            return;
        hidden_severities_.remove(severity);
    }
    rebuildGrouping();
}

void ExpertInfoGroupingProxyModel::setTextFilter(const QString &filter)
{
    if (text_filter_ == filter)
        return;

    text_filter_ = filter;
    rebuildGrouping();
}

int ExpertInfoGroupingProxyModel::hfIdForIndex(const QModelIndex &proxyIndex) const
{
    if (!proxyIndex.isValid() || !expert_model_)
        return -1;

    quintptr id = proxyIndex.internalId();

    // Group headers don't have an hf_id
    if ((grouping_mode_ != NoGrouping) && isGroupHeader(id))
        return -1;

    // Get source row from proxy_entries_
    if (id < proxy_entries_.size()) {
        qsizetype source_row = proxy_entries_[id].source_row;
        return expert_model_->recordAt(static_cast<int>(source_row)).hf_id;
    }

    return -1;
}

uint32_t ExpertInfoGroupingProxyModel::packetNumForIndex(const QModelIndex &proxyIndex) const
{
    if (!proxyIndex.isValid() || !expert_model_)
        return 0;

    quintptr id = proxyIndex.internalId();

    // Group headers don't have a packet number
    if ((grouping_mode_ != NoGrouping) && isGroupHeader(id))
        return 0;

    // Get source row from proxy_entries_
    if (id < proxy_entries_.size()) {
        qsizetype source_row = proxy_entries_[id].source_row;
        return expert_model_->recordAt(static_cast<int>(source_row)).packet_num;
    }

    return 0;
}

bool ExpertInfoGroupingProxyModel::isEntryIndex(const QModelIndex &proxyIndex) const
{
    if (!proxyIndex.isValid())
        return false;

    quintptr id = proxyIndex.internalId();

    // In flat mode, all valid indices are entries
    if (grouping_mode_ == NoGrouping)
        return true;

    // In grouped mode, group headers are not entries
    return !isGroupHeader(id);
}

void ExpertInfoGroupingProxyModel::setSourceModel(QAbstractItemModel *model)
{
    if (sourceModel()) {
        disconnect(sourceModel(), nullptr, this, nullptr);
    }

    QAbstractProxyModel::setSourceModel(model);
    expert_model_ = qobject_cast<ExpertInfoModel*>(model);

    if (model) {
        connect(model, &QAbstractItemModel::modelReset,
                this, &ExpertInfoGroupingProxyModel::onSourceModelReset);
        connect(model, &QAbstractItemModel::rowsInserted,
                this, &ExpertInfoGroupingProxyModel::onSourceRowsInserted);
    }

    rebuildGrouping();
}

QModelIndex ExpertInfoGroupingProxyModel::index(int row, int column,
                                                 const QModelIndex &parent) const
{
    if (!expert_model_ || column < 0 || column >= colProxyLast)
        return QModelIndex();

    // Flat mode - entries only, no groups
    if (grouping_mode_ == NoGrouping) {
        if (!parent.isValid() && row >= 0 && row < static_cast<int>(proxy_entries_.size())) {
            return createIndex(row, column, quintptr(row));
        }
        return QModelIndex();
    }

    // Grouped mode - top level = group headers
    if (!parent.isValid()) {
        if (row >= 0 && row < static_cast<int>(groups_.size())) {
            return createIndex(row, column, INVALID_ENTRY_ID);
        }
        return QModelIndex();
    }

    // Child level = entries within group
    qsizetype group_idx = parent.row();
    if (group_idx >= 0 && group_idx < static_cast<qsizetype>(groups_.size())) {
        const GroupNode &group = groups_[group_idx];
        if (row >= 0 && row < static_cast<int>(group.source_rows.size())) {
            qsizetype entry_idx = group.proxy_entry_start + row;
            return createIndex(row, column, quintptr(entry_idx));
        }
    }

    return QModelIndex();
}

QModelIndex ExpertInfoGroupingProxyModel::parent(const QModelIndex &child) const
{
    if (!child.isValid())
        return QModelIndex();

    quintptr id = child.internalId();

    // Flat mode - no parent
    if (grouping_mode_ == NoGrouping)
        return QModelIndex();

    // Group header - no parent
    if (isGroupHeader(id))
        return QModelIndex();

    // Entry - look up its group from proxy_entries_
    if (id < proxy_entries_.size()) {
        qsizetype group_idx = proxy_entries_[id].group_index;
        return createIndex(static_cast<int>(group_idx), 0, INVALID_ENTRY_ID);
    }

    return QModelIndex();
}

int ExpertInfoGroupingProxyModel::rowCount(const QModelIndex &parent) const
{
    if (!expert_model_)
        return 0;

    // Flat mode
    if (grouping_mode_ == NoGrouping) {
        if (parent.isValid())
            return 0;
        return static_cast<int>(proxy_entries_.size());
    }

    // Grouped mode - top level
    if (!parent.isValid()) {
        return static_cast<int>(groups_.size());
    }

    // Grouped mode - group children
    if (isGroupHeader(parent.internalId())) {
        qsizetype group_idx = parent.row();
        if (group_idx >= 0 && group_idx < static_cast<qsizetype>(groups_.size())) {
            return static_cast<int>(groups_[group_idx].source_rows.size());
        }
    }

    return 0;
}

int ExpertInfoGroupingProxyModel::columnCount(const QModelIndex &) const
{
    return colProxyLast;
}

QVariant ExpertInfoGroupingProxyModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || !expert_model_)
        return QVariant();

    quintptr id = index.internalId();
    bool is_group = (grouping_mode_ != NoGrouping) && isGroupHeader(id);

    // Background color for group headers
    if (role == Qt::BackgroundRole && is_group) {
        qsizetype group_idx = index.row();
        if (group_idx >= 0 && group_idx < static_cast<qsizetype>(groups_.size())) {
            switch (groups_[group_idx].severity) {
            case PI_ERROR:   return QBrush(ColorUtils::expert_color_error);
            case PI_WARN:    return QBrush(ColorUtils::expert_color_warn);
            case PI_NOTE:    return QBrush(ColorUtils::expert_color_note);
            case PI_CHAT:    return QBrush(ColorUtils::expert_color_chat);
            case PI_COMMENT: return QBrush(ColorUtils::expert_color_comment);
            }
        }
        return QVariant();
    }

    // Foreground color for group headers
    if (role == Qt::ForegroundRole && is_group) {
        return QBrush(ColorUtils::expert_color_foreground);
    }

    // Text alignment
    if (role == Qt::TextAlignmentRole) {
        switch (index.column()) {
        case colProxySeverity:
            if (!is_group)
                return Qt::AlignRight;
            break;
        case colProxyCount:
            return Qt::AlignRight;
        }
        return Qt::AlignLeft;
    }

    // Display role
    if (role == Qt::DisplayRole) {
        if (is_group) {
            qsizetype group_idx = index.row();
            if (group_idx < 0 || group_idx >= static_cast<qsizetype>(groups_.size()))
                return QVariant();

            const GroupNode &group = groups_[group_idx];

            switch (index.column()) {
            case colProxySeverity:
                return QString(val_to_str_const(group.severity,
                                                 expert_severity_vals, "Unknown"));
            case colProxySummary:
                return group.displayValue;
            case colProxyCount:
                return static_cast<int>(group.count());
            default:
                return QVariant();
            }
        } else {
            // Entry data
            QModelIndex sourceIndex = mapToSource(index);
            if (!sourceIndex.isValid())
                return QVariant();

            const ExpertInfoRecord &record = expert_model_->recordAt(sourceIndex.row());

            switch (index.column()) {
            case colProxySeverity:
                return record.packet_num;
            case colProxySummary:
                if (record.severity == PI_COMMENT) {
                    return expert_model_->summaryString(record.summary_idx);
                }
                return expert_model_->infoString(record.info_idx);
            case colProxyGroup:
                return QString(val_to_str_const(record.group,
                                                 expert_group_vals, "Unknown"));
            case colProxyProtocol:
                return expert_model_->protocolString(record.protocol_idx);
            default:
                return QVariant();
            }
        }
    }

    return QVariant();
}

QVariant ExpertInfoGroupingProxyModel::headerData(int section, Qt::Orientation orientation,
                                                   int role) const
{
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole)
        return QVariant();

    switch (section) {
    case colProxySeverity:
        return (grouping_mode_ == NoGrouping) ? tr("Packet") : tr("Severity");
    case colProxySummary:
        return tr("Summary");
    case colProxyGroup:
        return tr("Group");
    case colProxyProtocol:
        return tr("Protocol");
    case colProxyCount:
        return tr("Count");
    default:
        return QVariant();
    }
}

QModelIndex ExpertInfoGroupingProxyModel::mapToSource(const QModelIndex &proxyIndex) const
{
    if (!proxyIndex.isValid() || !expert_model_)
        return QModelIndex();

    quintptr id = proxyIndex.internalId();

    // Group header - no direct source mapping
    if (isGroupHeader(id))
        return QModelIndex();

    // Entry - look up source row from proxy_entries_
    if (id < proxy_entries_.size()) {
        qsizetype source_row = proxy_entries_[id].source_row;
        return expert_model_->index(static_cast<int>(source_row), proxyIndex.column());
    }

    return QModelIndex();
}

QModelIndex ExpertInfoGroupingProxyModel::mapFromSource(const QModelIndex &sourceIndex) const
{
    if (!sourceIndex.isValid() || !expert_model_)
        return QModelIndex();

    // Search proxy_entries_ for this source row
    qsizetype source_row = sourceIndex.row();
    for (qsizetype i = 0; i < static_cast<qsizetype>(proxy_entries_.size()); ++i) {
        if (proxy_entries_[i].source_row == source_row) {
            if (grouping_mode_ == NoGrouping) {
                return createIndex(static_cast<int>(i), sourceIndex.column(), quintptr(i));
            } else {
                qsizetype group_idx = proxy_entries_[i].group_index;
                qsizetype row_in_group = i - groups_[group_idx].proxy_entry_start;
                return createIndex(static_cast<int>(row_in_group), sourceIndex.column(), quintptr(i));
            }
        }
    }

    return QModelIndex();
}

void ExpertInfoGroupingProxyModel::onSourceModelReset()
{
    rebuildGrouping();
}

void ExpertInfoGroupingProxyModel::onSourceRowsInserted(const QModelIndex &, int, int)
{
    // For simplicity, rebuild the entire grouping
    // Could be optimized for incremental updates in the future
    rebuildGrouping();
}

void ExpertInfoGroupingProxyModel::rebuildGrouping()
{
    beginResetModel();

    groups_.clear();
    group_lookup_.clear();
    proxy_entries_.clear();

    if (!expert_model_) {
        endResetModel();
        return;
    }

    const qsizetype sourceRowCount = expert_model_->rowCount();

    // Flat mode - build proxy_entries_ only
    if (grouping_mode_ == NoGrouping) {
        for (qsizetype row = 0; row < sourceRowCount; ++row) {
            if (acceptsEntry(row)) {
                proxy_entries_.push_back({-1, row});
            }
        }
        endResetModel();
        return;
    }

    // Grouped mode - iterate all source entries and assign to groups
    for (qsizetype row = 0; row < sourceRowCount; ++row) {
        if (!acceptsEntry(row))
            continue;

        const ExpertInfoRecord &record = expert_model_->recordAt(static_cast<int>(row));
        QString groupKey = buildGroupKey(record);

        auto it = group_lookup_.find(groupKey);
        if (it != group_lookup_.end()) {
            groups_[it.value()].source_rows.push_back(row);
        } else {
            GroupNode node;
            node.key = groupKey;
            node.displayValue = buildGroupDisplayValue(record);
            node.severity = record.severity;
            node.source_rows.push_back(row);
            node.proxy_entry_start = 0;

            group_lookup_[groupKey] = static_cast<qsizetype>(groups_.size());
            groups_.push_back(std::move(node));
        }
    }

    // Sort groups by severity (descending), then by key (ascending)
    std::sort(groups_.begin(), groups_.end(),
        [](const GroupNode &a, const GroupNode &b) {
            if (a.severity != b.severity)
                return a.severity > b.severity;
            return a.key < b.key;
        });

    // Rebuild lookup table and proxy_entries_ after sorting
    group_lookup_.clear();
    for (qsizetype i = 0; i < static_cast<qsizetype>(groups_.size()); ++i) {
        GroupNode &group = groups_[i];
        group_lookup_[group.key] = i;

        group.proxy_entry_start = static_cast<qsizetype>(proxy_entries_.size());

        for (qsizetype source_row : group.source_rows) {
            proxy_entries_.push_back({i, source_row});
        }
    }

    endResetModel();
}

bool ExpertInfoGroupingProxyModel::acceptsEntry(qsizetype sourceRow) const
{
    const ExpertInfoRecord &record = expert_model_->recordAt(static_cast<int>(sourceRow));

    if (hidden_severities_.contains(record.severity))
        return false;

    if (!text_filter_.isEmpty()) {
        QRegularExpression regex(
            text_filter_,
            QRegularExpression::CaseInsensitiveOption |
            QRegularExpression::UseUnicodePropertiesOption);

        if (!regex.isValid())
            return false;

        QString protocol = expert_model_->protocolString(record.protocol_idx);
        QString summary = expert_model_->summaryString(record.summary_idx);
        QString info = expert_model_->infoString(record.info_idx);

        if (!protocol.contains(regex) &&
            !summary.contains(regex) &&
            !info.contains(regex)) {
            return false;
        }
    }

    return true;
}

QString ExpertInfoGroupingProxyModel::buildGroupKey(const ExpertInfoRecord &record) const
{
    switch (grouping_mode_) {
    case GroupBySeverity:
        return QString::number(record.severity);

    case GroupByProtocol:
        return expert_model_->protocolString(record.protocol_idx);

    case GroupByGroup:
        return QString::number(record.group);

    case GroupBySummary:
        return QStringLiteral("%1|%2|%3|%4")
            .arg(record.severity)
            .arg(record.group)
            .arg(expert_model_->protocolString(record.protocol_idx))
            .arg(record.hf_id);

    case GroupBySeverityProtocol:
        return QStringLiteral("%1|%2")
            .arg(record.severity)
            .arg(expert_model_->protocolString(record.protocol_idx));

    case NoGrouping:
    default:
        return QString();
    }
}

QVariant ExpertInfoGroupingProxyModel::buildGroupDisplayValue(const ExpertInfoRecord &record) const
{
    switch (grouping_mode_) {
    case GroupBySeverity:
        return QString(val_to_str_const(record.severity,
                                         expert_severity_vals, "Unknown"));

    case GroupByProtocol:
        return expert_model_->protocolString(record.protocol_idx);

    case GroupByGroup:
        return QString(val_to_str_const(record.group,
                                         expert_group_vals, "Unknown"));

    case GroupBySummary:
        if (record.hf_id >= 0) {
            return QString(proto_registrar_get_name(record.hf_id));
        }
        return expert_model_->summaryString(record.summary_idx);

    case GroupBySeverityProtocol:
        return QStringLiteral("%1 - %2")
            .arg(val_to_str_const(record.severity,
                                   expert_severity_vals, "Unknown"))
            .arg(expert_model_->protocolString(record.protocol_idx));

    case NoGrouping:
    default:
        return QVariant();
    }
}
