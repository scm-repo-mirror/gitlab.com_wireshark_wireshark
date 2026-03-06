/** @file
 *
 * Data model for Expert Info tap data.
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef EXPERT_INFO_PROXY_MODEL_H
#define EXPERT_INFO_PROXY_MODEL_H

#include <config.h>

#include <QSortFilterProxyModel>

#include <limits>
#include <vector>

/**
 * @brief Maps each visible child entry to its group and source row.
 *
 * Used by ExpertInfoGroupingProxyModel for O(1) lookups from internalId.
 */
struct ProxyEntry {
    qsizetype group_index;            // Which group this entry belongs to (-1 for flat mode)
    qsizetype source_row;             // Row in the source model
};

/**
 * @brief Represents a single group (tree parent) in the expert info tree.
 */
struct GroupNode {
    QString key;                          // Unique group identifier
    QVariant displayValue;                // Text shown in tree view header
    int severity;                         // For sorting (most severe first)
    std::vector<qsizetype> source_rows;   // Indices into source model entries
    qsizetype proxy_entry_start;          // Start index in proxy_entries_ for this group's children

    qsizetype count() const {
        return static_cast<qsizetype>(source_rows.size());
    }
};

/**
 * @brief Proxy model that groups Expert Info entries from ExpertInfoModel.
 *
 * The proxy model uses `QModelIndex::internalId()` as an opaque identifier with a
 * lookup-based approach that has no artificial limits on group count or entries per group.
 *
 * Index Types:
 *   - Group headers: internalId = INVALID_ENTRY_ID (sentinel value)
 *   - Child entries: internalId = index into proxy_entries_ vector
 *
 * The proxy_entries_ vector maps each visible child entry to its group and source row:
 *   struct ProxyEntry {
 *       qsizetype group_index;   // Which group this entry belongs to
 *       qsizetype source_row;    // Row in the source model
 *   };
 *
 * Capacity: Limited only by available memory. Supports billions of groups and entries.
 */
class ExpertInfoGroupingProxyModel : public QAbstractProxyModel
{
    Q_OBJECT
public:

    enum GroupingMode {
        NoGrouping,              // Flat list - no tree structure
        GroupBySeverity,         // Error > Warn > Note > Chat > Comment
        GroupByProtocol,         // TCP, UDP, HTTP, DNS, ...
        GroupByGroup,            // Malformed, Reassemble, Protocol, ...
        GroupBySummary,          // Unique expert type (current "group by summary")
        GroupBySeverityProtocol  // Two-level: severity, then protocol
    };

    enum ProxyColumn {
        colProxySeverity = 0,   // Shows severity or packet number
        colProxySummary,        // Summary or column info
        colProxyGroup,          // Expert group
        colProxyProtocol,       // Protocol name
        colProxyCount,          // Entry count (groups only)
        colProxyLast
    };

    explicit ExpertInfoGroupingProxyModel(QObject *parent = nullptr);
    ~ExpertInfoGroupingProxyModel() override;

    void setGroupingMode(GroupingMode mode);
    GroupingMode groupingMode() const { return grouping_mode_; }

    void setSeverityFilter(int severity, bool hidden);
    void setTextFilter(const QString &filter);

    /**
     * Returns the header field ID for the entry at the given proxy index.
     * Returns -1 for group headers or invalid indices.
     */
    int hfIdForIndex(const QModelIndex &proxyIndex) const;

    /**
     * Returns the packet number for the entry at the given proxy index.
     * Returns 0 for group headers or invalid indices.
     */
    uint32_t packetNumForIndex(const QModelIndex &proxyIndex) const;

    /**
     * Returns true if the given proxy index represents an entry (not a group header).
     */
    bool isEntryIndex(const QModelIndex &proxyIndex) const;

    void setSourceModel(QAbstractItemModel *model) override;

    QModelIndex index(int row, int column,
                      const QModelIndex &parent = QModelIndex()) const override;
    QModelIndex parent(const QModelIndex &child) const override;
    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    int columnCount(const QModelIndex &parent = QModelIndex()) const override;

    QVariant data(const QModelIndex &index, int role = Qt::DisplayRole) const override;
    QVariant headerData(int section, Qt::Orientation orientation,
                        int role = Qt::DisplayRole) const override;

    QModelIndex mapToSource(const QModelIndex &proxyIndex) const override;
    QModelIndex mapFromSource(const QModelIndex &sourceIndex) const override;

private slots:
    void onSourceModelReset();
    void onSourceRowsInserted(const QModelIndex &parent, int first, int last);

private:
    void rebuildGrouping();
    bool acceptsEntry(qsizetype sourceRow) const;
    QString buildGroupKey(const ExpertInfoRecord &record) const;
    QVariant buildGroupDisplayValue(const ExpertInfoRecord &record) const;

    // Sentinel value: group headers use this, entries use index into proxy_entries_
    static constexpr quintptr INVALID_ENTRY_ID = std::numeric_limits<quintptr>::max();

    // Check if an internalId represents a group header
    bool isGroupHeader(quintptr id) const { return id == INVALID_ENTRY_ID; }

    // Grouping data
    std::vector<GroupNode> groups_;
    QHash<QString, qsizetype> group_lookup_;    // key -> index in groups_

    // Lookup table: maps internalId -> (group_index, source_row)
    // No size limits - capacity bounded only by available memory
    std::vector<ProxyEntry> proxy_entries_;

    // Configuration
    GroupingMode grouping_mode_ = ExpertInfoGroupingProxyModel::GroupBySeverity;
    QSet<int> hidden_severities_;
    QString text_filter_;

    // Cached source model pointer (avoids repeated qobject_cast)
    ExpertInfoModel *expert_model_ = nullptr;
};

#endif // EXPERT_INFO_PROXY_MODEL_H
