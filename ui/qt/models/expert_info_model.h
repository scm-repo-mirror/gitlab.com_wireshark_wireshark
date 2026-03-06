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

#ifndef EXPERT_INFO_MODEL_H
#define EXPERT_INFO_MODEL_H

#include <config.h>

#include <QAbstractTableModel>
#include <QVector>
#include <QStringList>

#include <epan/expert.h>
#include <epan/tap.h>
#include <epan/column-utils.h>

// Structure for storing an expert info record
struct ExpertInfoRecord {
    uint32_t packet_num;      // Frame number (4 bytes)
    int32_t  hf_id;           // Header field ID for filtering (4 bytes)
    int32_t  severity;        // PI_ERROR, PI_WARN, etc. (4 bytes) - must be int32 for PI_* constants
    int32_t  group;           // PI_MALFORMED, PI_REASSEMBLE, etc. (4 bytes) - must be int32 for PI_* constants
    qsizetype protocol_idx;    // Index into string pool
    qsizetype summary_idx;     // Index into string pool
    qsizetype info_idx;        // Index into string pool
};

class ExpertInfoModel : public QAbstractTableModel
{
    Q_OBJECT

public:

    enum ExpertColumn {
        colPacket = 0,  // Frame number
        colSeverity,    // Severity level (PI_ERROR, PI_WARN, PI_NOTE, PI_CHAT, PI_COMMENT)
        colGroup,       // Expert group (PI_MALFORMED, PI_PROTOCOL, etc.)
        colHfId,        // Header field ID
        colProtocol,    // Protocol name
        colSummary,     // Expert summary text
        colInfo,        // Column info text
        colLast
    };

    enum Severity {
        severityError = PI_ERROR,
        severityWarn = PI_WARN,
        severityNote = PI_NOTE,
        severityChat = PI_CHAT,
        severityComment = PI_COMMENT
    };

    enum Role {
        RawValueRole = Qt::UserRole,    // Returns raw int/uint values
        SortRole                        // Returns optimized values suitable for sorting
    };

    explicit ExpertInfoModel(QObject *parent = nullptr);
    ~ExpertInfoModel() override;

    // QAbstractTableModel interface
    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    int columnCount(const QModelIndex &parent = QModelIndex()) const override;
    QVariant data(const QModelIndex &index, int role = Qt::DisplayRole) const override;
    QVariant headerData(int section, Qt::Orientation orientation, int role = Qt::DisplayRole) const override;

    /**
     * Direct access to stored records for performance-critical operations.
     *
     * We need to access certain internal informatino from the proxy model to speed up access. If
     * we avoid having these shortcut methods, we would have to go through ::data for everyone of these
     * These avoid QVariant boxing overhead for performance-critical operations, aka we would otherwise
     */
    const ExpertInfoRecord& recordAt(int row) const { return entries_[row]; }
    QString protocolString(qsizetype idx) const { return strings_.at(idx); }
    QString summaryString(qsizetype idx) const { return strings_.at(idx); }
    QString infoString(qsizetype idx) const { return strings_.at(idx); }

    /**
     * Returns the count of events for a given severity level.
     */
    int numEvents(Severity severity) const {
        return severityCounts_.value(static_cast<int32_t>(severity), 0);
    }

    // Callbacks for register_tap_listener
    static void tapReset(void *eid_ptr);
    static tap_packet_status tapPacket(void *eid_ptr, struct _packet_info *pinfo, struct epan_dissect *, const void *data, tap_flags_t flags);
    static void tapDraw(void *eid_ptr);

    // Data management
    void clear();
    int entryCount() const { return static_cast<int>(entries_.size()); }

protected:
    void addEntry(const expert_info_t& expert_info, column_info *cinfo);

private:
    QVector<ExpertInfoRecord> entries_;
    QStringList strings_;
    QHash<QString, qsizetype> stringLookup_;  // O(1) string-to-index lookup

    QHash<int32_t, int> severityCounts_;
};
#endif // EXPERT_INFO_MODEL_H
