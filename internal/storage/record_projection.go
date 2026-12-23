package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"
)

type ProjectionFilter struct {
	RecordID                               string
	Status, Reason, Severity, Path, Search string
	Actionable, KEV                        bool
	Work                                   string
}

// ProjectionWork carries the archive IDs already verified against the inputs
// captured for this view. It must not contain raw or unverified review receipts.
type ProjectionWork struct {
	View        int64
	ArchivedIDs []string
}

var (
	ErrProjectionQuery = errors.New("证据分页参数无效")
	ErrProjectionData  = errors.New("证据分页记录缺失或损坏")
	ErrProjectionBytes = errors.New("证据分页超过读取预算")
)

type ProjectionPage struct {
	Total   int
	Records []ColdRecord
}

// Projection reads the header and optional page under one short read snapshot.
// Static rows reference an immutable input body; overrides carry their own body.
func (s *RecordStore) Projection(ctx context.Context, view, source DomainGeneration, inputs []DomainGeneration, kind, sourceKind string, filter ProjectionFilter, work ProjectionWork, offset, limit int, validate func([]byte) error) (ProjectionPage, error) {
	if view.ID < 1 || source.ID < 1 || validate == nil || !validRecordName(kind) || !validRecordName(sourceKind) || offset < 0 || limit < 0 || limit > 100 || offset > 40000 || len(filter.RecordID) > 512 || len(filter.Search) > 4096 || len(filter.Status) > 128 || len(filter.Reason) > 128 || len(filter.Severity) > 128 || len(filter.Path) > 128 || (limit == 0 && (offset != 0 || filter != (ProjectionFilter{}))) {
		return ProjectionPage{}, ErrProjectionQuery
	}
	if len(work.ArchivedIDs) > 1000 || len(work.ArchivedIDs) > 0 && filter.Work != "pending" && filter.Work != "archived" {
		return ProjectionPage{}, ErrProjectionQuery
	}
	if (work.View != 0 || len(work.ArchivedIDs) != 0) && work.View != view.ID {
		return ProjectionPage{}, ErrGeneration
	}
	for _, id := range work.ArchivedIDs {
		if id == "" || len(id) > 128 || !utf8.ValidString(id) || strings.ContainsRune(id, 0) {
			return ProjectionPage{}, ErrProjectionQuery
		}
	}
	var archiveJSON []byte
	if (filter.Work == "pending" || filter.Work == "archived") && len(work.ArchivedIDs) > 0 {
		archiveJSON, _ = json.Marshal(work.ArchivedIDs)
		if len(archiveJSON) > 256<<10 {
			return ProjectionPage{}, ErrProjectionQuery
		}
	}
	switch filter.Work {
	case "", "pending", "archived", "version_excluded_runtime_pending", "repair", "suspected", "awaiting", "undetermined", "settled":
	default:
		return ProjectionPage{}, ErrProjectionQuery
	}
	var page ProjectionPage
	err := s.db.Read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		page = ProjectionPage{Records: []ColdRecord{}}
		for _, input := range append([]DomainGeneration{view, source}, inputs...) {
			if err := requireActive(ctx, tx, input.Domain, input.ID); err != nil {
				return err
			}
		}
		var header []byte
		if err := tx.QueryRowContext(ctx, "SELECT header FROM generations WHERE id=? AND domain=? AND state='ready'", view.ID, view.Domain).Scan(&header); err != nil {
			return err
		}
		if err := validate(header); err != nil || limit == 0 {
			return err
		}
		where := " WHERE p.generation=? AND p.kind=?"
		args := []any{view.ID, kind}
		with := ""
		if len(archiveJSON) > 0 {
			with = "WITH verified_ids(id) AS MATERIALIZED (SELECT DISTINCT value FROM json_each(?) WHERE type='text') "
			args = append([]any{string(archiveJSON)}, args...)
		}
		add := func(condition string, value string) {
			if value != "" {
				where += " AND " + condition
				args = append(args, value)
			}
		}
		add("p.record_id=?", filter.RecordID)
		add("p.status=?", filter.Status)
		add("json_extract(CAST(p.head AS TEXT),'$.severity')=?", filter.Severity)
		add("json_extract(CAST(p.head AS TEXT),'$.path')=?", filter.Path)
		add("instr(json_extract(CAST(p.head AS TEXT),'$.search'),?)>0", strings.ToLower(filter.Search))
		add("EXISTS (SELECT 1 FROM json_each(CAST(p.head AS TEXT),'$.reasons') WHERE value=?)", filter.Reason)
		if filter.Actionable || filter.Work == "pending" || filter.Work == "archived" {
			where += " AND json_extract(CAST(p.head AS TEXT),'$.actionable')=1"
		}
		switch filter.Work {
		case "archived":
			if with == "" {
				return nil
			}
			where += " AND EXISTS(SELECT 1 FROM verified_ids v WHERE v.id=p.record_id)"
		case "pending":
			if with != "" {
				where += " AND NOT EXISTS(SELECT 1 FROM verified_ids v WHERE v.id=p.record_id)"
			}
		case "repair", "suspected", "awaiting", "undetermined", "settled":
			where += " AND json_extract(CAST(p.head AS TEXT),'$.work')=?"
			args = append(args, filter.Work)
		case "version_excluded_runtime_pending":
			where += " AND json_extract(CAST(p.head AS TEXT),'$.version_excluded_runtime_pending')=1"
		}
		if filter.KEV {
			where += " AND json_extract(CAST(p.head AS TEXT),'$.kev')=1"
		}
		if err := tx.QueryRowContext(ctx, with+"SELECT count(*) FROM cold_records p"+where, args...).Scan(&page.Total); err != nil {
			return err
		}
		// Select just page keys first. Fetch bodies after LIMIT, not during sort.
		ctes := "WITH "
		if with != "" {
			ctes = strings.TrimSpace(with) + ", "
		}
		query := ctes + `selected AS MATERIALIZED (SELECT p.ordinal,p.record_id,p.priority,p.group_key FROM cold_records p` + where + `
ORDER BY p.priority DESC,p.group_key DESC,p.record_id,p.ordinal LIMIT ? OFFSET ?)
SELECT p.record_id,p.status,p.priority,CASE WHEN length(p.body)>0 THEN p.body ELSE s.body END
FROM selected k JOIN cold_records p ON p.generation=? AND p.kind=? AND p.ordinal=k.ordinal
LEFT JOIN cold_records s ON length(p.body)=0 AND s.generation=? AND s.kind=? AND s.record_id=k.record_id
ORDER BY k.priority DESC,k.group_key DESC,k.record_id,k.ordinal`
		rows, err := tx.QueryContext(ctx, query, append(args, limit, offset, view.ID, kind, source.ID, sourceKind)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		bytes := 0
		for rows.Next() {
			var record ColdRecord
			if err := rows.Scan(&record.ID, &record.Status, &record.Priority, &record.Body); err != nil {
				return err
			}
			bytes += len(record.Body) + len(record.ID) + len(record.Status)
			if len(record.Body) == 0 || len(page.Records) == limit {
				return ErrProjectionData
			}
			if bytes > maxRecordPageBytes {
				return ErrProjectionBytes
			}
			page.Records = append(page.Records, record)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(page.Records) != min(limit, max(0, page.Total-offset)) {
			return ErrProjectionData
		}
		return nil
	})
	if err != nil {
		return ProjectionPage{}, err
	}
	return page, nil
}
