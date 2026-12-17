package storage

import (
	"context"
	"database/sql"
	"errors"
)

var ErrGroupBudget = errors.New("单组证据超过构建预算，本轮分组不可用")

func (s *RecordStore) StagingGroupKeys(ctx context.Context, generation int64, kind string, after *string, limit int) ([]string, error) {
	if !validRecordName(kind) || limit < 1 || limit > 128 {
		return nil, ErrGeneration
	}
	keys := []string{}
	err := s.db.Read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := requireGeneration(ctx, tx, generation, "staging"); err != nil {
			return err
		}
		query := "SELECT DISTINCT group_key FROM cold_records WHERE generation=? AND kind=?"
		args := []any{generation, kind}
		if after != nil {
			query += " AND group_key>?"
			args = append(args, *after)
		}
		rows, err := tx.QueryContext(ctx, query+" ORDER BY group_key LIMIT ?", append(args, limit)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var key string
			if err := rows.Scan(&key); err != nil {
				return err
			}
			keys = append(keys, key)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return keys, nil
}

type GroupMember struct {
	Ordinal int64
	Body    []byte
}

func (s *RecordStore) GroupMembers(ctx context.Context, generation, rawGeneration int64, indexKind, rawKind, key string, staging bool) ([]GroupMember, error) {
	if !validRecordName(indexKind) || !validRecordName(rawKind) || len(key) > 1024 || generation == rawGeneration {
		return nil, ErrGeneration
	}
	const maxMembers, maxBytes = 512, 4 << 20
	var members []GroupMember
	err := s.db.Read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		state := "ready"
		if staging {
			state = "staging"
		}
		if err := requireGeneration(ctx, tx, generation, state); err != nil {
			return err
		}
		if err := requireGeneration(ctx, tx, rawGeneration, "ready"); err != nil {
			return err
		}
		const join = ` FROM cold_records i LEFT JOIN cold_records r ON r.generation=? AND r.kind=? AND r.ordinal=i.ordinal AND r.record_id=i.record_id
WHERE i.generation=? AND i.kind=? AND i.group_key=?`
		args := []any{rawGeneration, rawKind, generation, indexKind, key}
		var count, matched, size int64
		if err := tx.QueryRowContext(ctx, `SELECT count(*),count(body),coalesce(sum(octet_length(body)),0) FROM
(SELECT r.body`+join+` LIMIT 513)`, args...).Scan(&count, &matched, &size); err != nil {
			return err
		}
		if count > maxMembers || size > maxBytes {
			return ErrGroupBudget
		}
		if count != matched || count == 0 {
			return ErrGeneration
		}
		rows, err := tx.QueryContext(ctx, "SELECT i.ordinal,r.body"+join+" ORDER BY i.ordinal", args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		members = make([]GroupMember, 0, count)
		for rows.Next() {
			var member GroupMember
			if err := rows.Scan(&member.Ordinal, &member.Body); err != nil {
				return err
			}
			members = append(members, member)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if int64(len(members)) != count {
			return ErrGeneration
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return members, nil
}
