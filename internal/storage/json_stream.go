package storage

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"sort"
)

// JSONVisitor imports an object without buffering any whole top-level array.
// Selected arrays use Item for one bounded raw member; Field receives all other
// values and null/empty array markers. Duplicate top-level fields are rejected.
// This is a migration reader, not an alternative runtime full-document Load.
type JSONVisitor struct {
	Arrays map[string]bool
	Field  func(string, json.RawMessage) error
	Item   func(string, int64, json.RawMessage) error
}

// FingerprintJSON compares a migration and its reverse export without loading
// either document. It preserves JSON numbers verbatim, null/empty distinctions,
// array order and precise numeric lexemes; whitespace/object key order and
// equivalent string escapes are ignored. Per-field hashes keep memory
// independent of total record count.
func FingerprintJSON(ctx context.Context, src io.Reader, maxBytes int64, maxValue int, arrays map[string]bool) (string, error) {
	fields := map[string][]byte{}
	arrayHashes := map[string]hash.Hash{}
	counts := map[string]int64{}
	err := VisitJSON(ctx, src, maxBytes, maxValue, JSONVisitor{
		Arrays: arrays,
		Field: func(name string, value json.RawMessage) error {
			if arrays[name] && string(value) == "[]" {
				h := sha256.New()
				_, _ = h.Write([]byte("["))
				arrayHashes[name] = h
				return nil
			}
			compact, err := canonicalJSONRecord(value)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(compact)
			fields[name] = sum[:]
			return nil
		},
		Item: func(name string, ordinal int64, value json.RawMessage) error {
			h := arrayHashes[name]
			if h == nil || ordinal != counts[name] {
				return errors.New("JSON指纹数组顺序无效")
			}
			if ordinal > 0 {
				_, _ = h.Write([]byte(","))
			}
			compact, err := canonicalJSONRecord(value)
			if err != nil {
				return err
			}
			_, _ = h.Write(compact)
			counts[name]++
			return nil
		},
	})
	if err != nil {
		return "", err
	}
	for name, h := range arrayHashes {
		_, _ = h.Write([]byte("]"))
		fields[name] = h.Sum(nil)
	}
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, key := range keys {
		encoded, _ := json.Marshal(key)
		_, _ = h.Write(encoded)
		_, _ = h.Write(fields[key])
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func canonicalJSONRecord(raw []byte) ([]byte, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

type boundedJSON struct {
	reader   *bufio.Reader
	ctx      context.Context
	maxValue int
	bytes    int64
	maxBytes int64
}

func VisitJSON(ctx context.Context, src io.Reader, maxBytes int64, maxValue int, visit JSONVisitor) error {
	if maxBytes < 2 || maxValue < 4 || maxValue > 4<<20 || visit.Field == nil || visit.Item == nil {
		return errors.New("JSON迁移读取预算无效")
	}
	return visitBoundedJSON(ctx, src, maxBytes, maxValue, visit)
}

// VisitLegacySnapshotJSON preserves the former loader's per-value envelope for
// a small v1 document, still streaming its rows. Migration/cold-store callers
// always use VisitJSON's separate hard per-record limit.
func VisitLegacySnapshotJSON(ctx context.Context, src io.Reader, size int64, visit JSONVisitor) error {
	if size < 2 || size > 48<<20 || visit.Field == nil || visit.Item == nil {
		return errors.New("旧漏洞快照不在兼容读取范围内")
	}
	return visitBoundedJSON(ctx, src, size, max(4, int(size)), visit)
}

func visitBoundedJSON(ctx context.Context, src io.Reader, maxBytes int64, maxValue int, visit JSONVisitor) error {
	r := &boundedJSON{reader: bufio.NewReaderSize(io.LimitReader(src, maxBytes+1), 64<<10), ctx: ctx, maxValue: maxValue, maxBytes: maxBytes}
	start, err := r.nonSpace()
	if err != nil {
		return err
	}
	if start != '{' {
		return errors.New("旧证据格式无效：需要完整JSON对象")
	}
	seen := map[string]bool{}
	first := true
	for {
		ch, err := r.nonSpace()
		if err != nil {
			return err
		}
		if ch == '}' {
			if !first {
				return errors.New("旧证据JSON存在尾随逗号")
			}
			break
		}
		if ch != '"' {
			return errors.New("旧证据JSON键无效")
		}
		raw, err := r.value(ch, 256)
		if err != nil {
			return err
		}
		var name string
		if json.Unmarshal(raw, &name) != nil || seen[name] {
			return errors.New("旧证据JSON键重复或无效，未覆盖原件")
		}
		if len(seen) >= 128 {
			return errors.New("旧证据JSON顶层字段超过预算")
		}
		seen[name] = true
		ch, err = r.nonSpace()
		if err != nil || ch != ':' {
			return errors.New("旧证据JSON字段分隔无效")
		}
		ch, err = r.nonSpace()
		if err != nil {
			return err
		}
		if visit.Arrays[name] && ch == '[' {
			if err = visit.Field(name, json.RawMessage("[]")); err != nil {
				return err
			}
			if err = r.array(name, visit.Item); err != nil {
				return err
			}
		} else {
			raw, err = r.value(ch, maxValue)
			if err != nil {
				return err
			}
			if visit.Arrays[name] && string(raw) != "null" {
				return errors.New("旧证据数组字段无效")
			}
			if err = visit.Field(name, raw); err != nil {
				return err
			}
		}
		ch, err = r.nonSpace()
		if err != nil {
			return err
		}
		if ch == '}' {
			break
		}
		if ch != ',' {
			return errors.New("旧证据JSON对象不完整")
		}
		first = false
	}
	if _, err = r.nonSpace(); err != io.EOF {
		if err != nil {
			return err
		}
		return errors.New("旧证据JSON包含额外内容")
	}
	return ctx.Err()
}

func (r *boundedJSON) next() (byte, error) {
	if r.bytes%4096 == 0 {
		if err := r.ctx.Err(); err != nil {
			return 0, err
		}
	}
	b, err := r.reader.ReadByte()
	if err == nil {
		r.bytes++
		if r.bytes > r.maxBytes {
			return 0, errors.New("旧证据JSON超过总读取预算")
		}
	}
	return b, err
}

func (r *boundedJSON) nonSpace() (byte, error) {
	for {
		b, err := r.next()
		if err != nil || !jsonSpace(b) {
			return b, err
		}
	}
}

func jsonSpace(b byte) bool { return b == ' ' || b == '\n' || b == '\r' || b == '\t' }

func (r *boundedJSON) value(first byte, max int) (json.RawMessage, error) {
	value := make([]byte, 0, 256)
	depth, quoted, escape := 0, false, false
	ch := first
	for {
		if len(value) >= max {
			return nil, errors.New("旧证据单条JSON超过读取预算")
		}
		value = append(value, ch)
		if quoted {
			if escape {
				escape = false
			} else if ch == '\\' {
				escape = true
			} else if ch == '"' {
				quoted = false
			}
		} else {
			switch ch {
			case '"':
				quoted = true
			case '{', '[':
				depth++
				if depth > 64 {
					return nil, errors.New("旧证据JSON嵌套超过预算")
				}
			case '}', ']':
				depth--
			}
		}
		if depth == 0 && !quoted && (first == '"' || first == '[' || first == '{') {
			break
		}
		var err error
		ch, err = r.next()
		if err != nil {
			if err == io.EOF && depth == 0 && !quoted {
				break
			}
			return nil, err
		}
		if depth == 0 && !quoted && (jsonSpace(ch) || ch == ',' || ch == ']' || ch == '}') {
			if err := r.reader.UnreadByte(); err != nil {
				return nil, err
			}
			r.bytes--
			break
		}
	}
	if !json.Valid(value) {
		return nil, errors.New("旧证据单条JSON格式无效")
	}
	return value, nil
}

func (r *boundedJSON) array(name string, item func(string, int64, json.RawMessage) error) error {
	first := true
	for i := int64(0); ; i++ {
		ch, err := r.nonSpace()
		if err != nil {
			return err
		}
		if ch == ']' {
			if !first {
				return errors.New("旧证据JSON数组存在尾随逗号")
			}
			return nil
		}
		raw, err := r.value(ch, r.maxValue)
		if err != nil {
			return err
		}
		if err = item(name, i, raw); err != nil {
			return err
		}
		ch, err = r.nonSpace()
		if err != nil {
			return err
		}
		if ch == ']' {
			return nil
		}
		if ch != ',' {
			return errors.New("旧证据JSON数组不完整")
		}
		first = false
	}
}
