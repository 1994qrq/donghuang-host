package vuln

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// encoding/json maps otherwise silently take the last duplicate key. For an
// advisory catalog that could erase an earlier vulnerable record or range.
func decodeNodeCatalog(data []byte) (map[string]json.RawMessage, error) {
	if len(data) > 2<<20 {
		return nil, errors.New("Node catalog exceeds byte budget")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	tokens := 0
	var value func(int) error
	value = func(depth int) error {
		if depth > 32 || tokens >= 262144 {
			return errors.New("Node JSON structure budget exceeded")
		}
		tokens++
		t, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				key, e := d.Token()
				if e != nil {
					return e
				}
				s, ok := key.(string)
				for _, r := range s {
					if r > 127 {
						return errors.New("non-ASCII Node catalog field")
					}
				}
				s = strings.ToLower(s)
				if !ok || seen[s] || len(seen) >= 4096 {
					return errors.New("duplicate Node catalog field or object budget")
				}
				seen[s] = true
				if e = value(depth + 1); e != nil {
					return e
				}
			}
			end, e := d.Token()
			if e != nil || end != json.Delim('}') {
				return errors.New("invalid Node object")
			}
		case '[':
			for d.More() {
				if e := value(depth + 1); e != nil {
					return e
				}
			}
			end, e := d.Token()
			if e != nil || end != json.Delim(']') {
				return errors.New("invalid Node array")
			}
		default:
			return errors.New("invalid Node delimiter")
		}
		return nil
	}
	if err := value(0); err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("Node JSON trailer")
	}
	rows := map[string]json.RawMessage{}
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, err
	}
	if len(rows) == 0 || len(rows) > 4096 {
		return nil, errors.New("invalid Node record count")
	}
	return rows, nil
}
