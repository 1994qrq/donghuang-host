package storage

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestVisitJSONBoundsBeforeDecodingAndRejectsPartialObjects(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		max         int
	}{
		{"record_bytes", `{"records":["` + strings.Repeat("x", 1000) + `"]}`, 512},
		{"metadata_bytes", `{"head":"` + strings.Repeat("x", 1000) + `"}`, 512},
		{"nested", `{"records":[` + strings.Repeat("[", 65) + `0` + strings.Repeat("]", 65) + `]}`, 2048},
		{"duplicate", `{"version":1,"version":2}`, 2048},
		{"trailing_array_comma", `{"records":[1,]}`, 2048},
		{"trailing_object_comma", `{"records":[],}`, 2048},
		{"truncated", `{"records":[{"text":"oops`, 2048},
		{"suffix", `{"records":[]} {}`, 2048},
		{"bad_array", `{"records":{}}`, 2048},
		{"invalid_utf8_escape", `{"records":["\q"]}`, 2048},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := VisitJSON(context.Background(), strings.NewReader(tc.input), 1<<20, tc.max, JSONVisitor{Arrays: map[string]bool{"records": true}, Field: func(string, json.RawMessage) error { return nil }, Item: func(string, int64, json.RawMessage) error { return nil }})
			if err == nil {
				t.Fatal("invalid or over-budget JSON accepted")
			}
		})
	}
}

func TestVisitJSONPreservesRawMembersAndNullEmptyDistinction(t *testing.T) {
	input := `{"version":1,"empty":[],"nil":null,"records":[{"text":"},[\\\"","array":[1,true,null,{"value":1.234567890123456789}]},"name",-1.22e+30,false],"tail":true}`
	fields := map[string]json.RawMessage{}
	items := []json.RawMessage{}
	err := VisitJSON(context.Background(), strings.NewReader(input), 4096, 2048, JSONVisitor{Arrays: map[string]bool{"records": true, "empty": true, "nil": true}, Field: func(name string, raw json.RawMessage) error { fields[name] = raw; return nil }, Item: func(name string, i int64, raw json.RawMessage) error {
		if name != "records" || i != int64(len(items)) {
			t.Fatal("incorrect array identity")
		}
		items = append(items, raw)
		return nil
	}})
	if err != nil || string(fields["empty"]) != "[]" || string(fields["nil"]) != "null" || len(items) != 4 || !strings.Contains(string(items[0]), "1.234567890123456789") || string(items[2]) != "-1.22e+30" {
		t.Fatalf("raw semantic loss: %v %+v %+v", err, fields, items)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = VisitJSON(ctx, strings.NewReader(input), 4096, 2048, JSONVisitor{Field: func(string, json.RawMessage) error { return nil }, Item: func(string, int64, json.RawMessage) error { return nil }})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	err = VisitJSON(context.Background(), strings.NewReader(input), 10, 2048, JSONVisitor{Field: func(string, json.RawMessage) error { return nil }, Item: func(string, int64, json.RawMessage) error { return nil }})
	if err == nil {
		t.Fatal("total document budget ignored")
	}
}
