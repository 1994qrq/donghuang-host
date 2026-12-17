package hostagent

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

type missingJSONCommentRunner struct {
	text    string
	comment string
}

func (r missingJSONCommentRunner) Run(_ context.Context, args []string, _ string) ([]byte, error) {
	if strings.Join(args, " ") == "-j list tables" {
		return []byte(`{"nftables":[{"table":{"family":"inet","name":"donghuang_host"}}]}`), nil
	}
	if strings.Join(args, " ") == "-j list table inet donghuang_host" {
		return []byte(fmt.Sprintf(`{"nftables":[{"table":{"family":"inet","name":"donghuang_host","comment":%q}}]}`, r.comment)), nil
	}
	if strings.Join(args, " ") == "list table inet donghuang_host" {
		return []byte(r.text), nil
	}
	return nil, fmt.Errorf("unexpected command: %v", args)
}

func TestMissingNFTJSONCommentRequiresExactTableLevelTextMarker(t *testing.T) {
	for _, test := range []struct {
		name, text, jsonComment string
		allowed                 bool
	}{
		{"owned", "table inet donghuang_host {\n comment \"Donghuang host agent v1\"\n chain input { }\n}\n", "", true},
		{"no marker", "table inet donghuang_host {\n chain input { }\n}\n", "", false},
		{"rule comment cannot grant ownership", "table inet donghuang_host {\n chain input {\n comment \"Donghuang host agent v1\"\n }\n}\n", "", false},
		{"wrong family", "table ip donghuang_host {\n comment \"Donghuang host agent v1\"\n}\n", "", false},
		{"wrong marker", "table inet donghuang_host {\n comment \"another operator\"\n}\n", "", false},
		{"conflicting JSON marker", "table inet donghuang_host {\n comment \"Donghuang host agent v1\"\n}\n", "another operator", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := Firewall{Runner: missingJSONCommentRunner{text: test.text, comment: test.jsonComment}}
			owned, err := f.ownsTable(context.Background())
			if test.allowed && (!owned || err != nil) || !test.allowed && err == nil {
				t.Fatalf("ownership=%v error=%v", owned, err)
			}
		})
	}
}
