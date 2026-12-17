package storage

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestStateCodecBoundedDualReadCRC(t *testing.T) {
	plain := []byte(`{"events":[{"summary":"完整保留 <>& 和引用"}],"cursor":"cursor-1"}`)
	var compressed bytes.Buffer
	if err := WriteStateGzip(&compressed, plain); err != nil {
		t.Fatal(err)
	}
	badCRC := bytes.Clone(compressed.Bytes())
	badCRC[len(badCRC)-8] ^= 1
	tests := []struct {
		name  string
		data  []byte
		limit int64
		fail  bool
	}{
		{"legacy", plain, int64(len(plain)), false},
		{"gzip", compressed.Bytes(), int64(len(plain)), false},
		{"logical-overflow", compressed.Bytes(), int64(len(plain) - 1), true},
		{"plain-overflow", plain, int64(len(plain) - 1), true},
		{"bad-crc", badCRC, 4096, true},
		{"truncated", compressed.Bytes()[:compressed.Len()-1], 4096, true},
		{"trailing-garbage", append(bytes.Clone(compressed.Bytes()), 'x'), 4096, true},
		{"concatenated-overflow", append(bytes.Clone(compressed.Bytes()), compressed.Bytes()...), int64(len(plain)), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "state.json")
			if err := os.WriteFile(p, tc.data, 0600); err != nil {
				t.Fatal(err)
			}
			got, err := ReadStateJSON(p, tc.limit)
			if (err != nil) != tc.fail {
				t.Fatalf("err=%v", err)
			}
			if !tc.fail && !bytes.Equal(got, plain) {
				t.Fatal("logical bytes changed")
			}
		})
	}
}

type stateShortWriter struct{}

func (stateShortWriter) Write(p []byte) (int, error) { return 0, io.ErrShortWrite }
func TestStateCodecWriteFailure(t *testing.T) {
	if err := WriteStateGzip(stateShortWriter{}, []byte(`{}`)); err == nil {
		t.Fatal("gzip output failure ignored")
	}
}
