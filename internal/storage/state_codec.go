package storage

import (
	"bufio"
	"compress/gzip"
	"errors"
	"io"
	"os"
)

// ReadStateJSON accepts legacy JSON and gzip snapshots. Reading through EOF is
// required: gzip.Close alone does not validate the trailer's CRC and length.
// The limit applies to decoded bytes, including concatenated gzip members.
func ReadStateJSON(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ReadStateJSONReader(f, limit)
}

// ReadStateJSONReader also validates bounded compressed journal patches.
func ReadStateJSONReader(source io.Reader, limit int64) ([]byte, error) {
	r := bufio.NewReader(source)
	magic, _ := r.Peek(2)
	var input io.Reader = r
	if len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		z, err := gzip.NewReader(r)
		if err != nil {
			return nil, err
		}
		defer z.Close()
		input = z
	}
	b, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("state JSON exceeds logical byte limit")
	}
	return b, nil
}

const StateGzipLevel = 3

// WriteStateGzip does not change the JSON representation. The caller must
// admit the uncompressed size before calling and atomically publish afterward.
func WriteStateGzip(out io.Writer, json []byte) error {
	z, err := gzip.NewWriterLevel(out, StateGzipLevel)
	if err != nil {
		return err
	}
	_, err = z.Write(json)
	closeErr := z.Close() // emits trailer before the caller's file Sync
	if err != nil {
		return err
	}
	return closeErr
}
