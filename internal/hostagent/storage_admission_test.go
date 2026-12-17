package hostagent

import (
	"bytes"
	"context"
	"donghuang/internal/storage"
	"donghuang/internal/vuln"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type storageTestTransport struct{}

func (storageTestTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("fixture-feed"))}, nil
}

func TestLargeWritersReleaseDiskReservations(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	dir := filepath.Dir(a.path)
	check := func() {
		t.Helper()
		s, err := storage.Inspect(dir)
		if err != nil || s.Reserved != 0 {
			t.Fatal("disk reservation leaked", s, err)
		}
	}
	for i := 0; i < 5; i++ {
		if err := a.persist(a.state); err != nil {
			t.Fatal(err)
		}
		check()
	}
	if err := writeConfigBytes(filepath.Join(dir, "large.json"), bytes.Repeat([]byte("x"), 1<<20)); err != nil {
		t.Fatal(err)
	}
	check()
	engine := vuln.New(filepath.Join(dir, "vulnerabilities"))
	defer engine.Close()
	if err := engine.Save(vuln.Empty()); err != nil {
		t.Fatal(err)
	}
	check()
	engine.Fetcher.Client = &http.Client{Transport: storageTestTransport{}}
	if _, _, err := engine.Fetcher.Get(context.Background(), "fixture", "https://nodejs.org/en/blog/vulnerability/fixture", 1<<20, time.Hour); err != nil {
		t.Fatal(err)
	}
	check()
}

func TestSpaceAdmissionFailurePreservesOldHostState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	old := []byte("original bytes")
	if err := os.WriteFile(path, old, 0600); err != nil {
		t.Fatal(err)
	}
	ops := defaultStatePersistOps()
	ops.reserve = func(string, int64) (func(), error) { return nil, storage.ErrSpace }
	if err := persistHostState(path, State{Version: 1}, &persistenceMetrics{}, ops); !errors.Is(err, storage.ErrSpace) {
		t.Fatal(err)
	}
	actual, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(old, actual) {
		t.Fatal("admission failure replaced prior state", err)
	}
}
