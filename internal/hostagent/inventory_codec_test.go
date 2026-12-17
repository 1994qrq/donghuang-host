package hostagent

import (
	"bytes"
	"compress/gzip"
	"donghuang/internal/inventory"
	"donghuang/internal/storage"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInventoryCodecDualReadAndCorruptCacheVisible(t *testing.T) {
	for _, kind := range []string{"plain", "gzip", "bad-crc"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			s := inventory.Snapshot{Status: "ready", CollectedAt: time.Now(), Assets: []inventory.Asset{{ID: "fixture", Port: 80}}, Packages: []inventory.Package{{Name: "fixture", Version: "1"}}}
			raw, _ := json.Marshal(s)
			payload := raw
			if kind != "plain" {
				var b bytes.Buffer
				z := gzip.NewWriter(&b)
				z.Write(raw)
				z.Close()
				payload = b.Bytes()
				if kind == "bad-crc" {
					payload[len(payload)-8] ^= 1
				}
			}
			if err := os.WriteFile(filepath.Join(dir, "inventory.json"), payload, 0600); err != nil {
				t.Fatal(err)
			}
			a, err := New(DefaultConfig(), dir, false)
			if err != nil {
				t.Fatal(err)
			}
			cleanupTestReadModels(t, a)
			if kind == "bad-crc" {
				if a.inventory.Status != "error" || len(a.inventory.Warnings) == 0 {
					t.Fatal("corrupt cache silently treated as absent")
				}
				return
			}
			if a.inventory.Status != "stale" || len(a.inventory.Packages) != 1 || a.inventory.Packages[0].Version != "1" {
				t.Fatal("dual reader lost cached inventory")
			}
		})
	}
}

func TestInventoryCodecLogicalLimitBeforeOverwrite(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	s := inventory.Snapshot{Assets: []inventory.Asset{{ID: "fixture", Profile: inventory.Profile{Summary: "small"}}}}
	if err := a.saveInventory(s); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(a.path), "inventory.json")
	before, _ := os.ReadFile(path)
	s.Assets[0].Profile.Summary = string(bytes.Repeat([]byte("x"), 16<<20))
	if err := a.saveInventory(s); err == nil {
		t.Fatal("compressibility bypassed logical limit")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("oversize logical snapshot replaced evidence")
	}
	decoded, err := storage.ReadStateJSON(path, 16<<20)
	if err != nil || !json.Valid(decoded) {
		t.Fatal("valid inventory damaged", err)
	}
}
