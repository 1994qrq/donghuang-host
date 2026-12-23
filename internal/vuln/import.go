package vuln

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"donghuang/internal/inventory"
)

// Import accepts original distributor files. It verifies the parser and target
// release before publishing atomically. Imported bytes are never represented as
// independently authenticated or as a fresh successful network retrieval.
func (e *Engine) Import(ctx context.Context, kind string, reader io.Reader, s inventory.Snapshot) (Source, error) {
	if kind != "distro" {
		return Source{}, errors.New("当前离线导入接受发行版原始情报：Ubuntu OVAL .xml.bz2 或 Debian tracker JSON")
	}
	id, raw, err := distroURL(s)
	if err != nil {
		return Source{}, err
	}
	if err = os.MkdirAll(e.Dir, 0700); err != nil {
		return Source{}, err
	}
	tmp, err := os.CreateTemp(e.Dir, "import-*")
	if err != nil {
		return Source{}, err
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(tmp, io.LimitReader(reader, (128<<20)+1))
	ce := tmp.Close()
	if err == nil {
		err = ce
	}
	if err != nil {
		return Source{}, err
	}
	if n == 0 || n > 128<<20 {
		return Source{}, errors.New("导入文件为空或超过 128 MiB")
	}
	sum, err := fileHash(tmp.Name())
	if err != nil {
		return Source{}, err
	}
	src := Source{ID: id, URL: raw, State: "imported", Imported: true, Retrieved: time.Now().UTC(), Checked: time.Now().UTC(), SHA256: sum, Detail: "管理员提供的离线文件；导入时间不代表源发布时间"}
	var match *DistroMatch
	if s.OS["ID"] == "ubuntu" {
		match, err = Ubuntu(ctx, tmp.Name(), src, s, nil)
	} else {
		match, err = Debian(ctx, tmp.Name(), src, s, nil)
	}
	if err != nil {
		return Source{}, err
	}
	src.Records = match.Records
	path := filepath.Join(e.Dir, "offline-"+id+".feed")
	if err = replaceFile(tmp.Name(), path); err != nil {
		return Source{}, err
	}
	if err = writeJSON(path+".json", src); err != nil {
		return Source{}, err
	}
	return src, nil
}
func (e *Engine) exportOfflineMetadata() ([]Source, error) {
	paths, err := filepath.Glob(filepath.Join(e.Dir, "offline-*.feed.json"))
	if err != nil {
		return nil, err
	}
	out := []Source{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		var s Source
		if json.Unmarshal(b, &s) != nil {
			return nil, errors.New("invalid import metadata")
		}
		out = append(out, s)
	}
	return out, nil
}
