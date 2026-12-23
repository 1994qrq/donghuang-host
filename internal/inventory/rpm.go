package inventory

import (
	"bytes"
	"context"
	"donghuang/internal/workload"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Only query the host's fixed package-manager binary. Never execute a program
// discovered in /proc, or query the host database while scanning a fixture.
const rpmFormat = "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{VENDOR}\t%{RSAHEADER:pgpsig}\t%{MODULARITYLABEL}\t%{BUILDTIME}\t%{SIZE}\n"

type rpmOutput struct{ bytes.Buffer }

func (b *rpmOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 4<<20 {
		return 0, errors.New("RPM output exceeded 4 MiB")
	}
	return b.Buffer.Write(p)
}

// rpmRun returns what rpm printed and its exit code, or -1 if it did not finish.
func rpmRun(ctx context.Context, args ...string) (string, int, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/rpm", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	var out rpmOutput
	cmd.Stdout = &out
	err := cmd.Run()
	code := 0
	if err != nil {
		code = -1
		var status *exec.ExitError
		if errors.As(err, &status) {
			code = status.ExitCode()
		}
	}
	return out.String(), code, err
}

const (
	rpmOwnerPaths = 4096
	rpmOwnerBatch = 64
	rpmNotOwned   = " is not owned by any package"
)

type rpmRunner func(ctx context.Context, args ...string) (string, int, error)

// rpmFileOwners looks up the packages of several files. One rpm process per
// file costs several times as much as one for all of them.
func rpmFileOwners(ctx context.Context, paths []string, run rpmRunner, owners map[string][]Package) error {
	if len(paths) == 0 {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	out, code, err := run(ctx, append([]string{"-qf", "--qf", rpmFormat, "--"}, paths...)...)
	if len(paths) == 1 {
		found, err := rpmRecords(out, code, err)
		if err != nil {
			return errors.New("RPM file ownership query failed")
		}
		owners[paths[0]] = found
		return nil
	}
	if found, ok := matchRPMOwners(paths, out, code); ok {
		for path, packages := range found {
			owners[path] = packages
		}
		return nil
	}
	// The other half still gets its answer when one file cannot be resolved.
	half := len(paths) / 2
	return errors.Join(rpmFileOwners(ctx, paths[:half], run, owners), rpmFileOwners(ctx, paths[half:], run, owners))
}

// matchRPMOwners assigns one line of output to each path. rpm does not say
// which path a record answers, but it answers in order, prints at least one
// line for each path it can resolve and exits with the number of the others.
// As many lines as paths therefore only fit when no path is without an answer.
func matchRPMOwners(paths []string, out string, code int) (map[string][]Package, bool) {
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != len(paths) {
		return nil, false
	}
	owners, unowned := map[string][]Package{}, 0
	for i, path := range paths {
		if lines[i] == "file "+path+rpmNotOwned {
			owners[path] = []Package{}
			unowned++
			continue
		}
		found := parseRPMPackages(lines[i])
		if len(found) != 1 || strings.Count(lines[i], "\t") != 8 {
			return nil, false
		}
		owners[path] = found
	}
	return owners, code == unowned
}

func rpmQuery(ctx context.Context, args ...string) ([]Package, error) {
	return rpmRecords(rpmRun(ctx, args...))
}

func rpmRecords(out string, code int, err error) ([]Package, error) {
	if code == 1 && strings.Contains(out, rpmNotOwned) {
		return []Package{}, nil
	}
	// A partially parsed package database must not look like a complete inventory.
	if err == nil {
		seen := map[string]bool{}
		for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
			fields := strings.Split(line, "\t")
			if len(fields) != 9 || len(parseRPMPackages(line)) != 1 {
				return parseRPMPackages(out), errors.New("RPM inventory contains malformed records")
			}
			key := strings.Join(fields[:3], "\x00")
			if seen[key] {
				return parseRPMPackages(out), errors.New("RPM database contains duplicate installed records")
			}
			seen[key] = true
		}
	}
	return parseRPMPackages(out), err
}

func parseRPMPackages(data string) []Package {
	out := []Package{}
	seen := map[string]bool{}
	for _, line := range strings.Split(data, "\n") {
		f := strings.Split(line, "\t")
		if (len(f) != 4 && len(f) != 7 && len(f) != 9) || f[0] == "" || f[1] == "" || f[2] == "" || strings.ContainsAny(f[0]+f[1]+f[2], " /\\\r\x00") {
			continue
		}
		source := strings.TrimSuffix(f[3], ".src.rpm")
		// RPM source filenames end in -version-release.src.rpm; a package name
		// can itself contain dashes.
		for i := 0; i < 2; i++ {
			if at := strings.LastIndexByte(source, '-'); at > 0 {
				source = source[:at]
			}
		}
		if f[3] == "(none)" || !strings.HasSuffix(f[3], ".src.rpm") {
			source = f[0]
		}
		key := f[0] + "\x00" + f[1] + "\x00" + f[2]
		if !seen[key] {
			p := Package{Name: f[0], Version: f[1], Architecture: f[2], Source: source}
			if len(f) >= 7 {
				clean := func(s string) string {
					if s == "(none)" || len(s) > 512 || strings.ContainsAny(s, "\x00\r") {
						return ""
					}
					return s
				}
				p.Vendor, p.Signature, p.Module = clean(f[4]), clean(f[5]), clean(f[6])
				p.SourceRPM = clean(f[3])
			}
			if len(f) == 9 {
				var e1, e2 error
				p.BuildTime, e1 = strconv.ParseInt(f[7], 10, 64)
				p.InstalledSize, e2 = strconv.ParseInt(f[8], 10, 64)
				if e1 != nil || e2 != nil || p.BuildTime <= 0 || p.InstalledSize < 0 {
					continue
				}
			}
			out = append(out, p)
			seen[key] = true
		}
		if len(out) >= 8192 {
			break
		}
	}
	return out
}

func rpmInventory(parent context.Context, root string, files map[string]bool) ([]Package, map[string][]Package, error) {
	return rpmInventoryCached(parent, root, files, &scanCache{})
}
func rpmDBIdentity(root string) string {
	parts := []string{}
	for _, base := range []string{"var/lib/rpm", "usr/lib/sysimage/rpm"} {
		for _, name := range []string{"Packages", "rpmdb.sqlite", "rpmdb.sqlite-wal"} {
			p := filepath.Join(root, base, name)
			info, err := os.Stat(p)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil || !info.Mode().IsRegular() {
				return ""
			}
			// Alinux's SQLite RPM backend touches an empty WAL's ownership on
			// read-only queries, changing ctime without any transaction frames.
			// Empty and absent WALs are equivalent; keep all main-db and nonempty
			// WAL identity checks so real writes/checkpoints still invalidate scans.
			if name == "rpmdb.sqlite-wal" && info.Size() == 0 {
				continue
			}
			id := runtimeIdentity(info)
			if id == "" {
				return ""
			}
			parts = append(parts, p, id)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return digest(parts...)
}
func rpmInventoryCached(parent context.Context, root string, files map[string]bool, cache *scanCache) ([]Package, map[string][]Package, error) {
	owners := map[string][]Package{}
	if runtime.GOOS != "linux" || filepath.Clean(root) != "/" {
		return nil, owners, errors.New("RPM database queries require the native Linux root")
	}
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	key := rpmDBIdentity(root)
	if key == "" {
		return nil, owners, errors.New("RPM database identity unavailable; consistency cannot be verified")
	}
	packages := cache.packages
	var err error
	reuse := key != "" && key == cache.rpmKey && time.Since(cache.rpmAt) < 6*time.Hour
	if !reuse {
		packages, err = rpmQuery(ctx, "-qa", "--qf", rpmFormat)
		if err == nil {
			packages, err = readRPMRuntimeMetadata(ctx, packages)
		}
	}
	if err != nil || len(packages) == 0 || len(packages) >= 8192 {
		return packages, owners, errors.New("RPM package inventory unavailable or exceeded budget")
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		if strings.HasPrefix(p, "/") && len(p) <= 4096 && !strings.ContainsAny(p, "\x00\r\n") {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	var incomplete error
	if len(paths) > rpmOwnerPaths {
		paths = paths[:rpmOwnerPaths]
		incomplete = fmt.Errorf("RPM file ownership exceeded %d paths", rpmOwnerPaths)
	}
	unknown := []string{}
	for _, p := range paths {
		if found, ok := cache.owners[p]; reuse && ok {
			owners[p] = found
			continue
		}
		unknown = append(unknown, p)
	}
	for batch := range slices.Chunk(unknown, rpmOwnerBatch) {
		if err := workload.Checkpoint(ctx, "核验 RPM 文件归属"); err != nil {
			incomplete = err
			break
		}
		if err := rpmFileOwners(ctx, batch, rpmRun, owners); err != nil {
			if incomplete = ctx.Err(); incomplete != nil {
				break
			}
			incomplete = errors.New("RPM file ownership query failed")
		}
	}
	if key != "" && key == rpmDBIdentity(root) {
		cache.rpmKey, cache.packages, cache.owners = key, packages, owners
		if !reuse {
			cache.rpmAt = time.Now()
		}
	} else if key != "" {
		return nil, map[string][]Package{}, errors.New("RPM database changed during collection; evidence needs recollection")
	}
	return packages, owners, incomplete
}
