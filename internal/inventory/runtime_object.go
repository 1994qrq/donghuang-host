package inventory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"donghuang/internal/workload"
)

type runtimeCountedReaderAt struct {
	probe *runtimeProbeContext
	r     io.ReaderAt
	next  int64
}

func (r *runtimeCountedReaderAt) ReadAt(b []byte, off int64) (int, error) {
	if err := r.probe.ctx.Err(); err != nil {
		return 0, err
	}
	if r.next == 0 || r.probe.remaining <= r.next {
		if err := workload.Checkpoint(r.probe.ctx, "核验运行核心 ELF 元数据"); err != nil {
			return 0, err
		}
		r.next = r.probe.remaining - (1 << 20)
	}
	if int64(len(b)) > r.probe.remaining {
		return 0, errSourceRuntimeBudget
	}
	n, err := r.r.ReadAt(b, off)
	r.probe.remaining -= int64(n)
	return n, err
}

func runtimeStreamHash(ctx context.Context, r io.Reader) (string, int64, error) {
	h := sha256.New()
	buf := make([]byte, 64<<10)
	var total int64
	for {
		if err := workload.Checkpoint(ctx, "分块核验运行代码对象"); err != nil {
			return "", total, err
		}
		n, err := r.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
			total += int64(n)
		}
		if err == io.EOF {
			return hex.EncodeToString(h.Sum(nil)), total, nil
		}
		if err != nil {
			return "", total, err
		}
	}
}

func runtimeParserReason(err error) string {
	switch {
	case errors.Is(err, errSourceRuntimeBudget):
		return "runtime_byte_budget"
	case errors.Is(err, errRuntimeELFBudget):
		return "elf_metadata_budget"
	case errors.Is(err, errRuntimeSymbolAbsent):
		return "version_symbol_absent"
	case errors.Is(err, errRuntimeSymbolImported):
		return "version_symbol_imported"
	case errors.Is(err, errRuntimeELFSectionsUnavailable):
		return "elf_sections_unavailable"
	case errors.Is(err, errRuntimeSymbolNotFileBacked):
		return "version_symbol_not_file_backed"
	case errors.Is(err, errRuntimeELFRelocationUnsupported):
		return "elf_relocation_unsupported"
	case errors.Is(err, errRuntimeSymbolConflict):
		return "binary_version_conflict"
	case errors.Is(err, errNodeReleaseMarkers):
		return "binary_version_unverified"
	case errors.Is(err, errNodeDevelopmentVersion):
		return "development_version"
	default:
		return "binary_read_or_version_invalid"
	}
}

// Byte interpretations are domain-separated from PHP and from plain launcher
// hashes. All random-access metadata reads and sequential hashing spend the same
// scan budget. Cached interpretations never cache process-currentness.
func (c *runtimeProbeContext) probeObject(f *os.File, before os.FileInfo, method, process string) runtimeByteProbe {
	fileKey := runtimeIdentity(before)
	if fileKey == "" {
		fileKey = "uncacheable/" + process + "/" + f.Name()
	}
	id := digest("runtime-file-generation", fileKey)
	fail := func(code string) runtimeByteProbe {
		return runtimeByteProbe{build: RuntimeBuild{FileIdentity: id}, checked: time.Now().UTC(), failureCode: code}
	}
	c.objects[fileKey] = true
	key := method + "/" + fileKey
	if p, ok := c.current.bytes[key]; ok {
		return p
	}
	if !strings.HasPrefix(fileKey, "uncacheable/") {
		if p, ok := c.previous.bytes[key]; ok && p.reusable && p.failureCode == "" && c.clock.Verified && p.clockBasis <= c.clock.BootUnix+2 && (p.build.SHA256 != "" || strings.HasSuffix(method, "-layout-v1")) && time.Since(p.checked) >= 0 && time.Since(p.checked) < 6*time.Hour {
			p.bytesRead, p.cacheHit = 0, true
			c.current.bytes[key] = p
			return p
		}
	}
	if !c.readObjects[fileKey] && len(c.readObjects) >= 8 {
		return fail("binary_count_budget")
	}
	c.readObjects[fileKey] = true
	left := c.remaining
	p := fail("")
	if before.Size() > 128<<20 {
		p.failureCode = "binary_size_budget"
	} else if before.Size() > c.remaining {
		p.failureCode = "runtime_byte_budget"
	} else {
		var err error
		var n int64
		r := &runtimeCountedReader{c, f, before.Size()}
		switch method {
		case "python-layout-v1", "nodejs-layout-v1":
			var view *runtimeELFReader
			view, err = openRuntimeELF(&runtimeCountedReaderAt{probe: c, r: f}, before.Size())
			if err == nil {
				p.needed, err = view.neededLibraries()
			}
			if err == nil && method == "python-layout-v1" {
				var defs []pythonSymbolDefinition
				defs, err = view.pythonDefinitions()
				if errors.Is(err, errRuntimeSymbolImported) {
					err = nil
				}
				p.pythonDefined = len(defs) > 0
			}
			// A layout probe intentionally reads only bounded ELF metadata. It
			// carries no digest; reuse requires a stable, mature file generation.
			n = before.Size()
		case "node-release-urls-v1":
			p.build.SHA256, p.build.Version, n, err = streamNodeVersion(c.ctx, r)
		case "python-py-version-v1":
			var v pythonELFVersion
			v, err = readPythonELFVersion(&runtimeCountedReaderAt{probe: c, r: f}, before.Size())
			if err == nil {
				p.build.Version = v.Version
				if !v.Final {
					err = errNodeDevelopmentVersion
				} else {
					p.build.SHA256, n, err = runtimeStreamHash(c.ctx, r)
				}
			}
		default:
			p.build.SHA256, n, err = runtimeStreamHash(c.ctx, r)
		}
		after, statErr := f.Stat()
		if err != nil {
			p.failureCode = runtimeParserReason(err)
		} else if statErr != nil || n != before.Size() || !sameRuntimeFile(before, after) {
			p.failureCode = "binary_changed_during_read"
		}
	}
	p.bytesRead = left - c.remaining
	p.clockBasis = c.clock.BootUnix
	p.reusable = p.failureCode == "" && c.clock.Verified && runtimeChangedUnix(before) > 0 && runtimeChangedUnix(before) <= p.checked.Unix()-2
	c.current.bytes[key] = p
	return p
}
