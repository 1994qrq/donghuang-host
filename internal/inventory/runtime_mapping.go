package inventory

import (
	"errors"
	"os"
	"strconv"
	"strings"
)

// A PHP worker with ImageMagick maps about 150 executable files, a Java or
// browser process several hundred. The byte budgets already bound the work.
const processMappingLimit = 1024

type runtimeMapping struct {
	Path       string
	Major      uint64
	Minor      uint64
	Inode      uint64
	Deleted    bool
	HostMatch  bool
	HostStale  bool
	Unverified bool // the file at this path could not be matched to the mapping
}

// maps has five whitespace-delimited columns followed by an unquoted pathname.
// Splitting the pathname with Fields silently corrupts names containing spaces.
func parseRuntimeMappings(data []byte, limit int) ([]runtimeMapping, bool, error) {
	result := []runtimeMapping{}
	seen := map[string]bool{}
	truncated := false
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		fields := []string{}
		rest := line
		for len(fields) < 5 {
			rest = strings.TrimLeft(rest, " \t")
			end := strings.IndexAny(rest, " \t")
			if end < 0 {
				fields = append(fields, rest)
				rest = ""
				break
			}
			fields = append(fields, rest[:end])
			rest = rest[end:]
		}
		if len(fields) != 5 || len(fields[1]) != 4 {
			return result, truncated, errors.New("invalid maps record")
		}
		path := strings.TrimLeft(rest, " \t")
		if !strings.Contains(fields[1], "x") || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "/memfd:") || path == "/dev/zero" || path == "/dev/zero (deleted)" {
			continue
		}
		m := runtimeMapping{Path: strings.TrimSuffix(path, " (deleted)"), Deleted: strings.HasSuffix(path, " (deleted)")}
		maj, min, ok := strings.Cut(fields[3], ":")
		var e1, e2, e3 error
		m.Major, e1 = strconv.ParseUint(maj, 16, 32)
		m.Minor, e2 = strconv.ParseUint(min, 16, 32)
		m.Inode, e3 = strconv.ParseUint(fields[4], 10, 64)
		if !ok || e1 != nil || e2 != nil || e3 != nil || m.Inode == 0 || strings.Contains(m.Path, `\012`) {
			return result, truncated, errors.New("unverifiable maps file identity")
		}
		key := fields[3] + "/" + fields[4] + "/" + path
		if seen[key] {
			continue
		}
		if len(result) >= limit {
			truncated = true
			continue
		}
		seen[key] = true
		result = append(result, m)
	}
	return result, truncated, nil
}

func collectRuntimeMappings(pd *processDirectory, proc *Process, bytesLeft *int64) {
	proc.MapsState, proc.RuntimeState = "complete", "current"
	mark := func(state, detail string) {
		if state == "stale" || proc.RuntimeState != "stale" {
			proc.RuntimeState = state
		}
		if len(proc.RuntimeEvidence) < 32 && !contains(proc.RuntimeEvidence, detail) {
			proc.RuntimeEvidence = append(proc.RuntimeEvidence, detail)
		}
	}
	if strings.HasSuffix(proc.Executable, " (deleted)") {
		mark("stale", "executable_deleted")
	}
	if *bytesLeft <= 0 {
		proc.MapsState = "partial"
		mark("unknown", "maps_global_budget")
		return
	}
	limit := min(2<<20, *bytesLeft)
	b, err := read(pd.root, "maps", limit)
	*bytesLeft -= int64(len(b))
	if err != nil {
		*bytesLeft -= limit
		proc.MapsState = "partial"
		mark("unknown", "maps_unreadable_or_over_budget")
		return
	}
	mappings, truncated, parseErr := parseRuntimeMappings(b, processMappingLimit)
	if truncated || parseErr != nil {
		proc.MapsState = "partial"
		mark("unknown", "maps_incomplete")
	}
	fs, fsErr := pd.filesystem()
	if fsErr == nil {
		defer fs.Close()
	}
	for i := range mappings {
		m := &mappings[i]
		var scoped, host os.FileInfo
		var scopedErr error
		if fsErr == nil {
			scoped, scopedErr = fs.Stat(strings.TrimPrefix(m.Path, "/"))
		} else {
			scopedErr = fsErr
		}
		host, _ = pd.host.Stat(strings.TrimPrefix(m.Path, "/"))
		m.HostMatch = proc.ExecutionScope.HostDerived() && matchesMapping(host, m.Major, m.Minor, m.Inode) && !m.Deleted
		if m.Deleted {
			// A known host root plus identical current replacement permits only a
			// negative stale attribution. It never certifies the replacement.
			m.HostStale = proc.ExecutionScope.HostDerived() && scopedErr == nil && host != nil && os.SameFile(scoped, host)
			mark("stale", "mapped_file_deleted:"+digest(m.Path))
		} else if scopedErr != nil || !matchesMapping(scoped, m.Major, m.Minor, m.Inode) {
			m.Unverified = true
			mark("unknown", "mapped_file_identity_unverified:"+digest(m.Path))
		}
		if m.HostMatch {
			proc.MappedFiles = append(proc.MappedFiles, m.Path)
		}
		if m.HostStale {
			proc.StaleMappedFiles = append(proc.StaleMappedFiles, m.Path)
		}
	}
	proc.mappings = mappings
}
