package inventory

import (
	"context"
	"errors"
	"os/exec"
	"strconv"
	"strings"
)

// Fixed RPM tags only: no filenames, scripts, or discovered programs execute.
const rpmCodeFormat = "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{INSTALLTIME}\n[%{FILECOLORS}\t%{FILEFLAGS}\t%{FILEMODES}\n]\036"

type packageRuntimeMetadata struct {
	InstalledAt int64
	CodeKind    string
}

func packageRuntimeKey(p Package) string {
	return p.Name + "\x00" + p.Version + "\x00" + p.Architecture
}

func parseRPMRuntimeMetadata(data string) (map[string]packageRuntimeMetadata, error) {
	out := map[string]packageRuntimeMetadata{}
	for _, record := range strings.Split(data, "\x1e") {
		if record == "" {
			continue
		}
		header, files, ok := strings.Cut(record, "\n")
		fields := strings.Split(header, "\t")
		if !ok || len(fields) != 4 || fields[0] == "" || fields[1] == "" || fields[2] == "" {
			return nil, errors.New("invalid RPM runtime metadata header")
		}
		installed, err := strconv.ParseInt(fields[3], 10, 64)
		if err != nil || installed <= 0 {
			return nil, errors.New("invalid RPM install time")
		}
		key := strings.Join(fields[:3], "\x00")
		if _, exists := out[key]; exists {
			return nil, errors.New("duplicate RPM runtime metadata")
		}
		kind, elfCount := "elf_only", 0
		unknownTags := false
		for _, line := range strings.Split(files, "\n") {
			if line == "" {
				continue
			}
			v := strings.Split(line, "\t")
			if len(v) != 3 {
				return nil, errors.New("invalid RPM file metadata")
			}
			if v[0] == "(none)" || v[1] == "(none)" || v[2] == "(none)" {
				unknownTags = true
				continue
			}
			color, e1 := strconv.ParseUint(v[0], 10, 32)
			flags, e2 := strconv.ParseUint(v[1], 10, 32)
			mode, e3 := strconv.ParseUint(v[2], 10, 16)
			if e1 != nil || e2 != nil || e3 != nil {
				return nil, errors.New("unknown RPM file metadata")
			}
			if flags&(2|128) != 0 {
				continue
			} // documentation / license, not application code
			fileType := mode & 0170000
			if fileType == 0040000 || fileType == 0120000 {
				continue
			} // directory / symbolic link
			if fileType != 0100000 || color != 1 && color != 2 {
				kind = "mixed"
				continue
			}
			elfCount++
		}
		if elfCount == 0 && kind == "elf_only" {
			kind = "unknown"
		}
		if unknownTags {
			kind = "unknown"
		}
		out[key] = packageRuntimeMetadata{InstalledAt: installed, CodeKind: kind}
		if len(out) > 8192 {
			return nil, errors.New("RPM runtime metadata exceeds package budget")
		}
	}
	if len(out) == 0 {
		return nil, errors.New("empty RPM runtime metadata")
	}
	return out, nil
}

func readRPMRuntimeMetadata(ctx context.Context, packages []Package) ([]Package, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/rpm", "-qa", "--qf", rpmCodeFormat)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	var output rpmOutput
	cmd.Stdout = &output
	if err := cmd.Run(); err != nil {
		return packages, err
	}
	meta, err := parseRPMRuntimeMetadata(output.String())
	if err != nil {
		return packages, err
	}
	if len(meta) != len(packages) {
		return packages, errors.New("RPM runtime metadata package set differs")
	}
	result := append([]Package{}, packages...)
	for i := range result {
		m, ok := meta[packageRuntimeKey(result[i])]
		if !ok {
			return packages, errors.New("RPM runtime metadata identity mismatch")
		}
		result[i].InstallTime, result[i].CodeKind = m.InstalledAt, m.CodeKind
	}
	return result, nil
}
