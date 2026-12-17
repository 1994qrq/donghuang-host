package inventory

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

type runtimeMetadataFile struct {
	path string
	info os.FileInfo
}

type phpMetadata struct {
	version, digest, reason string
	files                   []runtimeMetadataFile
}

// The version and digest come from the same bounded reads. Never validate one
// read and then cache a different, later read of an installation's metadata.
func readPHPMeta(root *os.Root, executable string, readers ...evidenceReader) phpMetadata {
	read := chooseReader(readers)
	meta := phpMetadata{reason: "metadata_missing"}
	dir := filepath.Dir(executable)
	if filepath.Base(dir) != "bin" && filepath.Base(dir) != "sbin" {
		meta.reason = "install_layout_unknown"
		return meta
	}
	prefix := filepath.Dir(dir)
	paths := []string{filepath.Join(prefix, "include/php/main/php_version.h"), filepath.Join(prefix, "bin/php-config")}
	parts := []string{"php-metadata-v2"}
	for i, path := range paths {
		name := strings.TrimPrefix(filepath.ToSlash(path), "/")
		before, err := root.Stat(name)
		if os.IsNotExist(err) {
			meta.files = append(meta.files, runtimeMetadataFile{path: name})
			parts = append(parts, name, "absent")
			continue
		}
		if err != nil {
			meta.reason = "metadata_unreadable"
			return meta
		}
		data, readErr := read(root, name, 64<<10)
		after, statErr := root.Stat(name)
		if readErr != nil || statErr != nil || !sameRuntimeFile(before, after) {
			meta.reason = "metadata_unreadable_or_changed"
			if errors.Is(readErr, errSourceRuntimeBudget) {
				meta.reason = "runtime_byte_budget"
			}
			return meta
		}
		meta.files = append(meta.files, runtimeMetadataFile{path: name, info: after})
		parts = append(parts, name, string(data))
		re := phpHeader
		if i == 1 {
			re = phpConfig
		}
		matches := re.FindAllSubmatch(data, -1)
		if len(matches) != 1 {
			meta.reason = "metadata_invalid"
			return meta
		}
		version := string(matches[0][1])
		if meta.version != "" && meta.version != version {
			meta.reason = "metadata_conflict"
			return meta
		}
		meta.version = version
	}
	meta.digest = digest(parts...)
	if meta.version != "" {
		meta.reason = ""
	}
	return meta
}

func (m phpMetadata) unchanged(root *os.Root) bool {
	if len(m.files) == 0 {
		return false
	}
	for _, file := range m.files {
		info, err := root.Stat(file.path)
		if file.info == nil {
			if !os.IsNotExist(err) {
				return false
			}
		} else if err != nil || !sameRuntimeFile(file.info, info) {
			return false
		}
	}
	return true
}

func (m phpMetadata) sameHostView(host *os.Root) bool { return m.hostView(host) == "same" }

func (m phpMetadata) hostView(host *os.Root) string {
	if len(m.files) == 0 || m.reason != "" {
		return "unknown"
	}
	for _, file := range m.files {
		current, err := host.Stat(file.path)
		if file.info == nil {
			if err == nil {
				return "different"
			}
			if !os.IsNotExist(err) {
				return "unknown"
			}
		} else {
			if os.IsNotExist(err) {
				return "different"
			}
			if err != nil {
				return "unknown"
			}
			if !os.SameFile(file.info, current) {
				return "different"
			}
			if !sameRuntimeFile(file.info, current) {
				return "unknown"
			}
		}
	}
	return "same"
}
