package inventory

import (
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
)

var headerBlockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
var headerLineComment = regexp.MustCompile(`(?m)//[^\r\n]*`)
var headerDefine = regexp.MustCompile(`^#\s*define\s+([A-Z_][A-Z_0-9]*)\s+(.+?)\s*$`)

// This recognizes the upstream header grammar, not arbitrary C preprocessing.
// Reject conditional/redefined version fields instead of guessing which branch
// a local build used. Local headers still do not authenticate build provenance.
func runtimeHeaderVersion(component string, data []byte) (string, error) {
	text := headerLineComment.ReplaceAllString(headerBlockComment.ReplaceAllString(string(data), ""), "")
	fields := map[string]string{}
	keys := map[string]bool{}
	guard := ""
	switch component {
	case "python":
		for _, k := range []string{"PY_MAJOR_VERSION", "PY_MINOR_VERSION", "PY_MICRO_VERSION", "PY_RELEASE_LEVEL", "PY_RELEASE_LEVEL_FINAL", "PY_RELEASE_SERIAL", "PY_VERSION"} {
			keys[k] = true
		}
	case "nodejs":
		guard = "SRC_NODE_VERSION_H_"
		for _, k := range []string{"NODE_MAJOR_VERSION", "NODE_MINOR_VERSION", "NODE_PATCH_VERSION", "NODE_VERSION_IS_RELEASE"} {
			keys[k] = true
		}
	default:
		return "", errors.New("unsupported runtime header")
	}
	stack := []string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		directive := strings.Fields(strings.TrimSpace(strings.TrimPrefix(line, "#")))
		if strings.HasPrefix(line, "#") && len(directive) > 0 {
			switch directive[0] {
			case "if", "ifdef", "ifndef":
				branch := "conditional"
				if len(stack) == 0 && directive[0] == "ifndef" && len(directive) == 2 && directive[1] == guard && guard != "" {
					branch = guard
				}
				stack = append(stack, branch)
			case "else", "elif":
				if len(stack) == 0 {
					return "", errors.New("unbalanced header")
				}
				stack[len(stack)-1] = "conditional"
			case "endif":
				if len(stack) == 0 {
					return "", errors.New("unbalanced header")
				}
				stack = stack[:len(stack)-1]
			case "undef":
				if len(directive) > 1 && (keys[directive[1]] || directive[1] == "NODE_TAG") {
					return "", errors.New("version macro undefined")
				}
			}
		}
		m := headerDefine.FindStringSubmatch(line)
		if m == nil || !keys[m[1]] {
			continue
		}
		if _, exists := fields[m[1]]; exists {
			return "", errors.New("duplicate version macro")
		}
		if len(stack) > 1 || len(stack) == 1 && stack[0] != guard {
			return "", errors.New("conditional version macro")
		}
		fields[m[1]] = m[2]
	}
	if len(stack) != 0 || len(fields) != len(keys) {
		return "", errors.New("missing version macros")
	}
	parts := []string{"PY_MAJOR_VERSION", "PY_MINOR_VERSION", "PY_MICRO_VERSION"}
	if component == "nodejs" {
		parts = []string{"NODE_MAJOR_VERSION", "NODE_MINOR_VERSION", "NODE_PATCH_VERSION"}
	}
	numbers := []int{}
	for _, k := range parts {
		n, e := strconv.Atoi(fields[k])
		if e != nil || n < 0 || n > 9999 || strconv.Itoa(n) != fields[k] {
			return "", errors.New("invalid version number")
		}
		numbers = append(numbers, n)
	}
	version := fmt.Sprintf("%d.%d.%d", numbers[0], numbers[1], numbers[2])
	if component == "python" {
		if numbers[0] != 3 || numbers[1] < 11 || fields["PY_RELEASE_LEVEL"] != "PY_RELEASE_LEVEL_FINAL" || fields["PY_RELEASE_LEVEL_FINAL"] != "0xF" || fields["PY_RELEASE_SERIAL"] != "0" || fields["PY_VERSION"] != `"`+version+`"` {
			return "", errors.New("python version is not an exact final release")
		}
	} else {
		if fields["NODE_VERSION_IS_RELEASE"] != "1" {
			return "", errors.New("node version is not a final release")
		}
		// The official header has TWO NODE_TAG definitions in opposite branches.
		// Accept only the known default branch; a custom tag or additional define
		// must not be erased by preprocessing this as a bag of macros.
		compact := strings.Join(strings.Fields(text), "")
		canonical := `#ifndefNODE_TAG#ifNODE_VERSION_IS_RELEASE#defineNODE_TAG""#else#defineNODE_TAG"-pre"#endif`
		if strings.Count(compact, canonical) != 1 || strings.Count(compact, "#defineNODE_TAG") != 2 {
			return "", errors.New("unsupported node tag semantics")
		}
	}
	return version, nil
}

// The header prefix is derived from the version-bearing code object, never from
// another launcher's prefix. Nonstandard layouts remain explicit unknowns.
func runtimeHeaderPath(component, objectPath, version string, shared bool) (prefix, header string) {
	dir := path.Dir(objectPath)
	if shared {
		if path.Base(dir) != "lib" && path.Base(dir) != "lib64" {
			return "", ""
		}
	} else if path.Base(dir) != "bin" && path.Base(dir) != "sbin" {
		return "", ""
	}
	prefix = path.Dir(dir)
	if component == "nodejs" {
		return prefix, path.Join(prefix, "include/node/node_version.h")
	}
	parts := strings.Split(version, ".")
	if len(parts) != 3 || !nodeFinalVersion.MatchString(version) {
		return prefix, ""
	}
	return prefix, path.Join(prefix, "include/python"+parts[0]+"."+parts[1]+"/patchlevel.h")
}

func runtimeHeaderPrefixSafe(root *os.Root, prefix, header string) bool {
	rel := strings.TrimPrefix(header, strings.TrimSuffix(prefix, "/")+"/")
	if rel == header || rel == "" || strings.Contains(rel, "..") {
		return false
	}
	current := strings.TrimPrefix(prefix, "/")
	if current == "" {
		current = "."
	}
	for _, part := range strings.Split(rel, "/") {
		current = path.Join(current, part)
		info, err := root.Lstat(current)
		if os.IsNotExist(err) {
			return true
		}
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	return true
}

func readRuntimeHeader(root *os.Root, component, prefix, header string, reader evidenceReader) phpMetadata {
	m := phpMetadata{reason: "metadata_missing"}
	if header == "" {
		m.reason = "install_layout_unknown"
		return m
	}
	if !runtimeHeaderPrefixSafe(root, prefix, header) {
		m.reason = "metadata_prefix_symlink_or_unreadable"
		return m
	}
	name := strings.TrimPrefix(header, "/")
	before, err := root.Stat(name)
	if os.IsNotExist(err) {
		m.files = []runtimeMetadataFile{{path: name}}
		return m
	}
	if err != nil {
		m.reason = "metadata_unreadable"
		return m
	}
	data, err := reader(root, name, 64<<10)
	after, statErr := root.Stat(name)
	if err != nil || statErr != nil || !sameRuntimeFile(before, after) || !runtimeHeaderPrefixSafe(root, prefix, header) {
		m.reason = "metadata_unreadable_or_changed"
		if errors.Is(err, errSourceRuntimeBudget) {
			m.reason = "runtime_byte_budget"
		}
		return m
	}
	m.files = []runtimeMetadataFile{{path: name, info: after}}
	m.digest = digest("runtime-header-v1", component, name, string(data))
	m.version, err = runtimeHeaderVersion(component, data)
	if err != nil {
		m.reason = "metadata_invalid"
	} else {
		m.reason = ""
	}
	return m
}
