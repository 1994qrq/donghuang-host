package inventory

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
)

var pythonDistributionName = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,198}[A-Za-z0-9])?$`)
var pythonNameSeparators = regexp.MustCompile(`[-_.]+`)
var pythonDistributionDirectory = regexp.MustCompile(`^/usr/lib(?:64)?/python3(?:\.[0-9]+)?/(?:site|dist)-packages$`)

func normalizePythonName(s string) (string, bool) {
	if !pythonDistributionName.MatchString(s) {
		return "", false
	}
	return pythonNameSeparators.ReplaceAllString(strings.ToLower(s), "-"), true
}

// Installed core metadata is a header block, not a scan for strings anywhere in
// the file. Never consume the description body as a later identity declaration.
func parsePythonMetadata(b []byte) (name, version string, err error) {
	if len(b) > 256<<10 || bytes.IndexByte(b, 0) >= 0 {
		return "", "", errors.New("invalid metadata size or encoding")
	}
	seen := map[string]bool{}
	previous := ""
	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSuffix(raw, "\r")
		if line == "" {
			break
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			if previous == "name" || previous == "version" || previous == "" {
				return "", "", errors.New("folded metadata identity needs review")
			}
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			return "", "", errors.New("malformed metadata header")
		}
		value = strings.TrimSpace(value)
		previous = strings.ToLower(key)
		if (previous == "name" || previous == "version") && seen[previous] {
			return "", "", errors.New("duplicate metadata identity")
		}
		seen[previous] = true
		switch previous {
		case "name":
			if name != "" {
				return "", "", errors.New("duplicate metadata name")
			}
			name = value
		case "version":
			if version != "" {
				return "", "", errors.New("duplicate metadata version")
			}
			version = value
		}
	}
	if _, ok := normalizePythonName(name); !ok || version == "" || len(version) > 100 || strings.ContainsAny(version, "\r\n\t ") {
		return "", "", errors.New("invalid metadata identity")
	}
	return name, version, nil
}

// Duplicate keys, including encoding/json's case-fold aliases, cannot silently
// replace provenance or installed versions. Limits are independent of file size.
func decodeAppJSON(b []byte, target any) error {
	if len(b) > 2<<20 {
		return errors.New("application JSON exceeds byte limit")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	tokens := 0
	var walk func(int) error
	walk = func(depth int) error {
		tokens++
		if depth > 24 || tokens > 131072 {
			return errors.New("application JSON structure limit")
		}
		t, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		if delim == '{' {
			seen := map[string]bool{}
			for d.More() {
				key, e := d.Token()
				if e != nil {
					return e
				}
				s, ok := key.(string)
				if !ok {
					return errors.New("invalid JSON key")
				}
				for _, r := range s {
					if r > 127 {
						return errors.New("unsupported non-ASCII metadata key")
					}
				}
				s = strings.ToLower(s)
				if seen[s] || len(seen) >= 8192 {
					return errors.New("duplicate JSON key or object limit")
				}
				seen[s] = true
				if err = walk(depth + 1); err != nil {
					return err
				}
			}
			t, err = d.Token()
			if err != nil || t != json.Delim('}') {
				return errors.New("invalid JSON object")
			}
			return nil
		}
		if delim == '[' {
			for d.More() {
				if err = walk(depth + 1); err != nil {
					return err
				}
			}
			t, err = d.Token()
			if err != nil || t != json.Delim(']') {
				return errors.New("invalid JSON array")
			}
			return nil
		}
		return errors.New("invalid JSON delimiter")
	}
	if err := walk(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return json.Unmarshal(b, target)
}

type appNodeManifest struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Private bool   `json:"private"`
}

func parseNodeManifest(b []byte) (appNodeManifest, error) {
	var m appNodeManifest
	if err := decodeAppJSON(b, &m); err != nil {
		return m, err
	}
	if !depName.MatchString(m.Name) || !depVersion.MatchString(m.Version) || strings.ContainsAny(m.Version, " <>=~^*|") {
		return m, errors.New("invalid installed npm identity")
	}
	return m, nil
}

func pythonMetadataOrigin(installer string, direct []byte) (string, error) {
	installer = strings.ToLower(strings.TrimSpace(installer))
	switch installer {
	case "debian", "ubuntu", "rpm", "dnf", "yum":
		return "distribution", nil
	}
	if len(direct) > 0 {
		var fields map[string]json.RawMessage
		if err := decodeAppJSON(direct, &fields); err != nil {
			return "unknown", err
		}
		if fields["url"] == nil {
			return "unknown", errors.New("direct URL missing origin")
		}
		// An explicit direct URL records a non-index install, even if its host
		// happens to be a public index. Do not persist potentially secret URLs.
		return "non_index", nil
	}
	if installer == "pip" || installer == "uv" {
		// INSTALLER records the installer, not the index. Private indexes can
		// publish a different package under the same name as the public index.
		return "index_unspecified", nil
	}
	return "unknown", nil
}
