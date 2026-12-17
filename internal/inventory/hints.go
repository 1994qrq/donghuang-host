package inventory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Identification hints for the asset model. Only option names, the
// interpreter's entry point and template unit names leave the host. The
// collector cannot know which options take a value, so a bare option always
// swallows the following token; positional arguments, anything after "--",
// directories, environment and unit instance names are never forwarded.
var unitName = regexp.MustCompile(`^[A-Za-z0-9@_.:-]{1,96}\.service$`)
var optionName = regexp.MustCompile(`^(?:-[A-Za-z]|--[A-Za-z][A-Za-z0-9-]{1,40})$`)
var moduleName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]{0,80}$`)
var scriptName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
var ipv4Like = regexp.MustCompile(`[0-9]{1,3}(?:[.-][0-9]{1,3}){3}`)
var manifestIdentity = regexp.MustCompile(`^(@[a-z0-9_.-]{1,60}/)?[a-zA-Z0-9_.-]{1,80}(/[a-zA-Z0-9_.-]{1,80})?$`)
var scriptExtensions = []string{".js", ".mjs", ".cjs", ".ts", ".py", ".php", ".rb", ".pl", ".jar", ".war", ".sh", ".lua"}

// outboundUnit reduces template instances (ssh@<connection>.service) to the
// template name and drops names that embed an address.
func outboundUnit(unit string) string {
	if !unitName.MatchString(unit) {
		return ""
	}
	if at := strings.IndexByte(unit, '@'); at >= 0 {
		unit = unit[:at] + "@.service"
	}
	if strings.ContainsRune(unit, ':') || ipv4Like.MatchString(unit) {
		return ""
	}
	return unit
}

// Runtimes whose entry point may be forwarded, keyed by the executable the
// kernel reports for the process (/proc/<pid>/exe), never by argv[0], which a
// process can set freely. Each runtime only accepts its own script types.
var runtimeScripts = map[string][]string{
	"python": {".py"},
	"node":   {".js", ".mjs", ".cjs", ".ts"},
	"php":    {".php"},
	"ruby":   {".rb"},
	"perl":   {".pl"},
	"lua":    {".lua"},
	"shell":  {".sh"},
	"java":   {".jar", ".war"},
}

// Options that make an interpreter run code given on the command line. After
// one of these, later positional arguments belong to that code and are never
// an entry file, so entry extraction stops.
var inlineCode = map[string]map[string]bool{
	"python": {"-c": true},
	"node":   {"-e": true, "-p": true, "--eval": true, "--print": true},
	"php":    {"-r": true, "-B": true, "-R": true, "-F": true, "-E": true},
	"ruby":   {"-e": true},
	"perl":   {"-e": true, "-E": true},
	"lua":    {"-e": true},
	"shell":  {"-c": true},
}
var pythonExe = regexp.MustCompile(`^python[0-9]*(\.[0-9]+)?$`)
var phpExe = regexp.MustCompile(`^php[0-9.]*(-cgi)?$`)
var luaExe = regexp.MustCompile(`^lua(jit|[0-9.]*)$`)

func interpreterOf(executable string) string {
	base := filepath.Base(strings.TrimSuffix(executable, " (deleted)"))
	switch {
	case pythonExe.MatchString(base):
		return "python"
	case base == "node" || base == "nodejs" || base == "bun" || base == "deno":
		return "node"
	case phpExe.MatchString(base):
		return "php"
	case base == "ruby", base == "perl", base == "java":
		return base
	case luaExe.MatchString(base):
		return "lua"
	case base == "bash" || base == "sh" || base == "dash":
		return "shell"
	}
	return ""
}

// entryScript accepts an interpreter's script argument when it has one of the
// runtime's script extensions, or (Python and Node only) names a launcher
// installed in a bin directory such as .../venv/bin/uvicorn.
func entryScript(runtime, token string) string {
	base := filepath.Base(token)
	if !scriptName.MatchString(base) {
		return ""
	}
	lower := strings.ToLower(base)
	for _, ext := range runtimeScripts[runtime] {
		if strings.HasSuffix(lower, ext) {
			return base
		}
	}
	dir := filepath.Base(filepath.Dir(token))
	if (runtime == "python" || runtime == "node") && strings.HasPrefix(token, "/") && (dir == "bin" || dir == ".bin") {
		return base
	}
	return ""
}

// commandHints forwards option names for every program. Only for a verified
// interpreter does it also forward the entry point: the first positional
// argument, "python -m <module>" or "java -jar <file>", and only while no
// inline-code or uncertain option has selected a different entry. Option
// values, positional arguments and everything after "--" are dropped.
func commandHints(executable string, argv []string) []string {
	runtime := interpreterOf(executable)
	out := []string{}
	add := func(v string) {
		if len(out) < 12 && !contains(out, v) {
			out = append(out, v)
		}
	}
	entryOpen := runtime != ""
	for i := 1; i < len(argv) && i < 64; i++ {
		token := argv[i]
		if token == "--" {
			break
		}
		if strings.HasPrefix(token, "-") {
			name, _, inline := strings.Cut(token, "=")
			if !optionName.MatchString(name) && !(runtime == "java" && name == "-jar") {
				// Grouped short options (-Bc), "-" (script from stdin) and other
				// forms whose meaning is uncertain end entry extraction. Java has
				// no inline mode and only accepts an explicit -jar entry.
				if runtime != "java" {
					entryOpen = false
				}
				continue
			}
			if inlineCode[runtime][name] {
				entryOpen = false
			}
			if inline {
				add(name + "=")
				continue
			}
			add(name)
			if entryOpen && i+1 < len(argv) && (runtime == "python" && name == "-m" && moduleName.MatchString(argv[i+1]) || runtime == "java" && name == "-jar" && entryScript(runtime, argv[i+1]) != "") {
				if name == "-m" {
					add(argv[i+1])
				} else {
					add(entryScript(runtime, argv[i+1]))
				}
				entryOpen = false
				i++
				continue
			}
			if i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "-") {
				i++
			}
			continue
		}
		if entryOpen && runtime != "java" {
			if entry := entryScript(runtime, token); entry != "" {
				add(entry)
			}
		}
		entryOpen = false
	}
	return out
}

func manifestName(root *os.Root, cwd string) string {
	if !strings.HasPrefix(cwd, "/") || len(cwd) > 2048 || cwd == "/" {
		return ""
	}
	for _, file := range []string{"package.json", "composer.json"} {
		b, err := read(root, strings.TrimPrefix(cwd, "/")+"/"+file, 256<<10)
		if err != nil {
			continue
		}
		var m struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(b, &m) == nil && manifestIdentity.MatchString(m.Name) {
			return m.Name
		}
	}
	return ""
}
