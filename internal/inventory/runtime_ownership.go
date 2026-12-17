package inventory

import (
	"os"
	"strings"
)

// A merged-/usr spelling is an alias only when the two current files have the
// same kernel identity. Never infer ownership by string rewriting alone.
func runtimeOwnerAliases(root *os.Root, paths map[string]bool) map[string]string {
	aliases := map[string]string{}
	for name := range paths {
		alternate := ""
		for _, base := range []string{"/bin/", "/sbin/", "/lib/", "/lib64/"} {
			if strings.HasPrefix(name, base) {
				alternate = "/usr" + name
				break
			}
			if strings.HasPrefix(name, "/usr"+base) {
				alternate = strings.TrimPrefix(name, "/usr")
				break
			}
		}
		if alternate == "" {
			continue
		}
		a, e1 := root.Stat(strings.TrimPrefix(name, "/"))
		b, e2 := root.Stat(strings.TrimPrefix(alternate, "/"))
		if e1 == nil && e2 == nil && sameRuntimeFile(a, b) {
			aliases[name] = alternate
		}
	}
	for _, alias := range aliases {
		paths[alias] = true
	}
	return aliases
}

func applyRuntimeOwnerAliases(owners map[string][]Package, aliases map[string]string) {
	for name, alias := range aliases {
		if len(owners[name]) == 0 && len(owners[alias]) > 0 {
			owners[name] = owners[alias]
		}
	}
}
