package hostagent

import (
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// aliaser replaces values that identify people or networks with stable code
// names before text leaves the host, and maps them back for display. The map
// lives with the conversation, so "外部地址A" means the same address in every
// turn and after a restart.
type aliaser struct {
	toReal   map[string]string
	toAlias  map[string]string
	accounts []string
}

var (
	ipv4Pattern = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ipv6Pattern = regexp.MustCompile(`(?i)\b[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}\b`)
)

func newAliaser(aliases map[string]string, accounts []string) *aliaser {
	z := &aliaser{toReal: map[string]string{}, toAlias: map[string]string{}}
	for alias, real := range aliases {
		z.toReal[alias] = real
		z.toAlias[real] = alias
	}
	for _, name := range accounts {
		if len(name) >= 2 {
			z.accounts = append(z.accounts, name)
		}
	}
	sort.Slice(z.accounts, func(i, j int) bool { return len(z.accounts[i]) > len(z.accounts[j]) })
	return z
}

func letters(n int) string {
	s := ""
	for n >= 0 {
		s = string(rune('A'+n%26)) + s
		n = n/26 - 1
	}
	return s
}

func (z *aliaser) name(real, category string) string {
	if alias, ok := z.toAlias[real]; ok {
		return alias
	}
	n := 0
	for alias := range z.toReal {
		if strings.HasPrefix(alias, category) {
			n++
		}
	}
	alias := category + letters(n)
	z.toReal[alias] = real
	z.toAlias[real] = alias
	return alias
}

// ip names an address by what it is, so the model can still reason about a
// test range or a LAN peer without learning the address itself.
func (z *aliaser) ip(s string) string {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	addr = addr.Unmap()
	switch {
	case addr.IsLoopback() || addr.IsUnspecified():
		return addr.String()
	case testSource(addr.String()):
		return z.name(addr.String(), "测试地址")
	case addr.IsPrivate() || addr.IsLinkLocalUnicast():
		return z.name(addr.String(), "内网地址")
	}
	return z.name(addr.String(), "外部地址")
}

func wordChar(b byte) bool {
	return b == '_' || b == '-' || b == '.' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func replaceWord(s, word, repl string) string {
	var out strings.Builder
	for {
		i := strings.Index(s, word)
		if i < 0 {
			out.WriteString(s)
			return out.String()
		}
		end := i + len(word)
		if (i > 0 && wordChar(s[i-1])) || (end < len(s) && wordChar(s[end])) {
			out.WriteString(s[:end])
			s = s[end:]
			continue
		}
		out.WriteString(s[:i] + repl)
		s = s[end:]
	}
}

// text hides addresses and login names inside free text such as paths,
// summaries and the operator's own messages.
func (z *aliaser) text(s string) string {
	s = ipv4Pattern.ReplaceAllStringFunc(s, z.ip)
	s = ipv6Pattern.ReplaceAllStringFunc(s, func(m string) string {
		if _, err := netip.ParseAddr(m); err != nil {
			return m
		}
		return z.ip(m)
	})
	for _, name := range z.accounts {
		if strings.Contains(s, name) {
			s = replaceWord(s, name, z.name(name, "账号"))
		}
	}
	return s
}

// reveal maps code names back to the real values for the local console.
func (z *aliaser) reveal(s string) string {
	aliases := make([]string, 0, len(z.toReal))
	for alias := range z.toReal {
		aliases = append(aliases, alias)
	}
	sort.Slice(aliases, func(i, j int) bool { return len(aliases[i]) > len(aliases[j]) })
	for _, alias := range aliases {
		s = strings.ReplaceAll(s, alias, z.toReal[alias])
	}
	return s
}

func (z *aliaser) export() map[string]string {
	out := make(map[string]string, len(z.toReal))
	for k, v := range z.toReal {
		out[k] = v
	}
	return out
}

// loginAccounts lists ordinary login names (UID 1000 up) so they can be hidden;
// system accounts such as root or www-data carry no personal identity.
func (a *Agent) loginAccountsLocked() []string {
	out := []string{}
	for uid, name := range a.accountNamesLocked() {
		n, err := strconv.Atoi(uid)
		if err == nil && n >= 1000 && n < 65534 {
			out = append(out, name)
		}
	}
	return out
}
