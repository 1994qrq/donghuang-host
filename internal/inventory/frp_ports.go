package inventory

import (
	"os"
	"path"
	"strconv"
	"strings"
)

// Inspect only literal role/port pairs in a conventional frps configuration.
// No expansion of includes or templates; no values from other keys escape.
func frpPorts(fs *os.Root, cwd string, argv []string) map[uint16]string {
	var config string
	if len(argv) == 3 && (argv[1] == "-c" || argv[1] == "--config") {
		config = argv[2]
	} else if len(argv) == 2 {
		config, _ = strings.CutPrefix(argv[1], "--config=")
		if config == argv[1] {
			return nil
		}
	}
	if config == "" || (path.Ext(config) != ".toml" && path.Ext(config) != ".ini") {
		return nil
	}
	if !path.IsAbs(config) {
		if !path.IsAbs(cwd) {
			return nil
		}
		config = path.Join(cwd, config)
	}
	b, err := read(fs, config, 64<<10)
	if err != nil {
		return nil
	}
	return parseFRPRoles(string(b))
}
func parseFRPRoles(s string) map[uint16]string {
	if strings.Contains(s, `"""`) || strings.Contains(s, `'''`) || strings.Contains(s, "{{") {
		return nil
	}
	fields := map[string]string{"bindPort": "frp 控制协议", "bind_port": "frp 控制协议", "vhostHTTPPort": "HTTP", "vhost_http_port": "HTTP", "vhostHTTPSPort": "HTTPS", "vhost_https_port": "HTTPS", "tcpmuxHTTPConnectPort": "HTTP CONNECT", "tcpmux_httpconnect_port": "HTTP CONNECT", "webServer.port": "HTTP 管理界面", "dashboard_port": "HTTP 管理界面"}
	roles := map[uint16]string{}
	seen := map[string]bool{}
	section := ""
	control := false
	for line := range strings.SplitSeq(s, "\n") {
		line, _, _ = strings.Cut(line, "#")
		line, _, _ = strings.Cut(line, ";")
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section = strings.Trim(line, "[] ")
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k == "includes" {
			return nil
		}
		if section != "" && section != "common" {
			k = section + "." + k
		}
		role, found := fields[k]
		if !found {
			continue
		}
		n, e := strconv.ParseUint(strings.TrimSpace(v), 10, 16)
		if e != nil || seen[k] {
			return nil
		}
		seen[k] = true
		if n == 0 {
			continue
		}
		p := uint16(n)
		if _, ok := roles[p]; ok {
			return nil
		}
		roles[p] = role
		control = control || role == "frp 控制协议"
	}
	if !control {
		return nil
	}
	return roles
}
