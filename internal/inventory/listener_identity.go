package inventory

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Listener identity is evidence for presentation, not a version or a CVE match.
type ListenerIdentity struct {
	Service               string    `json:"service,omitempty"`
	Program               string    `json:"program,omitempty"`
	Basis                 string    `json:"basis"`
	Application           string    `json:"application"`
	ApplicationBasis      string    `json:"application_basis,omitempty"`
	ApplicationObservedAt time.Time `json:"application_observed_at,omitzero"`
	ProbeState            string    `json:"probe_state,omitempty"`
}

var listenerProducts = map[string]string{"frps": "frp 服务端", "frpc": "frp 客户端", "alist": "Alist", "dockerd": "Docker", "containerd-shim-runc-v2": "containerd", "postfix": "Postfix", "nginx": "Nginx", "apache2": "Apache", "httpd": "Apache", "sshd": "OpenSSH", "dropbear": "Dropbear SSH", "mysqld": "MySQL", "mariadbd": "MariaDB", "postgres": "PostgreSQL", "redis-server": "Redis", "mongod": "MongoDB", "sqlservr": "SQL Server", "memcached": "Memcached", "dovecot": "Dovecot", "vsftpd": "vsftpd", "xrdp": "xrdp", "smbd": "Samba", "caddy": "Caddy", "haproxy": "HAProxy", "traefik": "Traefik"}
var listenerProgram = regexp.MustCompile(`^[A-Za-z0-9_+.\-]{1,64}$`)

func processListenerID(program, basis string) ListenerIdentity {
	id := ListenerIdentity{Basis: basis, Application: "unverified"}
	if listenerProgram.MatchString(program) {
		id.Program = program
		id.Service = listenerProducts[program]
	}
	return id
}
func (a Asset) Listener() ListenerIdentity {
	if a.ListenerEvidence != nil {
		return *a.ListenerEvidence
	}
	var program string
	for _, p := range a.Processes {
		if !strings.HasPrefix(p.Executable, "/") {
			continue
		}
		b := path.Base(strings.TrimSuffix(p.Executable, " (deleted)"))
			if b == "master" && strings.Contains(p.Executable, "/postfix/") {
				b = "postfix"
			}
		if program != "" && b != program {
			return ListenerIdentity{Basis: "multiple_owners", Application: "unverified"}
		}
		program = b
	}
	if program != "" {
		return processListenerID(program, "proc_socket_exe")
	}
	return ListenerIdentity{Basis: "owner_unavailable", Application: "unverified"}
}

var ssInode = regexp.MustCompile(`(?:^|\s)ino:([1-9][0-9]*)\b`)
var ssOwner = regexp.MustCompile(`\("[^"\n]*",pid=([1-9][0-9]*),fd=([0-9]+)\)`)

// ss is invoked once per inventory, never per alert. Both the socket inode
// and the live FD must match; comm strings and port numbers cannot identify a service.
func verifySSRows(root *os.Root, assets []Asset, data string) {
	indices := map[string]int{}
	for i, a := range assets {
		if a.Inode != "" && (a.Protocol == "tcp" || a.Protocol == "udp") {
			indices[a.Inode] = i
		}
	}
	for line := range strings.SplitSeq(data, "\n") {
		im := ssInode.FindStringSubmatch(line)
		if im == nil {
			continue
		}
		idx, ok := indices[im[1]]
		if !ok {
			continue
		}
		a := &assets[idx]
		fs := strings.Fields(line)
		if len(fs) < 6 || fs[0] != a.Protocol {
			continue
		}
		if !strings.HasSuffix(fs[4], ":"+strconv.Itoa(int(a.Port))) {
			continue
		}
		owners := ssOwner.FindAllStringSubmatch(line, 33)
		if len(owners) == 0 || len(owners) > 32 {
			continue
		}
		program := ""
		for _, o := range owners {
			d := "proc/" + o[1] + "/"
			fd := d + "fd/" + o[2]
			link, err := root.Readlink(fd)
			exe, e := root.Readlink(d + "exe")
			end, e2 := root.Readlink(fd)
			if err != nil || e != nil || e2 != nil || link != "socket:["+im[1]+"]" || link != end || !path.IsAbs(exe) {
				program = ""
				break
			}
			b := path.Base(strings.TrimSuffix(exe, " (deleted)"))
			if program != "" && b != program {
				program = ""
				break
			}
			program = b
		}
		if program == "" {
			continue
		}
		old := a.Listener()
		if old.Basis == "multiple_owners" || old.Program != "" && old.Program != program {
			continue
		}
		id := processListenerID(program, "ss_proc_socket_exe")
		if id.Program != "" {
			a.ListenerEvidence = &id
		}
	}
}

type ssOutput struct{ strings.Builder }

func (b *ssOutput) Write(p []byte) (int, error) {
	if len(p) > 512*1024-b.Len() {
		return 0, errors.New("socket report over budget")
	}
	return b.Builder.Write(p)
}
func collectSocketEvidence(ctx context.Context, root *os.Root, assets []Asset) string {
	if runtime.GOOS != "linux" {
		return "unavailable"
	}
	binary := ""
	for _, p := range []string{"/usr/bin/ss", "/usr/sbin/ss", "/bin/ss", "/sbin/ss"} {
		if s, err := os.Stat(p); err == nil && s.Mode().IsRegular() && s.Mode().Perm()&0111 != 0 {
			binary = p
			break
		}
	}
	if binary == "" {
		return "not_installed"
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "-H", "-lntupe")
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	var out ssOutput
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "unavailable"
	}
	verifySSRows(root, assets, out.String())
	return "read"
}
