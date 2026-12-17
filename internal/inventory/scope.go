package inventory

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// ExecutionScope describes filesystem identity, not the listener's network
// namespace. A host-network container still has its own execution scope.
type ExecutionScope struct {
	ID           string `json:"id"`
	Kind         string `json:"kind"` // host, host_derived, foreign, unknown
	MountNS      string `json:"mount_ns,omitempty"`
	RootIdentity string `json:"root_identity,omitempty"`
	EvidenceID   string `json:"evidence_id,omitempty"`
}

func (s *ExecutionScope) HostDerived() bool {
	return s != nil && s.ID != "" && s.EvidenceID != "" && (s.Kind == "host" || s.Kind == "host_derived")
}

var namespaceIdentity = regexp.MustCompile(`^(mnt|net):\[[0-9]+\]$`)

// Holding both handles pins the original /proc/PID directory. Native magic
// links are followed through our own fd, never by resolving a reusable PID.
type processDirectory struct {
	root   *os.Root
	anchor *os.File
	host   *os.Root
	prefix string
	native bool
}

func openProcessDirectory(root *os.Root, pid int, native bool) (*processDirectory, error) {
	prefix := "proc/" + strconv.Itoa(pid) + "/"
	r, err := root.OpenRoot(strings.TrimSuffix(prefix, "/"))
	if err != nil {
		return nil, err
	}
	f, err := r.Open(".")
	if err != nil {
		r.Close()
		return nil, err
	}
	return &processDirectory{root: r, anchor: f, host: root, prefix: prefix, native: native}, nil
}

func (p *processDirectory) close() { p.anchor.Close(); p.root.Close() }
func (p *processDirectory) magicPath(name string) string {
	return "/proc/self/fd/" + strconv.FormatUint(uint64(p.anchor.Fd()), 10) + "/" + name
}
func (p *processDirectory) statMagic(name string) (os.FileInfo, error) {
	if p.native {
		return os.Stat(p.magicPath(name))
	}
	return p.host.Stat(p.prefix + name)
}
func (p *processDirectory) filesystem() (*os.Root, error) {
	if p.native {
		return os.OpenRoot(p.magicPath("root"))
	}
	return p.host.OpenRoot(p.prefix + "root")
}

func (p *processDirectory) executionScope(hostNS string, hostRoot os.FileInfo) ExecutionScope {
	s := ExecutionScope{Kind: "unknown"}
	ns, nsErr := p.root.Readlink("ns/mnt")
	info, rootErr := p.statMagic("root")
	if nsErr != nil || rootErr != nil || !namespaceIdentity.MatchString(ns) || !strings.HasPrefix(ns, "mnt:") || hostRoot == nil || !namespaceIdentity.MatchString(hostNS) {
		return s
	}
	s.MountNS, s.RootIdentity = ns, fileObjectIdentity(info)
	if s.RootIdentity == "" {
		return s
	}
	s.ID = digest("execution-scope-v1", ns, s.RootIdentity)
	s.Kind = "foreign"
	if os.SameFile(info, hostRoot) {
		s.Kind = "host_derived"
		if ns == hostNS {
			s.Kind = "host"
		}
	}
	s.EvidenceID = digest("execution-scope-evidence-v1", s.ID, s.Kind)
	return s
}

func (p *processDirectory) sameHostFile(link, path string) bool {
	if !filepath.IsAbs(path) || strings.HasSuffix(path, " (deleted)") {
		return false
	}
	live, liveErr := p.statMagic(link)
	disk, diskErr := p.host.Stat(strings.TrimPrefix(filepath.ToSlash(path), "/"))
	return liveErr == nil && diskErr == nil && sameRuntimeFile(live, disk)
}

type processStat struct {
	Start string
	State string
	Flags uint64
}

func parseProcessStat(data []byte) (processStat, error) {
	end := strings.LastIndexByte(string(data), ')')
	if end < 0 {
		return processStat{}, errors.New("missing process stat identity")
	}
	f := strings.Fields(string(data[end+1:]))
	if len(f) <= 19 {
		return processStat{}, errors.New("short process stat")
	}
	start, err := strconv.ParseUint(f[19], 10, 64)
	flags, flagErr := strconv.ParseUint(f[6], 10, 64)
	if err != nil || flagErr != nil || len(f[0]) != 1 {
		return processStat{}, errors.New("invalid process stat")
	}
	return processStat{Start: strconv.FormatUint(start, 10), State: f[0], Flags: flags}, nil
}

func (p *processDirectory) stat() (processStat, error) {
	b, err := read(p.root, "stat", 64<<10)
	if err != nil {
		return processStat{}, err
	}
	return parseProcessStat(b)
}
