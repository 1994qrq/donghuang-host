package hostagent

import (
	"strings"
	"testing"
)

// The reader of an alert has to be told which situation was actually seen.
// A binary still running after its file was removed is normal right after a
// package upgrade; a binary running out of /tmp is not. One label for both
// made a systemd upgrade look like an attack.
func TestDescribeProcessEvent(t *testing.T) {
	const deletedText = "程序的文件已被删除，但进程仍在运行；系统更新替换文件后会这样，若当时没有更新过系统则需核对来源"
	const tempText = "程序放在临时目录里运行；需核对来源"
	cases := []struct {
		exe     string
		want    string
		mustNot string
	}{
		{exe: "/usr/lib/systemd/systemd (deleted)", want: deletedText, mustNot: "临时目录"},
		{exe: "/usr/lib/systemd/systemd-logind (deleted)", want: deletedText, mustNot: "临时目录"},
		{exe: "/tmp/dropper", want: tempText},
		{exe: "/var/tmp/build/agent", want: tempText},
		{exe: "/dev/shm/.x", want: tempText},
		{exe: "/tmp/payload (deleted)", want: "程序放在临时目录里运行，文件随后被删除；需核对来源"},
		// A path that merely mentions "deleted" is not the kernel's marker.
		{exe: "/opt/deleted-thing/bin/run", want: "进程需要核对来源", mustNot: "已被删除"},
	}
	for _, c := range cases {
		got := describeProcessEvent(c.exe)
		if got != c.want {
			t.Errorf("%s: want %q, got %q", c.exe, c.want, got)
		}
		if c.mustNot != "" && strings.Contains(got, c.mustNot) {
			t.Errorf("%s: text must not claim %q: %q", c.exe, c.mustNot, got)
		}
	}
	// Whatever is flagged must say something; and both flags together must not
	// silently pick only one of them.
	for _, exe := range []string{"/tmp/a", "/var/tmp/b", "/dev/shm/c", "/usr/bin/x (deleted)"} {
		if !suspiciousProcess(processObservation{Exe: exe}) {
			t.Errorf("%s: expected the scanner to flag it", exe)
		}
		if strings.TrimSpace(describeProcessEvent(exe)) == "" {
			t.Errorf("%s: flagged but has no explanation", exe)
		}
	}
}

// The updater's readiness run must not be reported as an intruder in /tmp.
func TestSelfUpdatePath(t *testing.T) {
	own := []string{
		"/tmp/donghuang-update-seo4n457/donghuang-host-linux-amd64/donghuang-host",
		"/var/tmp/donghuang-update-x1y2z3/donghuang-host-linux-arm64/donghuang-host",
		"/tmp/donghuang-update-abc/donghuang-host-linux-amd64/donghuang-host (deleted)",
	}
	for _, p := range own {
		if !selfUpdatePath(p) {
			t.Errorf("%s: want recognised as our own update", p)
		}
		if suspiciousProcess(processObservation{Exe: p}) {
			t.Errorf("%s: our own updater must not be flagged", p)
		}
	}
	other := []string{
		"/tmp/donghuang-update-seo4n457/donghuang-host-linux-amd64/evil",
		"/tmp/not-donghuang-update-x/donghuang-host-linux-amd64/donghuang-host",
		"/tmp/donghuang-update-x/something/donghuang-host",
		"/tmp/donghuang-host",
		"/tmp/donghuang-update-x/donghuang-host-linux-amd64/donghuang-host.bak",
	}
	for _, p := range other {
		if selfUpdatePath(p) {
			t.Errorf("%s: must not be treated as our own update", p)
		}
	}
}

func TestSelfUpdateTree(t *testing.T) {
	for _, p := range []string{
		"/tmp/donghuang-update-x/donghuang-host-linux-amd64/install.sh",
		"/var/tmp/donghuang-update-y/donghuang-host-linux-amd64/install.sh",
		"/tmp/donghuang-update-x/donghuang-host-linux-amd64/donghuang-host",
	} {
		if !selfUpdateTree(p) {
			t.Errorf("%s: want recognised as our own update tree", p)
		}
	}
	for _, p := range []string{
		"/tmp/install.sh",
		"/tmp/donghuang-updatex/install.sh",
		"/home/donghuang-update-x/install.sh",
	} {
		if selfUpdateTree(p) {
			t.Errorf("%s: must not be treated as our update tree", p)
		}
	}
}
