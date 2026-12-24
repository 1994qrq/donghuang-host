package hostagent

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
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

// systemd starts what is a unit or stands in a directory of one. A backup beside
// them is no new way to start a program, but a script a unit runs may be there.
func TestAFileSystemdDoesNotReadIsNoNewPersistence(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "proc"), 0700); err != nil {
		t.Fatal(err)
	}
	put := func(name, text string) {
		t.Helper()
		name = filepath.Join(root, "etc/systemd/system", name)
		if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put("site.service", "[Service]\nExecStart=/etc/systemd/system/site.sh\n")
	put("site.sh", "exec /usr/bin/site\n")
	put("old.service.bak", "was here before\n")
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err = a.ScanBehavior(root, now); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".site.service.failed-0a1b2c", ".site.service.d.failed-0a1b2c/10.conf", "site.service~",
		"new.timer", ".hidden.service", "site.service.d/10.conf", "multi-user.target.wants/other", "kept/linked.service"} {
		put(name, "x\n")
	}
	put("site.sh", "exec /tmp/other\n")
	if err = os.Remove(filepath.Join(root, "etc/systemd/system/old.service.bak")); err != nil {
		t.Fatal(err)
	}
	if err = a.ScanBehavior(root, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, ev := range a.state.Events {
		got = append(got, strings.TrimPrefix(ev.Kind, "persistence_")+" "+strings.TrimPrefix(ev.Path, "/etc/systemd/system/"))
	}
	sort.Strings(got)
	want := []string{"changed site.sh", "new .hidden.service", "new kept/linked.service", "new multi-user.target.wants/other", "new new.timer", "new site.service.d/10.conf"}
	if !slices.Equal(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}
