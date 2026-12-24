package vuln

import (
	"reflect"
	"testing"

	"donghuang/internal/inventory"
)

func TestProgramsNobodyCheckedAreNamed(t *testing.T) {
	host := &inventory.ExecutionScope{ID: "h", EvidenceID: "h", Kind: "host"}
	foreign := &inventory.ExecutionScope{ID: "c", EvidenceID: "c", Kind: "foreign"}
	program := func(file string, scope *inventory.ExecutionScope) []inventory.Process {
		return []inventory.Process{{PID: 7, Executable: file, ExecutionScope: scope}}
	}
	s := inventory.Snapshot{
		RuntimeComponents: []inventory.RuntimeComponent{{Component: "python", Executable: "/www/server/panel/pyenv/bin/python3.13"}},
		Assets: []inventory.Asset{
			{ID: "web", Processes: program("/www/server/nginx/sbin/nginx", host)},
			{ID: "web-tls", Processes: program("/www/server/nginx/sbin/nginx (deleted)", host)},
			{ID: "db", Processes: program("/www/server/mysql/bin/mysqld", host)},
			{ID: "cache", Processes: program("/usr/local/bin/redis-server", foreign)},
			// These have an answer elsewhere: a package, or a runtime row.
			{ID: "ssh", Processes: program("/usr/sbin/sshd", host), Packages: []inventory.Package{{Name: "openssh-server"}}},
			{ID: "panel", Processes: program("/www/server/panel/pyenv/bin/python3.13", host)},
			{ID: "php", Processes: []inventory.Process{{PID: 9, Executable: "/www/server/php/74/sbin/php-fpm", SourceRuntime: &inventory.SourceRuntime{Component: "php"}}}},
			// A socket without a known process is reported by the collector.
			{ID: "nobody", Processes: []inventory.Process{{PID: 10}}},
		},
	}
	rows := uncheckedPrograms(s)
	want := []UncheckedProgram{
		{Name: "mysqld", Executable: "/www/server/mysql/bin/mysqld"},
		{Name: "nginx", Executable: "/www/server/nginx/sbin/nginx"},
		{Name: "redis-server", Executable: "/usr/local/bin/redis-server", Container: true},
	}
	if got := UncheckedPrograms(rows); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	if got := rows[1].AssetIDs; !reflect.DeepEqual(got, []string{"web", "web-tls"}) {
		t.Fatalf("one program on two ports is one row: %v", got)
	}
	for _, row := range rows {
		if row.State != "unchecked" || row.Detail == "" {
			t.Fatalf("a program nobody checked must say so: %+v", row)
		}
	}
	if got := UncheckedPrograms([]Coverage{{Kind: "kernel", ReasonCode: KernelUnsupported}}); len(got) != 0 {
		t.Fatalf("other gaps are not programs: %+v", got)
	}
}
