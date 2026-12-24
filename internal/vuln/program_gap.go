package vuln

import (
	"os"
	"path"
	"sort"
	"strings"

	"donghuang/internal/inventory"
)

// Reason codes of a running program that no advisory was looked up for.
const (
	ProgramWithoutPackage = "program_without_package"
	ProgramInContainer    = "program_in_container"
)

const uncheckedProgramLimit = 100

// uncheckedPrograms names the services this scan could say nothing about. A
// web server or database built by a panel, or put there by hand, belongs to no
// package, and what runs in a container is not in the host's package list. The
// results are silent on both, which reads as "no vulnerability".
//
// Language runtimes have their own rows: their version is read from the
// running program and looked up, or the row says why not.
func uncheckedPrograms(s inventory.Snapshot) []Coverage {
	runtimes := map[string]bool{}
	for _, c := range s.RuntimeComponents {
		runtimes[c.Executable] = true
	}
	self, _ := os.Executable()
	rows := map[string]*Coverage{}
	for _, a := range s.Assets {
		if len(a.Packages) > 0 {
			continue
		}
		for _, p := range a.Processes {
			file := strings.TrimSuffix(p.Executable, " (deleted)")
			if !strings.HasPrefix(file, "/") || file == self || runtimes[file] || p.SourceRuntime != nil {
				continue
			}
			reason, detail := ProgramWithoutPackage, "这个正在运行的程序没有找到所属的软件包，版本未核验，没有查询它的漏洞；请按它的官方公告核对版本"
			if p.ExecutionScope != nil && p.ExecutionScope.Kind == "foreign" {
				reason, detail = ProgramInContainer, "这个程序运行在容器里，容器内的软件不在本机软件包清单中，没有查询它的漏洞；请核对镜像版本"
			}
			row := rows[reason+file]
			if row == nil {
				if len(rows) == uncheckedProgramLimit {
					continue
				}
				row = &Coverage{Kind: "program", Component: path.Base(file), State: "unchecked", ReasonCode: reason, Detail: detail, Facts: map[string]string{"executable": file}}
				rows[reason+file] = row
			}
			row.AssetIDs = appendUnique(row.AssetIDs, a.ID)
		}
	}
	out := make([]Coverage, 0, len(rows))
	for _, row := range rows {
		out = append(out, *row)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		return a.Component+a.ReasonCode+a.Facts["executable"] < b.Component+b.ReasonCode+b.Facts["executable"]
	})
	return out
}

// UncheckedProgram is one line of the notice above the vulnerability list.
type UncheckedProgram struct {
	Name       string `json:"name"`
	Executable string `json:"executable"`
	Container  bool   `json:"container,omitempty"`
}

// UncheckedPrograms reads the notice back out of a stored scan.
func UncheckedPrograms(rows []Coverage) []UncheckedProgram {
	out := []UncheckedProgram{}
	for i := range rows {
		c := &rows[i]
		if c.ReasonCode == ProgramWithoutPackage || c.ReasonCode == ProgramInContainer {
			out = append(out, UncheckedProgram{Name: c.Component, Executable: c.Facts["executable"], Container: c.ReasonCode == ProgramInContainer})
		}
	}
	return out
}
