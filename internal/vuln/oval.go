package vuln

import (
	"compress/bzip2"
	"context"
	"donghuang/internal/workload"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"donghuang/internal/inventory"
)

type ovalCriteria struct {
	Operator string         `xml:"operator,attr"`
	Negate   bool           `xml:"negate,attr"`
	Criteria []ovalCriteria `xml:"criteria"`
	Tests    []struct {
		Ref     string `xml:"test_ref,attr"`
		Comment string `xml:"comment,attr"`
		Negate  bool   `xml:"negate,attr"`
	} `xml:"criterion"`
	Extends []struct {
		Ref    string `xml:"definition_ref,attr"`
		Negate bool   `xml:"negate,attr"`
	} `xml:"extend_definition"`
}
type ovalDefinition struct {
	ID       string `xml:"id,attr"`
	Class    string `xml:"class,attr"`
	Metadata struct {
		Title       string `xml:"title"`
		Description string `xml:"description"`
		References  []struct {
			ID     string `xml:"ref_id,attr"`
			URL    string `xml:"ref_url,attr"`
			Source string `xml:"source,attr"`
		} `xml:"reference"`
		Advisory struct {
			Severity string `xml:"severity"`
			Public   string `xml:"public_date"`
			CVE      string `xml:"cve"`
		} `xml:"advisory"`
	} `xml:"metadata"`
	Criteria ovalCriteria `xml:"criteria"`
}
type ovalTest struct {
	ID        string `xml:"id,attr"`
	Check     string `xml:"check,attr"`
	Existence string `xml:"check_existence,attr"`
	Object    struct {
		Ref string `xml:"object_ref,attr"`
	} `xml:"object"`
	States []struct {
		Ref string `xml:"state_ref,attr"`
	} `xml:"state"`
}
type ovalObject struct {
	ID   string `xml:"id,attr"`
	Name struct {
		Var       string `xml:"var_ref,attr"`
		Operation string `xml:"operation,attr"`
		Value     string `xml:",chardata"`
	} `xml:"name"`
}
type ovalState struct {
	ID  string `xml:"id,attr"`
	EVR struct {
		Operation string `xml:"operation,attr"`
		Type      string `xml:"datatype,attr"`
		Value     string `xml:",chardata"`
	} `xml:"evr"`
	Arch string `xml:"arch"`
}
type ovalIndex struct {
	Tests     map[string]ovalTest
	Objects   map[string]ovalObject
	States    map[string]ovalState
	Variables map[string][]string
	Updated   string
}

// Canonical's decompressed feed is large. Two token streams retain only the
// small test index and findings for installed packages, never the whole DOM.
func walkOVAL(ctx context.Context, path string, fn func(*xml.Decoder, xml.StartElement) error) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	r := &io.LimitedReader{R: workload.Reader(ctx, bzip2.NewReader(f)), N: 768 << 20}
	d := xml.NewDecoder(r)
	for tokens := 0; ; tokens++ {
		if tokens%4096 == 0 {
			if err := workload.Checkpoint(ctx, "分段解析发行版漏洞情报"); err != nil {
				return err
			}
		}
		if e := ctx.Err(); e != nil {
			return e
		}
		t, e := d.Token()
		if e == io.EOF {
			if r.N <= 0 {
				return errors.New("OVAL decompression budget exceeded")
			}
			return nil
		}
		if e != nil {
			return e
		}
		if s, ok := t.(xml.StartElement); ok {
			if e = fn(d, s); e != nil {
				return e
			}
		}
	}
}

// Ubuntu matches installed packages against Canonical's OVAL feed. previous
// supplies the findings whose history a package line may not hide.
func Ubuntu(ctx context.Context, path string, src Source, snapshot inventory.Snapshot, previous []Finding) (*DistroMatch, error) {
	idx := ovalIndex{Tests: map[string]ovalTest{}, Objects: map[string]ovalObject{}, States: map[string]ovalState{}, Variables: map[string][]string{}}
	e := walkOVAL(ctx, path, func(d *xml.Decoder, s xml.StartElement) error {
		switch s.Name.Local {
		case "definitions":
			return d.Skip()
		case "generator":
			var v struct {
				Time string `xml:"timestamp"`
			}
			if e := d.DecodeElement(&v, &s); e != nil {
				return e
			}
			idx.Updated = v.Time
		case "dpkginfo_test":
			var v ovalTest
			if e := d.DecodeElement(&v, &s); e != nil {
				return e
			}
			idx.Tests[v.ID] = v
		case "dpkginfo_object":
			var v ovalObject
			if e := d.DecodeElement(&v, &s); e != nil {
				return e
			}
			idx.Objects[v.ID] = v
		case "dpkginfo_state":
			var v ovalState
			if e := d.DecodeElement(&v, &s); e != nil {
				return e
			}
			idx.States[v.ID] = v
		case "constant_variable":
			var v struct {
				ID     string   `xml:"id,attr"`
				Values []string `xml:"value"`
			}
			if e := d.DecodeElement(&v, &s); e != nil {
				return e
			}
			idx.Variables[v.ID] = v.Values
		}
		if len(idx.Tests)+len(idx.Objects)+len(idx.States)+len(idx.Variables) > 100000 {
			return errors.New("OVAL index budget exceeded")
		}
		return nil
	})
	if e != nil {
		return nil, e
	}
	if len(idx.Tests) == 0 || len(idx.Objects) == 0 {
		return nil, errors.New("OVAL has no package tests")
	}
	installed := map[string][]inventory.Package{}
	for _, p := range snapshot.Packages {
		installed[p.Name] = append(installed[p.Name], p)
	}
	out := newDistroMatch("ubuntu", src, snapshot, previous)
	platformOK := false
	expectedRelease := map[string]string{"24.04": "noble", "22.04": "jammy"}[snapshot.OS["VERSION_ID"]]
	e = walkOVAL(ctx, path, func(d *xml.Decoder, s xml.StartElement) error {
		if s.Name.Local != "definition" {
			return nil
		}
		var def ovalDefinition
		if e := d.DecodeElement(&def, &s); e != nil {
			return e
		}
		if def.Class == "inventory" && def.ID == "oval:com.ubuntu."+expectedRelease+":def:100" {
			platformOK = true
		}
		if def.Class != "vulnerability" || def.Metadata.Advisory.CVE == "" {
			return nil
		}
		candidates := map[string]inventory.Package{}
		var gather func(ovalCriteria)
		gather = func(c ovalCriteria) {
			for _, t := range c.Tests {
				test, ok := idx.Tests[t.Ref]
				if !ok {
					continue
				}
				for _, name := range idx.names(test) {
					for _, p := range installed[name] {
						candidates[p.Name+":"+p.Architecture] = p
					}
				}
			}
			for _, child := range c.Criteria {
				gather(child)
			}
		}
		gather(def.Criteria)
		for _, p := range candidates {
			value, fixed := idx.evaluate(def.Criteria, p)
			status, reason := "unknown", "发行版记录相关，但受影响条件尚不能完整验证"
			if value == 1 {
				status = "affected"
				reason = "Canonical OVAL 确认该发行版安装包处于受影响状态"
			}
			if value == 0 {
				status = "not_affected"
				reason = "Canonical OVAL 版本条件不成立，安装版本已包含发行版修复"
			}
			code := "distro_confirmed"
			if status == "unknown" {
				code, reason = idx.unknownReason(def.Criteria, p)
			}
			out.Records++
			kind := ""
			if status == "not_affected" {
				kind = SettledFixed
			} else if fixed == "" && kernelHeaderPackage(p) {
				kind = SettledHeaders
			}
			if kind != "" && out.settle(p, def.Metadata.Advisory.CVE, kind) {
				continue
			}
			f := out.links.finding(p, def.Metadata.Advisory.CVE, "ubuntu", status, reason, fixed)
			if f.ReasonCode == "" {
				f.ReasonCode = code
			}
			f.Summary = clip(def.Metadata.Description, 3000)
			f.Severity = severity(def.Metadata.Advisory.Severity)
			f.References = []Reference{{URL: "https://ubuntu.com/security/" + def.Metadata.Advisory.CVE, Published: def.Metadata.Advisory.Public, Updated: idx.Updated, Retrieved: src.Retrieved, SHA256: src.SHA256}}
			if f.ReasonCode == "distro_triage" {
				// This text identifies the cached Canonical status for the record.
				f.References[0].Excerpt = clip(def.Metadata.Description, 4000)
			}
			for _, ref := range def.Metadata.References {
				if ref.Source == "USN" && strings.HasPrefix(ref.URL, "https://ubuntu.com/security/notices/") {
					f.References = append(f.References, Reference{URL: ref.URL, Title: ref.ID, Retrieved: src.Retrieved, SHA256: src.SHA256, Excerpt: "Canonical OVAL 关联的安全公告"})
				}
			}
			out.Findings = append(out.Findings, f)
			if len(out.Findings) > 50000 {
				return errors.New("OVAL finding budget exceeded")
			}
		}
		return nil
	})
	if e == nil && !platformOK {
		return nil, errors.New("OVAL release does not match host")
	}
	if e != nil {
		return nil, e
	}
	return out, nil
}

func (i ovalIndex) names(t ovalTest) []string {
	o, ok := i.Objects[t.Object.Ref]
	if !ok || o.Name.Operation != "" && o.Name.Operation != "equals" {
		return nil
	}
	if o.Name.Var != "" {
		return i.Variables[o.Name.Var]
	}
	return []string{o.Name.Value}
}
func (i ovalIndex) unknownReason(c ovalCriteria, p inventory.Package) (string, string) {
	if p.Version == "" || !debVersion.MatchString(p.Version) {
		return "version_missing", "缺少可验证的安装版本，请重新采集包数据库"
	}
	for _, ct := range c.Tests {
		t, exists := i.Tests[ct.Ref]
		if !exists {
			continue
		}
		match := false
		for _, name := range i.names(t) {
			match = match || name == p.Name
		}
		if !match {
			continue
		}
		comment := strings.ToLower(ct.Comment)
		switch {
		case strings.Contains(comment, "might be affected and may need fixing"):
			return "distro_triage", "Canonical 仍待确认该源包是否受影响，OVAL 未给出修复版本；需核对发行版详细状态。原文：" + ct.Comment
		case strings.Contains(comment, "needs fixing"):
			return "distro_pending", "发行版待修复，尚无可比较的修复版本。原文：" + ct.Comment
		case strings.Contains(comment, "ignored") || strings.Contains(comment, "end of life") || strings.Contains(comment, "will not fix"):
			return "distro_unfixed", "发行版无修复计划或支持已结束；需限制暴露或迁移。原文：" + ct.Comment
		}
	}
	for _, child := range c.Criteria {
		code, reason := i.unknownReason(child, p)
		if code != "condition_unverified" {
			return code, reason
		}
	}
	return "condition_unverified", "发行版记录包含尚未支持或未核验的版本/运行条件，请核对公告条件；不能据此认定安全"
}

func (i ovalIndex) evaluate(c ovalCriteria, p inventory.Package) (int, string) {
	if c.Negate {
		return 2, ""
	}
	values := []int{}
	fixed := ""
	for _, ex := range c.Extends {
		v := 2
		if !ex.Negate && strings.HasSuffix(ex.Ref, ":def:100") {
			v = 1
		}
		values = append(values, v)
	}
	for _, ct := range c.Tests {
		v := 2
		t, ok := i.Tests[ct.Ref]
		if ok && !ct.Negate {
			match := false
			for _, n := range i.names(t) {
				match = match || n == p.Name
			}
			if !match {
				if c.Operator == "OR" {
					v = 0
				}
			} else if t.Check == "at least one" && (t.Existence == "at_least_one_exists" || t.Existence == "") {
				if len(t.States) == 1 {
					st, exists := i.States[t.States[0].Ref]
					if exists && st.EVR.Operation == "less than" && st.EVR.Type == "debian_evr_string" && st.Arch == "" && debVersion.MatchString(p.Version) && debVersion.MatchString(st.EVR.Value) {
						fixed = st.EVR.Value
						v = 0
						if CompareDeb(p.Version, fixed) < 0 {
							v = 1
						}
					}
				} else if len(t.States) == 0 && strings.Contains(ct.Comment, "is affected and needs fixing") {
					v = 1
				}
			}
		}
		values = append(values, v)
	}
	for _, child := range c.Criteria {
		v, f := i.evaluate(child, p)
		values = append(values, v)
		if f != "" {
			fixed = f
		}
	}
	if len(values) == 0 {
		return 2, fixed
	}
	unknown := false
	if c.Operator == "OR" {
		for _, v := range values {
			if v == 1 {
				return 1, fixed
			}
			unknown = unknown || v == 2
		}
		if unknown {
			return 2, fixed
		}
		return 0, fixed
	}
	if c.Operator != "" && c.Operator != "AND" {
		return 2, fixed
	}
	for _, v := range values {
		if v == 0 {
			return 0, fixed
		}
		unknown = unknown || v == 2
	}
	if unknown {
		return 2, fixed
	}
	return 1, fixed
}
func sourceDate(s string) time.Time {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, e := time.Parse(layout, s); e == nil {
			return t
		}
	}
	return time.Time{}
}

func ovalTimestamp(path string) time.Time {
	f, err := os.Open(path)
	if err != nil {
		return time.Time{}
	}
	defer f.Close()
	d := xml.NewDecoder(io.LimitReader(bzip2.NewReader(f), 65536))
	for {
		token, err := d.Token()
		if err != nil {
			return time.Time{}
		}
		if start, ok := token.(xml.StartElement); ok && start.Name.Local == "generator" {
			var g struct {
				Time string `xml:"timestamp"`
			}
			if d.DecodeElement(&g, &start) == nil {
				return sourceDate(g.Time)
			}
			return time.Time{}
		}
	}
}
