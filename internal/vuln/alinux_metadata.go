package vuln

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"strings"

	"donghuang/internal/workload"
)

const (
	alinuxXMLLimit      = 32 << 20
	// Alibaba Cloud Linux publishes some updateinfo descriptions containing a
	// full package/vulnerability explanation. Keep the overall XML and record
	// budgets bounded, but allow one such description to be consumed and clipped
	// instead of making the whole vendor feed unavailable.
	alinuxCharDataLimit = 2 << 20
)

type AlinuxPackage struct {
	Name     string `xml:"name,attr"`
	Arch     string `xml:"arch,attr"`
	Epoch    string `xml:"epoch,attr"`
	Version  string `xml:"version,attr"`
	Release  string `xml:"release,attr"`
	Modular  bool   `xml:"-"`
	Filename string `xml:"filename"`
}

func (p AlinuxPackage) EVR() string {
	return p.Epoch + ":" + p.Version + "-" + p.Release
}

type AlinuxAdvisory struct {
	ID       string
	Type     string
	Release  string
	Severity string
	Summary  string
	CVEs     []string
	Packages []AlinuxPackage
}

type AlinuxMetadataStats struct {
	Updates              int `json:"updates"`
	Relevant             int `json:"relevant"`
	Hotfix               int `json:"hotfix_skipped"`
	UnsupportedRelease   int `json:"unsupported_release"`
	NonSecurity          int `json:"nonsecurity_without_cve"`
	AdvisoryOnly         int `json:"security_advisories_without_cve"`
	InvalidCVEReferences int `json:"invalid_cve_references"`
}

type alinuxUpdateXML struct {
	Type       string `xml:"type,attr"`
	ID         string `xml:"id"`
	Title      string `xml:"title"`
	Release    string `xml:"release"`
	Severity   string `xml:"severity"`
	Summary    string `xml:"summary"`
	References []struct {
		ID   string `xml:"id,attr"`
		Type string `xml:"type,attr"`
	} `xml:"references>reference"`
	Collections []struct {
		Module   *struct{}       `xml:"module"`
		Packages []AlinuxPackage `xml:"package"`
	} `xml:"pkglist>collection"`
}

// This reader is shared by the outer stream and DecodeElement, so nested data
// cannot bypass the depth, attribute, namespace or token budget checks.
type alinuxTokenReader struct {
	ctx            context.Context
	decoder        *xml.Decoder
	namespace      string
	extraNamespace string
	maxTokens      int
	depth          int
	tokens         int
}

func (r *alinuxTokenReader) Token() (xml.Token, error) {
	token, err := r.decoder.Token()
	if err != nil {
		return nil, err
	}
	r.tokens++
	if r.ctx != nil && r.tokens%4096 == 0 {
		if err := workload.Checkpoint(r.ctx, "分段解析官方RPM元数据"); err != nil {
			return nil, err
		}
	}
	maxTokens := r.maxTokens
	if maxTokens == 0 {
		maxTokens = 2_000_000
	}
	if r.tokens > maxTokens {
		return nil, fmt.Errorf("updateinfo token budget exceeded")
	}
	switch t := token.(type) {
	case xml.StartElement:
		r.depth++
		if r.depth > 16 || (t.Name.Space != r.namespace && (r.extraNamespace == "" || t.Name.Space != r.extraNamespace)) || len(t.Attr) > 32 {
			return nil, fmt.Errorf("updateinfo structure is outside supported schema")
		}
		seen := map[xml.Name]bool{}
		for _, attr := range t.Attr {
			if len(attr.Value) > 4096 || seen[attr.Name] {
				return nil, fmt.Errorf("updateinfo attribute budget or uniqueness violation")
			}
			seen[attr.Name] = true
		}
	case xml.EndElement:
		r.depth--
		case xml.CharData:
			if len(t) > alinuxCharDataLimit {
			return nil, fmt.Errorf("updateinfo text token exceeds budget")
		}
	case xml.Directive:
		return nil, fmt.Errorf("updateinfo directives are not supported")
	}
	return token, nil
}

// ParseAlinuxUpdateInfo returns metadata, not a security verdict. Installed
// versions, repository provenance and running-state proofs are checked later.
// wanted contains exact binary package names; nil is useful for corpus checks.
func ParseAlinuxUpdateInfo(ctx context.Context, input io.Reader, wanted map[string]bool) ([]AlinuxAdvisory, AlinuxMetadataStats, error) {
	limited := &io.LimitedReader{R: input, N: alinuxXMLLimit + 1}
	validator := &alinuxTokenReader{decoder: xml.NewDecoder(limited), ctx: ctx}
	decoder := xml.NewTokenDecoder(validator)
	result := []AlinuxAdvisory{}
	stats := AlinuxMetadataStats{}
	fail := func(err error) ([]AlinuxAdvisory, AlinuxMetadataStats, error) { return nil, stats, err }
	started, ended := false, false
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fail(err)
		}
		switch t := token.(type) {
		case xml.StartElement:
			if !started {
				if t.Name.Local != "updates" {
					return fail(fmt.Errorf("expected updateinfo root"))
				}
				started = true
				continue
			}
			if ended || t.Name.Local != "update" || validator.depth != 2 {
				return fail(fmt.Errorf("unexpected updateinfo top-level element"))
			}
			if stats.Updates%32 == 0 {
				if err := workload.Checkpoint(ctx, "解析 Alibaba Cloud Linux 安全公告"); err != nil {
					return fail(err)
				}
			}
			if stats.Updates >= 20000 {
				return fail(fmt.Errorf("updateinfo record budget exceeded"))
			}
			var record alinuxUpdateXML
			if err = decoder.DecodeElement(&record, &t); err != nil {
				return fail(err)
			}
			stats.Updates++
			packageCount := 0
			for _, collection := range record.Collections {
				packageCount += len(collection.Packages)
			}
			// Some vendor advisories carry a long list of non-CVE references. Keep
			// the record bounded while accepting those references; only validated CVE
			// references are retained below.
			if record.ID == "" || len(record.ID) > 128 || len(record.Title) > 4096 || len(record.Summary) > 4096 || len(record.Release) > 256 || len(record.Severity) > 32 || len(record.Type) > 32 || packageCount > 2048 || len(record.Collections) > 128 || len(record.References) > 4096 {
				return fail(fmt.Errorf("updateinfo record fields exceed budget or lack identity"))
			}
			if record.Release == "Alibaba Cloud Linux 3 Hotfix" {
				stats.Hotfix++
				continue
			}
			if record.Release != "Alibaba Cloud Linux 3" {
				stats.UnsupportedRelease++
				continue
			}
			item := AlinuxAdvisory{ID: record.ID, Type: record.Type, Release: record.Release, Severity: record.Severity, Summary: clip(strings.TrimSpace(record.Summary), 1000)}
			if item.Summary == "" {
				item.Summary = clip(strings.TrimSpace(record.Title), 1000)
			}
			for _, ref := range record.References {
				if ref.Type != "cve" {
					continue
				}
				id := strings.ToUpper(strings.TrimSpace(ref.ID))
				if len(id) > 64 || !cvePattern.MatchString(id) {
					stats.InvalidCVEReferences++
					continue
				}
				item.CVEs = appendUnique(item.CVEs, id)
			}
			if len(item.CVEs) == 0 && record.Type != "security" {
				stats.NonSecurity++
				continue
			}
			for _, collection := range record.Collections {
				for _, pkg := range collection.Packages {
					if pkg.Arch == "src" || pkg.Arch == "nosrc" {
						continue
					}
					if wanted != nil && !wanted[pkg.Name] {
						continue
					}
					// Keep malformed EVRs for an explicit unknown verdict. Never drop
					// a relevant package just because its version could not be parsed.
					pkg.Modular = collection.Module != nil
					item.Packages = append(item.Packages, pkg)
				}
			}
			if len(item.Packages) > 0 {
				stats.Relevant++
				if len(item.CVEs) == 0 {
					stats.AdvisoryOnly++
				}
				result = append(result, item)
			}
		case xml.EndElement:
			if t.Name.Local != "updates" || validator.depth != 0 {
				return fail(fmt.Errorf("unexpected updateinfo root end"))
			}
			ended = true
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return fail(fmt.Errorf("text outside updateinfo records"))
			}
		}
	}
	if !started || !ended || limited.N <= 0 || stats.Updates == 0 {
		return fail(fmt.Errorf("updateinfo incomplete or exceeds byte budget"))
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	return result, stats, nil
}
