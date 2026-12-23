package vuln

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"donghuang/internal/inventory"
)

// Canonical OVAL deliberately collapses needs-triage/deferred/ignored into
// "might be affected". Use Canonical's own status API to distinguish them;
// never invent a more specific status from that OVAL sentence alone.
type ubuntuCVE struct {
	ID       string `json:"id"`
	Packages []struct {
		Name     string `json:"name"`
		Statuses []struct {
			Release     string `json:"release_codename"`
			Status      string `json:"status"`
			Description string `json:"description"`
		} `json:"statuses"`
	} `json:"packages"`
}

func applyUbuntuStatus(f *Finding, ad ubuntuCVE, src Source, links *packageLinks, p inventory.Package) bool {
	if ad.ID != f.Vulnerability || f.Path != "ubuntu" {
		return false
	}
	name, version := SourcePackage(p.Name, p.Version, p.Source)
	release := map[string]string{"24.04": "noble", "22.04": "jammy"}[links.inventory.OS["VERSION_ID"]]
	for _, pkg := range ad.Packages {
		if pkg.Name != name {
			continue
		}
		for _, st := range pkg.Statuses {
			if release == "" || st.Release != release {
				continue
			}
			code, reason, status, fixed := "distro_triage", "发行版正在确认适用性", "unknown", ""
			switch st.Status {
			case "needed":
				code, reason = "distro_pending", "发行版确认需要修复，但尚未发布修复包；请先限制暴露并关注补丁"
			case "deferred":
				code, reason = "distro_pending", "发行版已推迟修复，当前尚无修复包；请核对延期说明并实施缓解"
			case "ignored":
				code, reason = "distro_unfixed", "发行版标记为 ignored，当前不计划修复；核对原因并考虑升级发行版或限制暴露"
			case "not-affected":
				code, reason, status = "distro_confirmed", "Canonical 明确标记当前发行版源包不受影响", "not_affected"
			case "released":
				if !debVersion.MatchString(st.Description) || !debVersion.MatchString(version) {
					code, reason = "version_missing", "发行版已发布修复，但缺少可比较的修复版本或源包版本"
					break
				}
				code, reason, status, fixed = "distro_confirmed", "源包版本低于 Canonical 发布的发行版修复版本", "affected", st.Description
				if CompareDeb(version, fixed) >= 0 {
					status, reason = "not_affected", "源包版本已达到 Canonical 发布的发行版修复版本"
				}
			case "needs-triage":
			case "DNE":
				code, reason = "version_missing", "发行版状态中不存在该源包，需核对本机安装来源"
			default:
				continue
			}
			base := links.finding(p, f.Vulnerability, "ubuntu", status, reason, fixed)
			if base.ReasonCode == "" {
				base.ReasonCode = code
			}
			f.Status, f.Reason, f.ReasonCode, f.Fixed = base.Status, base.Reason, base.ReasonCode, fixed
			f.RuntimeStale, f.Remediation = base.RuntimeStale, base.Remediation
			if st.Description != "" && fixed == "" {
				f.Reason += "；发行版说明：" + clip(st.Description, 1000)
			}
			f.References = append(f.References, Reference{URL: src.URL, Title: "Canonical 发行版处置状态", Retrieved: src.Retrieved, SHA256: src.SHA256, Excerpt: fmt.Sprintf("%s / %s / %s: %s (%s)", ad.ID, name, release, st.Status, st.Description)})
			return true
		}
	}
	return false
}

func (f *Fetcher) UbuntuStatuses(ctx context.Context, s inventory.Snapshot, findings []Finding) ([]Source, int) {
	return f.ubuntuStatuses(ctx, s, findings, DefaultOptions().IntervalMinutes)
}

var errFeedQuota = errors.New("本轮情报请求额度已用完")

func ubuntuInput(s inventory.Snapshot, findings []Finding, indexes []int) string {
	parts := make([]string, 0, len(indexes))
	for _, index := range indexes {
		row := findings[index]
		refs := stableReferences(row.References)
		// Distribution feed checksums can cover thousands of unrelated CVEs.
		// The individual OVAL record, package, version and release identify this input.
		for i := range refs {
			if refs[i].Excerpt != "" || refs[i].RecordKey != "" {
				refs[i].SHA256 = ""
			}
		}
		data, _ := json.Marshal([]any{s.OS["VERSION_ID"], row.Component, row.SourcePackage, row.Installed, row.Fixed, row.Status, row.ReasonCode, row.Reason, refs})
		parts = append(parts, hash(data))
	}
	sort.Strings(parts)
	data, _ := json.Marshal(parts)
	return hash(data)
}

func (f *Fetcher) ubuntuStatuses(ctx context.Context, s inventory.Snapshot, findings []Finding, intervalMinutes int) ([]Source, int) {
	if s.OS["ID"] != "ubuntu" {
		return nil, 0
	}
	// A separate bounded cache prevents hundreds of detailed records from
	// evicting the main distro feeds or starving lower-priority classifications.
	statusFetcher := &Fetcher{Dir: filepath.Join(f.Dir, "ubuntu-status"), Client: f.Client, parent: f.owner()}
	links := linkPackages(s, "ubuntu")
	packages := map[string]inventory.Package{}
	for _, p := range s.Packages {
		packages[p.Name+"="+p.Version] = p
	}
	byID := map[string][]int{}
	for i, v := range findings {
		if v.Path == "ubuntu" && v.Status == "unknown" && v.ReasonCode == "distro_triage" {
			byID[v.Vulnerability] = append(byID[v.Vulnerability], i)
		}
	}
	ids := []string{}
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		score := func(id string) int {
			n := 0
			for _, ix := range byID[id] {
				if len(findings[ix].AssetIDs) > 0 {
					n += 100
				}
				n += map[string]int{"critical": 40, "high": 30, "medium": 15}[findings[ix].Severity]
			}
			return n
		}
		if score(ids[i]) != score(ids[j]) {
			return score(ids[i]) > score(ids[j])
		}
		return ids[i] > ids[j]
	})
	sources, newRequests, pending := []Source{}, 0, 0
	originals := make(map[int]Finding)
	for _, indexes := range byID {
		for _, index := range indexes {
			originals[index] = findings[index]
		}
	}
	ttl := queueCacheAge(len(ids), 48, intervalMinutes)
	type cachedInput struct {
		binding string
		checked time.Time
		fresh   bool
	}
	cachedInputs := map[string]cachedInput{}
	now := f.now()
	for _, id := range ids {
		url := "https://ubuntu.com/security/cves/" + id + ".json"
		path := filepath.Join(statusFetcher.Dir, identity(url)+".feed")
		var meta cacheMeta
		b, _ := os.ReadFile(path + ".json")
		_ = json.Unmarshal(b, &meta)
		binding := ubuntuInput(s, findings, byID[id])
		memo := statusFetcher.previousCheck(path + "#" + binding)
		checked := meta.Source.Checked
		if memo.verified != "" && memo.verified == meta.Source.SHA256 && memo.checked.After(checked) {
			checked = memo.checked
		}
		cachedInputs[id] = cachedInput{binding, checked, meta.Source.URL == url && meta.Binding == binding && !now.Before(checked) && now.Sub(checked) < ttl}
	}
	sort.SliceStable(ids, func(i, j int) bool {
		a, b := cachedInputs[ids[i]], cachedInputs[ids[j]]
		if a.fresh != b.fresh {
			return !a.fresh
		}
		return a.fresh && a.checked.Before(b.checked)
	})
	admit := func() bool {
		if newRequests >= 48 {
			return false
		}
		newRequests++
		return true
	}
	apply := func(id, path string, src Source) (Source, bool) {
		var ad ubuntuCVE
		b, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(b, &ad) != nil || ad.ID != id || len(ad.Packages) == 0 {
			return src, false
		}
		for _, index := range byID[id] {
			v := &findings[index]
			// An opportunistic refresh replaces the cached classification, rather
			// than appending a second copy of its reference to the same finding.
			*v = originals[index]
			if applyUbuntuStatus(v, ad, src, links, packages[v.Component+"="+v.Installed]) {
				src.Records++
			}
		}
		return src, true
	}
	// Apply the entire verified local tail before spending any network time.
	// getBound validates the binding and payload SHA; admission is denied here.
	cached := map[string]bool{}
	for _, id := range ids {
		if !cvePattern.MatchString(id) || !cachedInputs[id].fresh {
			continue
		}
		input := cachedInputs[id]
		raw := "https://ubuntu.com/security/cves/" + id + ".json"
		path, src, err := statusFetcher.getBound(ctx, "ubuntu-cve-status", raw, 2<<20, ttl, input.binding, func() bool { return false })
		if err == nil && src.State == "ready" {
			if applied, ok := apply(id, path, src); ok {
				sources = append(sources, applied)
				cached[id] = true
				continue
			}
			statusFetcher.invalidate(raw)
		}
		input.fresh = false
		cachedInputs[id] = input
	}
	statusCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	for _, id := range ids {
		if !cvePattern.MatchString(id) {
			continue
		}
		raw := "https://ubuntu.com/security/cves/" + id + ".json"
		input := cachedInputs[id]
		// Refresh already-applied cache opportunistically, never make its
		// classification pending merely because a previous HTTP call timed out.
		if cached[id] && (statusCtx.Err() != nil || newRequests >= 48 || now.Sub(input.checked) < 6*time.Hour) {
			continue
		}
		attemptPath := filepath.Join(statusFetcher.Dir, identity(raw)+".attempt.json")
		type retry struct {
			Source
			Binding string `json:"input_sha256"`
		}
		if !input.fresh {
			var attempt retry
			b, _ := os.ReadFile(attemptPath)
			if json.Unmarshal(b, &attempt) == nil && attempt.URL == raw && attempt.Binding == input.binding && now.Sub(attempt.Checked) < 15*time.Minute {
				pending++
				continue
			}
		}
		if statusCtx.Err() != nil || !input.fresh && newRequests >= 48 {
			if !cached[id] {
				pending++
			}
			continue
		}
		age := ttl
		if input.fresh && newRequests < 48 && now.Sub(input.checked) >= 6*time.Hour {
			age = 0
		}
		priorRequests := newRequests
		path, src, err := statusFetcher.getBound(statusCtx, "ubuntu-cve-status", raw, 2<<20, age, input.binding, admit)
		if err != nil || src.State != "ready" {
			if cached[id] {
				continue
			}
			if errors.Is(err, errFeedQuota) {
				pending++
				continue
			}
			if newRequests > priorRequests && statusCtx.Err() == nil {
				_ = writeJSON(attemptPath, retry{src, input.binding})
			}
			pending++
			sources = append(sources, src)
			continue
		}
		applied, valid := apply(id, path, src)
		if !valid {
			statusFetcher.invalidate(raw)
			src.State, src.Detail = "error", "Canonical CVE 详细状态格式无效"
			_ = writeJSON(attemptPath, retry{src, input.binding})
			sources = append(sources, src)
			if !cached[id] {
				pending++
			}
			continue
		}
		_ = os.Remove(attemptPath)
		if cached[id] {
			for i := range sources {
				if sources[i].URL == applied.URL {
					sources[i] = applied
					break
				}
			}
		} else {
			sources = append(sources, applied)
		}
	}
	if pending > 0 {
		sources = append(sources, Source{ID: "ubuntu-status-pending", State: "pending", Records: pending, Detail: fmt.Sprintf("%d 条 CVE 的发行版处置分类等待后续预算，仍保留 OVAL 原文与待确认状态", pending)})
	}
	return sources, pending
}

var cvePattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
