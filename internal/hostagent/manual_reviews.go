package hostagent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode"

	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

const workReviewRules = 1
const maxWorkReviewRecords = 2000
const maxWorkReviewObjects = 1000
const maxWorkReviewBytes = 8 << 20
const maxWorkReceiptBytes = 8 << 10

func encodeWorkJSON(value any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	err := e.Encode(value)
	return b.Bytes(), err
}

func validWorkReceipt(r vulnerabilityWorkReceipt) bool {
	b, err := encodeWorkJSON(r)
	_, hashErr := hex.DecodeString(r.Binding)
	return err == nil && len(b) <= maxWorkReceiptBytes && r.ID != "" && len(r.ID) <= 128 && r.Revision > 0 && len(r.Binding) == 64 && hashErr == nil && r.Rules > 0 && (r.Action == "archive" || r.Action == "reopen") && !r.At.IsZero() && strings.TrimSpace(r.Reason) != "" && len(r.Reason) <= 2048
}

// Always reserve space for every object's newest decision, including reopen.
// Compact by encoded bytes as well as count; never discard the newest receipt.
func compactWorkReviews(store vulnerabilityWorkStore) (vulnerabilityWorkStore, error) {
	latest, sizes := map[string]uint64{}, make([]int, len(store.Receipts))
	bytesUsed := 64
	for i, r := range store.Receipts {
		if !validWorkReceipt(r) || r.Revision <= latest[r.ID] {
			return store, errors.New("接管回执无效，未写入")
		}
		latest[r.ID] = r.Revision
		b, _ := encodeWorkJSON(r)
		sizes[i] = len(b) + 1
		bytesUsed += sizes[i]
	}
	if len(latest) > maxWorkReviewObjects {
		return store, errors.New("接管对象达到容量上限")
	}
	kept := make([]vulnerabilityWorkReceipt, 0, len(store.Receipts))
	count := len(store.Receipts)
	for i, r := range store.Receipts {
		if (bytesUsed > maxWorkReviewBytes || count > maxWorkReviewRecords) && r.Revision != latest[r.ID] {
			bytesUsed -= sizes[i]
			count--
			continue
		}
		kept = append(kept, r)
	}
	store.Receipts = kept
	if bytesUsed > maxWorkReviewBytes {
		return store, errors.New("接管回执达到字节容量上限，已有决定保留")
	}
	return store, nil
}

var errWorkReviewChanged = errors.New("接管回执在进程外发生变化，拒绝覆盖；请保留文件并重新核验")

type workReviewIndex struct {
	dependencies map[string][]inventory.AppDependency
	openFindings map[string]bool
}

func (a *Agent) workReviewIndexLocked() *workReviewIndex {
	x := &workReviewIndex{dependencies: map[string][]inventory.AppDependency{}, openFindings: map[string]bool{}}
	for _, e := range a.inventory.AppEnvironments {
		for _, d := range e.Dependencies {
			x.dependencies[d.ID] = append(x.dependencies[d.ID], d)
		}
	}
	for _, al := range a.state.Alerts {
		if openReview(&a.state, al.ID) {
			for _, id := range al.FindingIDs {
				x.openFindings[id] = true
			}
		}
	}
	return x
}

type vulnerabilityWorkReceipt struct {
	ID               string    `json:"finding_id"`
	Revision         uint64    `json:"review_revision"`
	Rules            int       `json:"rules_version"`
	Action           string    `json:"action"`
	Binding          string    `json:"binding"`
	Reason           string    `json:"reason"`
	At               time.Time `json:"at"`
	Actor            string    `json:"actor"`
	Vulnerability    string    `json:"vulnerability"`
	Component        string    `json:"component"`
	Installed        string    `json:"installed_version"`
	InstallationPath string    `json:"installation_path,omitempty"`
}
type vulnerabilityWorkStore struct {
	Version  int                        `json:"version"`
	Receipts []vulnerabilityWorkReceipt `json:"receipts"`
}
type vulnerabilityWorkView struct {
	Warning     string                     `json:"warning,omitempty"`
	WorkState   string                     `json:"work_state"`
	ReviewState string                     `json:"review_state"`
	Eligible    bool                       `json:"eligible"`
	Binding     string                     `json:"binding,omitempty"`
	Revision    uint64                     `json:"review_revision"`
	Reason      string                     `json:"reason,omitempty"`
	Receipt     *vulnerabilityWorkReceipt  `json:"receipt,omitempty"`
	History     []vulnerabilityWorkReceipt `json:"history,omitempty"`
}
type vulnerabilityWorkRequest struct {
	ID        string `json:"id"`
	Action    string `json:"action"`
	Binding   string `json:"binding"`
	Revision  uint64 `json:"review_revision"`
	Reason    string `json:"reason"`
	Confirmed bool   `json:"confirmed"`
}

func workDigest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func (a *Agent) workReviewPath() string {
	return filepath.Join(filepath.Dir(a.path), "manual-vulnerability-reviews.json")
}

func (a *Agent) loadWorkReviews() {
	a.workReviewError = ""
	a.workReviewFileHash = ""
	a.workReviews = vulnerabilityWorkStore{Version: 1, Receipts: []vulnerabilityWorkReceipt{}}
	a.workReviewLatest = map[string]vulnerabilityWorkReceipt{}
	file := a.workReviewPath()
	info, err := os.Lstat(file)
	if os.IsNotExist(err) {
		return
	}
	if err != nil || !info.Mode().IsRegular() {
		a.workReviewError = "接管回执存储无法安全读取；所有风险记录仍正常显示"
		return
	}
	b, err := readLimited(file, maxWorkReviewBytes)
	if err != nil {
		a.workReviewError = "接管回执读取失败"
		return
	}
	var store vulnerabilityWorkStore
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&store); err != nil || store.Version != 1 || len(store.Receipts) > maxWorkReviewRecords {
		a.workReviewError = "接管回执文件损坏或格式不支持，已保留原文件并禁止覆盖"
		return
	}
	if err = decoder.Decode(new(any)); err != io.EOF {
		a.workReviewError = "接管回执文件含额外数据，禁止覆盖"
		return
	}
	latest := map[string]vulnerabilityWorkReceipt{}
	for _, r := range store.Receipts {
		if !validWorkReceipt(r) || r.Revision <= latest[r.ID].Revision {
			a.workReviewError = "接管回执记录无效，已保留原文件并禁止覆盖"
			return
		}
		latest[r.ID] = r
	}
	if len(latest) > maxWorkReviewObjects {
		a.workReviewError = "接管对象超出容量，禁止覆盖"
		return
	}
	a.workReviews, a.workReviewLatest, a.workReviewFileHash = store, latest, workDigest(b)
}

func workReviewEligibility(f vuln.Finding) (bool, string) {
	if f.Path != "osv" || f.Status != "unknown" || !vuln.NeedsAction(f) {
		return false, "此记录不是需要人工接管的未决应用风险"
	}
	if f.KEV || f.RuntimeStale || len(f.PendingRuntimeProcesses) > 0 {
		return false, "已知利用或旧运行实例仍需处理，不能归档此记录"
	}
	if f.ReasonCode == "legacy_app_subject" && f.AppInstallationID == "" {
		return true, ""
	}
	if f.AppInstallationID != "" && f.ReasonCode == "app_disk_excluded" && f.DiskAssessment == "not_affected" && f.RuntimeAssessment == "unverified" {
		return true, ""
	}
	return false, "当前版本或来源尚未完成排除核验"
}

func (a *Agent) workBindingLocked(f vuln.Finding, index *workReviewIndex) (string, string) {
	if a.inventory.RuntimeHostKey == "" || a.inventory.CollectedAt.IsZero() || a.readNow().Sub(a.inventory.CollectedAt) > 5*time.Minute {
		return "", "需要新鲜的本机主体与安装采集证据"
	}
	metadata := ""
	if f.AppInstallationID != "" {
		for _, d := range index.dependencies[f.AppInstallationID] {
			if d.Version != f.Installed || d.State != "collected" || !stringIn(f.EvidenceIDs, d.EvidenceID) || metadata != "" && metadata != d.EvidenceID {
				return "", "当前安装元数据缺失或不一致，请先复扫"
			}
			metadata = d.EvidenceID
		}
		if metadata == "" {
			return "", "当前安装元数据与此记录不一致，请先复扫"
		}
	}
	detailURL := "https://api.osv.dev/v1/vulns/" + url.PathEscape(f.Vulnerability)
	sources := []string{}
	for _, r := range f.References {
		if r.URL == detailURL && r.SHA256 != "" && !stringIn(sources, r.SHA256) {
			sources = append(sources, r.SHA256)
		}
	}
	if f.AppInstallationID != "" && len(sources) == 0 {
		return "", "缺少该公告的独立内容依据"
	}
	sort.Strings(sources)
	targets := append([]string{}, f.RuntimeTargetKeys...)
	sort.Strings(targets)
	data, _ := json.Marshal(struct {
		Rules                                                                                                                                                               int
		Host, ID, Installation, InstallationPath, Metadata, Vulnerability, Component, Ecosystem, Installed, Fixed, Status, Code, Disk, Runtime, Severity, Origin, Confirmed string
		ConfirmedAt                                                                                                                                                         time.Time
		KEV                                                                                                                                                                 bool
		Sources, Targets                                                                                                                                                    []string
	}{workReviewRules, a.inventory.RuntimeHostKey, f.ID, f.AppInstallationID, f.AppInstallationPath, metadata, f.Vulnerability, f.Component, f.Ecosystem, f.Installed, f.Fixed, f.Status, f.ReasonCode, f.DiskAssessment, f.RuntimeAssessment, f.Severity, f.AppOrigin, f.LastConfirmedStatus, f.LastConfirmedAt, f.KEV, sources, targets})
	return workDigest(data), ""
}

func (a *Agent) workReviewViewLocked(f vuln.Finding, history bool, indexes ...*workReviewIndex) vulnerabilityWorkView {
	var index *workReviewIndex
	if len(indexes) > 0 {
		index = indexes[0]
	} else {
		index = a.workReviewIndexLocked()
	}
	v := vulnerabilityWorkView{WorkState: "not_pending", ReviewState: "none"}
	if vuln.NeedsAction(f) {
		v.WorkState = "pending"
	}
	if r, ok := a.workReviewLatest[f.ID]; ok {
		copy := r
		v.Receipt = &copy
		v.Revision = r.Revision
	}
	v.Eligible, v.Reason = workReviewEligibility(f)
	paused := false
	if v.Eligible {
		v.Binding, v.Reason = a.workBindingLocked(f, index)
		v.Eligible = v.Binding != ""
		paused = !v.Eligible
	}
	attack := index.openFindings[f.ID]
	for _, id := range f.MemberIDs {
		attack = attack || index.openFindings[id]
	}
	if attack {
		v.Eligible = false
		paused = true
		v.Reason = "存在引用此记录的未处理告警，须先核对告警"
	}
	if a.workReviewError != "" {
		v.Eligible = false
		v.Reason = a.workReviewError
		v.ReviewState = "storage_error"
	} else if v.Receipt != nil && v.Receipt.Action == "archive" {
		v.ReviewState = "invalidated"
		if v.Eligible && v.Receipt.Rules == workReviewRules && v.Binding == v.Receipt.Binding {
			v.WorkState, v.ReviewState = "archived", "active"
		} else {
			if paused {
				v.ReviewState = "paused"
			}
			switch f.ReasonCode {
			case "feed_unavailable", "app_budget_unassessed", "evidence_missing", "app_collection_incomplete", "app_evidence_unverified", "app_advisory_unverified":
				v.ReviewState = "paused"
			}
		}
	} else if v.Receipt != nil {
		v.ReviewState = "reopened"
	}
	if history {
		for i := len(a.workReviews.Receipts) - 1; i >= 0 && len(v.History) < 10; i-- {
			if r := a.workReviews.Receipts[i]; r.ID == f.ID {
				v.History = append(v.History, r)
			}
		}
	}
	return v
}

func (a *Agent) vulnerabilityWorkStateLocked(f vuln.Finding, indexes ...*workReviewIndex) string {
	if !vuln.NeedsAction(f) {
		return "not_pending"
	}
	if r, ok := a.workReviewLatest[f.ID]; ok && r.Action == "archive" && a.workReviewViewLocked(f, false, indexes...).WorkState == "archived" {
		return "archived"
	}
	return "pending"
}

func (a *Agent) saveWorkReviews(store vulnerabilityWorkStore, expectedHash string, syncDirectory func(string) error) (bool, error) {
	file := a.workReviewPath()
	current, err := readLimited(file, maxWorkReviewBytes)
	if err == nil && workDigest(current) != expectedHash || os.IsNotExist(err) && expectedHash != "" {
		return false, errWorkReviewChanged
	}
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	b, err := encodeWorkJSON(store)
	if err != nil {
		return false, err
	}
	if len(b) > maxWorkReviewBytes {
		return false, errors.New("接管回执达到容量上限；本次决定未保存，已有决定保留")
	}
	f, err := os.CreateTemp(filepath.Dir(file), ".manual-reviews-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	closed := f.Close()
	if err == nil {
		err = closed
	}
	if err != nil {
		return false, err
	}
	if err = os.Rename(f.Name(), file); err != nil {
		return false, err
	}
	return true, syncDirectory(filepath.Dir(file))
}

func syncWorkReviewDirectory(path string) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (a *Agent) reviewVulnerabilityWork(request vulnerabilityWorkRequest, revision uint64) (vulnerabilityWorkView, error) {
	return a.commitVulnerabilityWork(request, revision, syncWorkReviewDirectory)
}

func (a *Agent) commitVulnerabilityWork(request vulnerabilityWorkRequest, revision uint64, syncDirectory func(string) error) (vulnerabilityWorkView, error) {
	a.workReviewMu.Lock()
	defer a.workReviewMu.Unlock()
	empty := vulnerabilityWorkView{}
	reason := strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, request.Reason))
	if !request.Confirmed || reason == "" || len(reason) > 2048 || request.Action != "archive" && request.Action != "reopen" {
		return empty, errors.New("需要明确确认、有效操作及不超过2048字节的接管理由")
	}
	a.mu.Lock()
	if revision != a.revision {
		a.mu.Unlock()
		return empty, ErrHostConfigConflict
	}
	if a.status.Replay || a.workReviewError != "" {
		a.mu.Unlock()
		return empty, errors.New("回放进程或异常回执存储不能写入人工接管决定")
	}
	var finding *vuln.Finding
	for i := range a.vulnState.Findings {
		if f := &a.vulnState.Findings[i]; f.ID == request.ID && f.Path == "osv" {
			copy := *f
			finding = &copy
			break
		}
	}
	if finding == nil {
		a.mu.Unlock()
		return empty, errors.New("只能接管明确的原始应用记录，不能归档汇总或其他安装")
	}
	view := a.workReviewViewLocked(*finding, false)
	if view.Revision != request.Revision {
		a.mu.Unlock()
		return empty, errors.New("此记录的接管决定已变化，请刷新后重新确认")
	}
	if view.Revision == ^uint64(0) {
		a.mu.Unlock()
		return empty, errors.New("接管回执版本超限")
	}
	binding := view.Binding
	if request.Action == "archive" {
		if !view.Eligible || binding != request.Binding {
			a.mu.Unlock()
			return empty, fmt.Errorf("记录已改变或暂不能接管：%s", view.Reason)
		}
	} else {
		if view.Receipt == nil || view.Receipt.Action != "archive" || request.Binding != view.Receipt.Binding {
			a.mu.Unlock()
			return empty, errors.New("没有与此请求一致的归档回执可复开")
		}
		binding = view.Receipt.Binding
	}
	if _, exists := a.workReviewLatest[request.ID]; !exists && len(a.workReviewLatest) >= maxWorkReviewObjects {
		a.mu.Unlock()
		return empty, errors.New("人工接管对象达到1000项容量，未丢弃已有决定")
	}
	r := vulnerabilityWorkReceipt{ID: request.ID, Revision: view.Revision + 1, Rules: workReviewRules, Action: request.Action, Binding: binding, Reason: reason, At: time.Now().UTC(), Actor: "management_token", Vulnerability: clipRunes(finding.Vulnerability, 120), Component: clipRunes(finding.Component, 128), Installed: clipRunes(finding.Installed, 128), InstallationPath: clipRunes(finding.AppInstallationPath, 512)}
	if !validWorkReceipt(r) {
		a.mu.Unlock()
		return empty, errors.New("接管回执身份或长度无效，未写入")
	}
	store := vulnerabilityWorkStore{Version: 1, Receipts: append(append([]vulnerabilityWorkReceipt{}, a.workReviews.Receipts...), r)}
	expectedHash := a.workReviewFileHash
	a.mu.Unlock()
	store, err := compactWorkReviews(store)
	if err != nil {
		return empty, err
	}
	committed, err := a.saveWorkReviews(store, expectedHash, syncDirectory)
	if !committed {
		if errors.Is(err, errWorkReviewChanged) {
			a.mu.Lock()
			a.workReviewError = err.Error()
			a.touchReadModelLocked()
			a.mu.Unlock()
		}
		return empty, fmt.Errorf("本次接管决定未保存：%w", err)
	}
	warning := ""
	if err != nil {
		warning = "决定已提交并生效，但目录同步未确认；异常掉电后的持久性需要核对：" + err.Error()
	}
	encoded, _ := encodeWorkJSON(store)
	latest := make(map[string]vulnerabilityWorkReceipt)
	for _, receipt := range store.Receipts {
		latest[receipt.ID] = receipt
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.workReviews = store
	a.workReviewLatest = latest
	a.workReviewFileHash = workDigest(encoded)
	a.assetRevision++
	a.touchReadModelLocked()
	a.touchReadModelLocked()
	for _, f := range a.vulnState.Findings {
		if f.ID == r.ID {
			result := a.workReviewViewLocked(f, true)
			result.Warning = warning
			return result, nil
		}
	}
	return vulnerabilityWorkView{ReviewState: "invalidated", WorkState: "not_pending", Receipt: &r, Revision: r.Revision, Reason: "回执已保存，但记录已变化或离开当前清单，未对新状态生效"}, nil
}
