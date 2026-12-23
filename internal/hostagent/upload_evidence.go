package hostagent

import (
	"regexp"
	"slices"
	"strings"
	"time"
)

var uploadRequestID = regexp.MustCompile(`^[A-Za-z0-9_-]{16,96}$`)
var uploadAuditID = regexp.MustCompile(`^[0-9a-f]{32}:[0-9.:-]{1,48}$`)

// Server transaction metadata and an independently observed kernel write must
// agree. Combined logs and client-supplied filenames are insufficient.
func uploadLink(u, w Event) bool {
	if u.Kind != "upload_request_evidence" || repeatKind(w.Kind) != "web_script_write" || w.Sensor != "auditd" || w.AuditID == "" || w.Category != "" || u.UploadRef == "" || u.UploadPID <= 1 || u.UploadPID != w.PID || u.UploadPath != w.Path || !isSiteScript(w.Path) || len(u.AssetIDs) != 1 || !stringIn(w.AssetIDs, u.AssetIDs[0]) {
		return false
	}
	return u.UploadAuditID == w.AuditID && !u.UploadStart.IsZero() && !u.Time.Before(u.UploadStart) && u.Time.Sub(u.UploadStart) <= 2*time.Minute && !w.Time.Before(u.UploadStart) && !w.Time.After(u.Time)
}

func (a *Agent) correlateUploadLocked(state *State, event Event, now time.Time) {
	if now.Sub(event.Time) > 5*time.Minute || event.Time.After(now.Add(time.Minute)) {
		return
	}
	written := repeatKind(event.Kind) == "web_script_write"
	if !written && event.Kind != "upload_request_evidence" {
		return
	}
	pairs := state.Events[max(0, len(state.Events)-512):]
	if !written && a.repeats != nil {
		// The application reports an upload once it is finished, after the
		// kernel reported the write. That write may only have been counted.
		pairs = slices.Concat(pairs, slices.DeleteFunc(slices.Clone(a.repeats.writes), func(w Event) bool {
			return slices.ContainsFunc(state.Events, func(e Event) bool { return e.ID == w.ID })
		}))
	}
	var before, after Event
	matches := 0
	for _, other := range pairs {
		u, w := event, other
		if written {
			u, w = other, event
		}
		if uploadLink(u, w) {
			before, after = u, w
			matches++
			if matches > 1 {
				return
			}
		}
	}
	if matches != 1 {
		return
	}
	sites := a.webSurfaces.Load()
	if sites == nil || before.VHost == "" {
		return
	}
	found := 0
	for _, s := range *sites {
		if s.AssetID != before.AssetIDs[0] || s.Root == "" || !strings.HasPrefix(after.Path, s.Root+"/") {
			continue
		}
		for _, name := range s.Names {
			if strings.EqualFold(name, before.VHost) {
				found++
				break
			}
		}
	}
	if found != 1 {
		return
	}
	joined := Event{ID: sensorID("verified-upload", before.ID, after.ID), Kind: "web_upload_script", Sensor: "correlation", Source: before.Source, Path: after.Path, AssetIDs: before.AssetIDs, VHost: before.VHost, PID: after.PID, Time: after.Time, AuditID: after.AuditID, CausalIDs: []string{before.ID, after.ID}, Summary: "上传请求与网站脚本写入证据关联", Detail: "服务端记录的写入审计编号、站点、请求区间、工作进程和路径均与内核事件相符。只证明文件发生变化，不证明脚本已执行或主机失陷。"}
	a.returnWriteLocked(state, after)
	a.addObservationLocked(state, joined, "high")
}

func uploadRequestEvidence(ev Event) (Event, bool) {
	if ev.Pattern != "upload_candidate" || (ev.Method != "POST" && ev.Method != "PUT") || ev.HTTPStatus < 200 || ev.HTTPStatus >= 300 || ev.UploadRef == "" || ev.ID == "" || len(ev.AssetIDs) != 1 || !strings.HasPrefix(ev.UploadPath, "/") || ev.UploadStart.After(ev.Time) || ev.Time.Sub(ev.UploadStart) > 2*time.Minute {
		return Event{}, false
	}
	ev.Kind = "upload_request_evidence"
	ev.Summary = "应用记录了本次上传的工作进程与脚本目标，等待独立内核写入证据"
	return ev, true
}
