package hostagent

import (
	"encoding/json"
	"strings"
	"time"
)

func readAuditHealth(root string, now time.Time) AuditHealth {
	h := AuditHealth{State: "unavailable", Detail: "等待 root 审计采集器提供内核状态；未读取不能视为丢失数零"}
	b, err := sensorTail(root, "/run/donghuang-sensors.json", 64<<10)
	if err != nil || json.Unmarshal(b, &h) != nil {
		return AuditHealth{State: "unavailable", Detail: "没有可信的审计状态，通常是没有安装 auditd。在服务器运行 sudo donghuang enable-audit 查看下一步"}
	}
	boot, err := sensorRead(root, "/proc/sys/kernel/random/boot_id", 128)
	return assessAuditHealth(h, boot, err, now)
}

func assessAuditHealth(h AuditHealth, boot []byte, bootErr error, now time.Time) AuditHealth {
	if bootErr != nil || strings.TrimSpace(string(boot)) != h.BootID || now.Sub(h.Updated) > 90*time.Second || h.Updated.After(now.Add(time.Minute)) {
		h.State = "stale"
		h.Detail = "审计状态已过期或来自其他启动周期"
		h.Lost = nil
	}
	return h
}

func auditCoversRoot(h AuditHealth, site string) bool {
	if site == "" || h.State != "active" || !h.WebReadback {
		return false
	}
	for _, row := range h.WebCoverage {
		if (row.State == "symlink" || row.State == "missing" || row.State == "identity_changed" || row.State == "identity_unavailable") && (site == row.Path || strings.HasPrefix(site, row.Path+"/")) {
			return false
		}
	}
	for _, root := range h.WebRoots {
		if site != root && !strings.HasPrefix(site, root+"/") {
			continue
		}
		across := false
		for _, mount := range h.WebMounts {
			if strings.HasPrefix(mount, root+"/") && (site == mount || strings.HasPrefix(site, mount+"/")) {
				across = true
				break
			}
		}
		if !across {
			return true
		}
	}
	return false
}
