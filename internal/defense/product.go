package defense

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// Configuration metadata describes existing behavior; it must not promise a future executor.
type Setting struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Kind  string `json:"kind"`
	Help  string `json:"help"`
	Min   int    `json:"min,omitempty"`
	Max   int    `json:"max,omitempty"`
}
type StrategyGuide struct {
	Category    string    `json:"category"`
	Purpose     string    `json:"purpose"`
	Trigger     string    `json:"trigger"`
	Boundary    string    `json:"boundary"`
	Fields      []Setting `json:"fields"`
	RelatedPage string    `json:"related_page,omitempty"`
}

func strategyGuides() map[int]StrategyGuide {
	number := func(key, label, help string, min, max int) Setting {
		return Setting{key, label, "number", help, min, max}
	}
	window := number("window_seconds", "证据统计窗口（秒）", "与会话分流、临时限制共用。", 5, 3600)
	threshold := number("hit_threshold", "触发所需证据次数", "明确规则攻击会立即处理，此值控制后续会话策略。", 1, 20)
	ttl := number("ttl_seconds", "临时策略持续时间（秒）", "到期结束当前动态路由或限制；配置保存也会撤销。", 5, 3600)
	session := Setting{Key: "session_tracking", Label: "识别网关会话", Kind: "checkbox", Help: "通过签名 Cookie 区分共享出口下的访问，不等于真实账号。"}
	budget := []Setting{number("decoy_max_requests", "最多后续请求", "包含无效尝试；此预算由第 16 计控制。", 3, 60), number("decoy_ttl_seconds", "诱捕最长时间（秒）", "超时结束，旧票据失效。", 5, 1800), number("decoy_max_bytes", "最多成功响应字节", "仅计算合成响应，不含真实业务数据。", 1024, 1048576)}
	g := map[int]StrategyGuide{
		1:  {"隐藏与收敛", "减少服务指纹暴露", "代理收到源站响应时", "仅移除 Server 和 X-Powered-By；无需额外配置。", nil, ""},
		2:  {"诱捕与取证", "让已识别的攻击接触合成数据", "规则识别为攻击且未选择空城计时", "基础模板开箱可用；连续交互需要配置连环计。", nil, "playbooks"},
		4:  {"访问控制", "限制同一网络来源的请求消耗", "每个网络来源超过分钟配额时", "共享出口的用户共用预算，建议按业务流量设置。", []Setting{number("rate_per_minute", "每来源每分钟请求上限", "超额返回 429；这不是抗大流量 DDoS 的容量保证。", 1, 100000)}, ""},
		8:  {"诱捕与取证", "将后续可疑会话分流到诱饵", "同一有效网关会话累计证据达到阈值时", "需要围魏救赵和会话识别，未识别会话只处理当前请求。", []Setting{session, threshold, window, ttl}, "playbooks"},
		9:  {"检测与研判", "观察扫描候选及假设处置的影响", "不同路径的源站 404 在窗口内达到阈值时", "此通道不追加拦截，模型复核仅允许解释。", []Setting{number("shadow.window_seconds", "观察窗口（秒）", "仅统计已放行并实际收到源站 404 的 GET / HEAD。", 10, 1800), number("shadow.distinct_paths", "不同缺失路径阈值", "同一路径的不同查询参数不会重复累计。", 3, 32), number("shadow.candidate_seconds", "后续影响观察时间（秒）", "在此时间内计算候选限制可能影响的请求。", 5, 600), {Key: "shadow.llm_review", Label: "启用 LLM 只读复核", Kind: "checkbox", Help: "还需在模型设置中启用 LLM；规则观察不需要模型。"}}, "shadow"},
		10: {"诱捕与取证", "模拟连续成功的假业务操作", "访问连续剧本的假登录阶段时", "账户、查询和导出均为合成内容；需要完整剧本依赖。", nil, "playbooks"},
		13: {"检测与研判", "识别敏感文件路径探测", "请求命中内置敏感路径规则时", "当前内置 .env、.git、备份等路径；尚无站点例外列表。", nil, "traffic"},
		16: {"诱捕与取证", "限制诱捕的时间与资源消耗", "连续诱捕剧本运行期间", "关闭后仍使用固定安全上限，不允许无限交互。", budget, "playbooks"},
		19: {"访问控制", "收敛不必要的 HTTP 方法", "请求使用内置方法集合以外的方法时", "允许 GET、HEAD、POST、PUT、PATCH、DELETE、OPTIONS；暂无自定义路由规则。", nil, ""},
		22: {"访问控制", "临时限制证据充分的会话", "同一有效会话的证据达到阈值时", "暗度陈仓就绪时优先分流；此计不会按 IP 批量限制用户。", []Setting{session, threshold, window, ttl}, "traffic"},
		25: {"诱捕与取证", "以一致的合成记录替代敏感对象", "连续剧本查询或导出时", "只替换诱饵中的对象，不改写生产数据。", nil, "playbooks"},
		27: {"隐藏与收敛", "隐藏源站错误正文", "源站返回 5xx 或连接失败时", "保留状态码和内部事件，响应 200 的信息泄露不在此范围。", nil, "traffic"},
		32: {"隐藏与收敛", "隐藏被探测的入口", "识别为明确恶意请求时", "优先返回统一 404，开启后连续诱捕不会启动。", nil, ""},
		33: {"诱捕与取证", "关联假线索的投放与后续访问", "客户端使用本站签发的假标识时", "依赖围魏救赵；仅证明标识关系，不确定实际操作者。", nil, "trace"},
		34: {"诱捕与取证", "在假环境中展示可跟随的破绽", "连续剧本承接 .env 探测时", "当前为固定的合成配置碎片，不在真实应用制造漏洞。", nil, "playbooks"},
		35: {"诱捕与取证", "串联配置线索、登录、查询和导出", "攻击被分配至完整依赖的诱捕剧本时", "固定模板编排。开启需要下列依赖，空城计会优先隐藏入口。", nil, "playbooks"},
		36: {"通知与止损", "提醒站长核查持续探测并选择应急方案", "同会话证据达到阈值并满足告警冷却时", "站内建议无需邮件。邮件必须配置 SMTP；不会自动停站或切换 CDN。", []Setting{threshold, window}, "settings"},
	}
	for _, s := range Catalog() {
		if _, ok := g[s.ID]; !ok {
			g[s.ID] = StrategyGuide{Category: "能力规划", Purpose: s.Description, Trigger: "执行器尚未交付", Boundary: "此计暂不支持启用。配置界面将在对应能力交付后开放，不会保存无执行效果的参数。", Fields: []Setting{}}
		}
	}
	return g
}
func (e *Engine) ProductSnapshot() map[string]any {
	e.scenarioMu.Lock()
	e.mu.Lock()
	active, policies := 0, 0
	for _, s := range e.scenarios {
		if s.Status == "active" && s.Expires.After(time.Now()) {
			active++
		}
	}
	for _, a := range e.actors {
		if a.Override != "" && a.Until.After(time.Now()) {
			policies++
		}
	}
	revision := e.revision
	e.mu.Unlock()
	e.scenarioMu.Unlock()
	return map[string]any{"guides": strategyGuides(), "revision": revision, "active_scenarios": active, "active_policies": policies, "release": "0.5", "deployment": "loopback", "production_ready": false, "readiness": e.ReadinessSnapshot()}
}
func (e *Engine) CheckUpstream(ctx context.Context) map[string]any {
	e.mu.Lock()
	c, revision := e.cfg.Clone(), e.revision
	e.mu.Unlock()
	result := map[string]any{"revision": revision, "upstream": c.Upstream, "checked_at": time.Now().UTC(), "reachable": false, "message": ""}
	if !e.reserve("upstream_check", 6) {
		result["message"] = "检查次数过多，请一分钟后重试"
		return result
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, "HEAD", c.Upstream, nil)
	if err != nil {
		result["message"] = "源站地址无效，请修改并保存"
		return result
	}
	request.Header.Set("User-Agent", "Donghuang-Connection-Check")
	client := &http.Client{Transport: e.transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	start := time.Now()
	response, err := client.Do(request)
	result["latency_ms"] = time.Since(start).Milliseconds()
	if err != nil {
		result["message"] = "未收到源站响应，请检查地址、监听端口与网络连通性"
		return result
	}
	response.Body.Close()
	result["reachable"] = true
	result["status"] = response.StatusCode
	result["message"] = "已收到源站 HEAD 响应；仍需核对业务请求、HTTPS 和源站绕过限制"
	return result
}

// DeploymentCheck turns the release checklist into an explicit, inspectable
// result. Checks that require the hosting environment remain false until that
// environment supplies evidence; the gateway never guesses them from config.
func (e *Engine) DeploymentCheck(ctx context.Context, tlsEnabled, publicAccess, envToken bool, configPath string) map[string]any {
	readiness := e.ReadinessSnapshot()
	upstream := e.CheckUpstream(ctx)
	backup := false
	if configPath != "" {
		_, backupErr := os.Stat(filepath.Clean(configPath) + ".bak")
		backup = backupErr == nil
	}
	checks := map[string]map[string]any{
		"process":          {"ok": readiness["ready"], "detail": readiness["message"]},
		"tls":              {"ok": tlsEnabled, "detail": map[bool]string{true: "当前管理连接启用 TLS", false: "公网监听需要 TLS 证书"}[tlsEnabled]},
		"public_access":    {"ok": publicAccess, "detail": map[bool]string{true: "启动参数允许公网监听", false: "当前仍是回环监听"}[publicAccess]},
		"admin_token":      {"ok": envToken, "detail": map[bool]string{true: "管理令牌由环境注入", false: "公网发布必须使用环境注入令牌"}[envToken]},
		"upstream":         {"ok": upstream["reachable"], "detail": upstream["message"], "status": upstream["status"]},
		"config_backup":    {"ok": backup, "detail": map[bool]string{true: "检测到上一份配置备份", false: "尚未检测到 config.json.bak"}[backup]},
		"source_isolation": {"ok": false, "detail": "需要部署环境阻止绕过网关直接访问源站，并完成外部验证"},
		"identity_access":  {"ok": false, "detail": "已支持管理员/只读 Bearer 令牌，尚未接入正式身份系统、密钥托管与审计主体"},
		"capacity":         {"ok": false, "detail": "尚未提供代表性压测、故障切换和稳定性报告"},
		"security_effect":  {"ok": false, "detail": "真实模型、业务权限和对抗效果仍需独立验收"},
	}
	productionReady := true
	for _, check := range checks {
		if check["ok"] != true {
			productionReady = false
			break
		}
	}
	return map[string]any{"production_ready": productionReady, "checked_at": time.Now().UTC(), "checks": checks, "upstream": upstream, "revision": readiness["revision"]}
}
