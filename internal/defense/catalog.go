package defense

// A catalog entry is a product contract: planned strategies cannot be enabled.
type Strategy struct {
	ID            int    `json:"id"`
	Name          string `json:"name"`
	Group         string `json:"group"`
	Description   string `json:"description"`
	Implemented   bool   `json:"implemented"`
	Default       bool   `json:"default"`
	Enabled       bool   `json:"enabled"`
	Stage         string `json:"stage"`
	Requires      []int  `json:"requires"`
	Ready         bool   `json:"ready"`
	BlockedReason string `json:"blocked_reason,omitempty"`
}

var catalogTemplate = buildCatalog()

func Catalog() []Strategy {
	out := append([]Strategy{}, catalogTemplate...)
	for i := range out {
		out[i].Requires = append([]int{}, out[i].Requires...)
	}
	return out
}

func buildCatalog() []Strategy {
	names := []string{"瞒天过海", "围魏救赵", "借刀杀人", "以逸待劳", "趁火打劫", "声东击西", "无中生有", "暗度陈仓", "隔岸观火", "笑里藏刀", "李代桃僵", "顺手牵羊", "打草惊蛇", "借尸还魂", "调虎离山", "欲擒故纵", "抛砖引玉", "擒贼擒王", "釜底抽薪", "混水摸鱼", "金蝉脱壳", "关门捉贼", "远交近攻", "假道伐虢", "偷梁换柱", "指桑骂槐", "假痴不癫", "上屋抽梯", "树上开花", "反客为主", "美人计", "空城计", "反间计", "苦肉计", "连环计", "走为上计"}
	desc := []string{
		"移除源站 Server / X-Powered-By 指纹。",
		"已判定攻击的请求直接返回隔离的合成数据，不进入源站。",
		"预案：联动外部 WAF / CDN 执行器。基础 Coraza / CRS 已独立为防护设置。",
		"按连接来源限流，超过每分钟预算返回 429。",
		"预案：攻击窗口内收紧高风险业务操作。",
		"预案：按攻击类型选择不同诱饵入口。",
		"预案：由模型生成并经模板校验的新诱饵素材。",
		"多次探测后，将网关签发会话的后续请求暂时路由至诱饵；不按共享 IP 批量分流。依赖围魏救赵。",
		"观察窗口内不同路径的源站 404，留存扫描候选证据并计算后续会话请求的假设影响；不追加拦截，不能据此认定恶意。",
		"固定剧本中的假登录成功状态；后续查询与导出仅访问合成数据。需要连环计及其依赖。",
		"预案：以独立沙箱替代危险业务执行。",
		"预案：提取扫描器特征并生成可复用检测规则。",
		"捕获 .env、.git、备份等典型敏感路径探测。",
		"预案：复用已退役版本的无害接口形态。",
		"预案：按会话隔离路由到专属蜜罐实例。",
		"按站点设置诱捕请求数、时长和响应字节预算；超额即结束剧本，不回退源站。",
		"预案：部署与业务一致的诱饵链接和假凭据。",
		"预案：聚合跨 IP 的攻击活动；不把 IP 等同于攻击者身份。",
		"拒绝 TRACE、CONNECT 及非业务 HTTP 方法，减少暴露面。",
		"预案：在不影响正常用户的前提下扰动扫描器可见信息。",
		"预案：授权后切换维护页、只读副本或备用源站。",
		"达到证据阈值后临时限制网关签发会话；未携带有效会话时只处置当前请求。",
		"预案：结合本地证据与可信威胁情报。",
		"预案：对接 CDN / 高防 API 并验证源站访问限制。",
		"每个诱捕剧本映射独立的假账户、假记录和导出快照；查询与导出保持一致，不涉及生产响应替换。",
		"预案：通过挑战响应验证可疑自动化访问。",
		"网关连接失败或源站返回 5xx 时提供通用错误页，记录内部状态，防止错误正文透传。",
		"预案：验证恶意后撤销会话与业务访问令牌。",
		"预案：为不同技术栈提供可信的诱饵页面模板。",
		"预案：在隔离环境中编排诱捕会话与证据时间线。",
		"预案：展示无真实权限的假管理入口。",
		"对明确恶意请求返回统一 404；优先于诱饵响应。",
		"给诱饵分配无真实权限的随机标识，记录后续本站使用关系；不把同标识使用者认定为同一人。",
		"对 .env 探测展示合成配置碎片与假登录线索；仅在隔离剧本入口启用。",
		"执行固定的配置线索→假登录→假查询→假导出剧本，校验依赖、顺序、预算及撤销，逐步保存证据；尚无 AI 自由编排。",
		"严重或持续攻击时生成停站、只读、CDN 建议，并进入告警队列。",
	}
	implemented := map[int]bool{1: true, 2: true, 4: true, 8: true, 9: true, 10: true, 13: true, 16: true, 19: true, 22: true, 25: true, 27: true, 32: true, 33: true, 34: true, 35: true, 36: true}
	newStrategies := map[int]bool{9: true, 10: true, 16: true, 25: true, 34: true, 35: true}
	dependencies := map[int][]int{8: {2}, 10: {2, 25, 33, 35}, 16: {2, 10, 25, 33, 35}, 25: {2, 10, 33, 35}, 33: {2}, 34: {2, 10, 25, 33, 35}, 35: {2, 10, 25, 33}}
	groups := []string{"胜战计", "敌战计", "攻战计", "混战计", "并战计", "败战计"}
	out := make([]Strategy, 36)
	for i := range out {
		id := i + 1
		out[i] = Strategy{ID: id, Name: names[i], Group: groups[i/6], Description: desc[i], Implemented: implemented[id], Default: implemented[id] && id != 22 && id != 32 && !newStrategies[id], Requires: dependencies[id]}
		out[i].Stage = "planned"
		if implemented[id] {
			out[i].Stage = "basic"
		}
	}
	return out
}

func StrategyStatus(c Config) []Strategy {
	ss := Catalog()
	for i := range ss {
		s := &ss[i]
		s.Enabled = c.On(s.ID)
		s.Ready = s.Implemented && s.Enabled
		if !s.Implemented {
			s.BlockedReason = "尚未实现"
			continue
		}
		if !s.Enabled {
			s.BlockedReason = "已关闭"
			continue
		}
		for _, id := range s.Requires {
			if !c.On(id) {
				s.Ready = false
				s.BlockedReason += "缺少「" + ss[id-1].Name + "」 "
			}
		}
		if (s.ID == 8 || s.ID == 22) && !c.SessionTracking {
			s.Ready = false
			s.BlockedReason += "需要开启网关会话识别 "
		}
		if c.On(32) && (s.ID == 10 || s.ID == 16 || s.ID == 25 || s.ID == 34 || s.ID == 35) {
			s.Ready = false
			s.BlockedReason += "空城计优先，连续诱捕暂停"
		}
	}
	return ss
}
