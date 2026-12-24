package hostagent

import "strings"

// checkWebSurface hands the assistant the map the agent already builds, so it
// does not have to rediscover every site with list_dir and read_file. It is a
// view of configuration, not of traffic: "watched" only says that some log of
// that server process is being read, and an empty list is not proof that the
// host serves nothing.
func (a *Agent) checkWebSurface(z *aliaser) (map[string]any, string) {
	surfaces := []webSurface{}
	if p := a.webSurfaces.Load(); p != nil {
		surfaces = *p
	}
	gaps := []string{}
	if p := a.webSurfaceGaps.Load(); p != nil {
		gaps = *p
	}
	unwatched := 0
	out := make([]map[string]any, 0, len(surfaces))
	for _, s := range surfaces {
		if !s.Watched {
			unwatched++
		}
		item := map[string]any{"server": s.Server, "config": z.text(s.Config), "watched": s.Watched, "log_state": s.siteLogState()}
		if len(s.Unlogged) > 0 {
			item["not_logged"] = z.text(strings.Join(s.Unlogged, " "))
		}
		if len(s.Names) > 0 {
			item["names"] = z.text(strings.Join(s.Names, " "))
		}
		if s.Root != "" {
			item["root"] = z.text(s.Root)
		}
		if len(s.Backends) > 0 {
			item["backends"] = z.text(strings.Join(s.Backends, " "))
		}
		out = append(out, item)
	}
	result := map[string]any{"sites": out, "gaps": z.text(strings.Join(gaps, "；")), "unwatched": unwatched}
	if len(surfaces) == 0 {
		result["detail"] = "没有从运行中的网站配置里解析出站点；这不等于本机没有网站，需要用监听端口和进程另行核对"
	}
	summary := "站点 " + itoa(len(surfaces)) + " 个，其中 " + itoa(unwatched) + " 个所在服务器的日志没有被读取"
	return result, summary
}
