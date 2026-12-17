import { useEffect, useState } from "react";
import { ArrowClockwiseIcon, ArrowRightIcon, MagnifyingGlassIcon } from "@phosphor-icons/react";
import { useResource } from "./api";
import type { Props } from "./incidents";
import type { Page } from "./types";
import { Empty, ErrorBox, Modal, PageTitle, Pager, Panel, Pill, time } from "./components";

type Item = { id: string; parent_ids?: string[]; path: string; ecosystem: string; scope_kind: string; position_state: string; search_path_state: string; dependencies: number; processes: number; candidate_assets: number; known_risks: number; pending_work: number; queried: number; details_pending?: number; query_state: string; gaps: string[] };
type Dependency = { id: string; name: string; normalized_name: string; version: string; ecosystem: string; path: string; metadata_path: string; origin: string; state: string; gaps: string[]; evidence_id: string };
type Association = { process_key: string; pid: number; kind: string; runtime_state: string; mapping_path?: string; mapping_identity?: string; mapping_count?: number; mapping_samples?: { path: string; identity: string }[]; asset_ids?: string[]; evidence_id: string };
type Environment = { id: string; path: string; prefix?: string; scope_kind: string; ecosystem: string; position_state: string; search_path_state: string; gaps: string[]; search_path_gaps: string[]; origin_gaps?: string[]; discovery_count?: number; evidence_id: string; associations: Association[] };
type Finding = { id: string; vulnerability: string; installed_version: string; status: string; disk_assessment?: string; runtime_assessment?: string; severity: string; reason: string; app_installation_id?: string };
type Result = Page<Item> & { state: string; collected_at: string; scan_completed_at: string; collection?: { scope: string; state: string; environments: number; dependencies: number; bytes_read: number; unresolved_processes?: string[]; gaps?: string[] } };
const origins: Record<string, string> = { index_metadata: "公共索引安装线索", index_unspecified: "安装索引未记录", non_index: "本地 / 直接来源", distribution: "发行版管理", distribution_candidate: "发行版目录 · 包归属待核验", unknown: "来源待核验" };
const associations: Record<string, string> = { discovery_only: "仅用于发现", cwd_candidate: "工作目录候选", launch_path_candidate: "启动路径候选", base_prefix_candidate: "基础解释器路径候选", maps_loaded: "已核对的内核映射", maps_loaded_deleted: "仍持有已删除模块映射" };
const verdicts: Record<string, string> = { affected: "元数据版本命中", suspected: "疑似版本风险", unknown: "待核验", not_affected: "元数据范围已排除" };
const gaps: Record<string, string> = {
  python_prefix_unreadable: "Python 环境前缀或软链无法核验", launch_path_relative: "相对启动路径无法确定执行时目录，未视作启动环境证据", mapping_identity_mismatch: "映射与磁盘文件身份不一致，需继续核验", deleted_mapping_unattributed: "已删除模块映射尚未归属到可采集环境", stale_process_count_budget: "已删除映射进程超过明细上限，旧代码风险仍保留",
  environment_variables_not_read: "未读取进程环境变量；搜索路径可能被额外配置修改", dynamic_imports_not_observable: "尚未完整核验动态加载或内存中的解释执行代码",
  user_site_not_collected: "用户级 site-packages 搜索路径尚未完整采集", launch_path_unverified: "启动路径未与内核报告的真实程序核对一致",
  executable_pth_not_evaluated: "发现可执行的 .pth 内容，采集器未执行它", pth_unreadable: ".pth 搜索路径文件未完整读取", yarn_pnp_not_supported: "发现 Yarn PnP 布局，目前未解析",
  package_metadata_invalid: "部分安装元数据格式无效或字段冲突", package_metadata_unreadable: "部分安装元数据无法读取", package_path_unreadable: "包目录或软链目标未能核验",
  directory_unreadable: "安装目录无法完整读取", directory_entry_budget: "目录项数量达到读取预算", dependency_count_budget: "依赖数量达到本轮预算", metadata_byte_budget: "元数据读取达到本轮字节预算",
  environment_count_budget: "环境数量达到本轮预算", environment_discovery_budget: "环境路径发现达到本轮预算", nested_environment_depth_budget: "嵌套依赖达到深度预算", ancestor_search_budget: "入口目录向上查找达到深度预算",
  lock_invalid: "锁文件格式无效或字段冲突", lock_unreadable: "锁文件未能读取", lock_conflict: "多个锁文件的同一安装记录不一致", package_alias_unverified: "安装路径与包名不同，别名尚未核验",
  duplicate_installation_identity: "同一安装位置存在多份冲突元数据", multiple_installation_metadata: "发现多个版本的安装元数据", directory_changed_during_scan: "目录在采集期间改变，需要重新采集",
  process_observation_partial: "本轮进程观测不完整", interpreter_scope_unverified: "部分解释器的执行范围尚未核验", process_root_unreadable: "部分进程的文件系统不可读取", cwd_identity_unverified: "工作目录身份尚未核对",
  venv_version_conflict: "虚拟环境配置与解释器版本线冲突", venv_configuration_unreadable: "虚拟环境配置未能读取", origin_unreadable: "安装来源记录无法读取", origin_invalid: "安装来源记录无效",
  deleted_extension_mapping: "仍存在已删除扩展模块的运行映射", association_count_budget: "进程关联达到保留上限", execution_scope_unverified: "执行范围身份尚未核验",
  nested_location_not_collected: "部分嵌套依赖位置尚未完整采集", pnpm_store_partial: "pnpm 虚拟仓库目录未完整读取", python_minor_unknown: "Python 环境版本线未能唯一确认", python_minor_discovery_partial: "Python 环境版本目录未完整读取", system_site_prefix_unverified: "继承系统依赖的基础前缀尚未确认", process_observation_changed: "应用采集期间进程身份发生变化", collection_interrupted: "本轮应用环境采集中断", origin_hint_unavailable: "来源线索未完成核验，不把它当作公共索引来源",
};
const gapText = (code: string) => gaps[code] || `待核验：${code}`;
const params = () => new URLSearchParams(location.hash.split("?")[1] || "");

export function EnvironmentsPage({ api, revision }: Props) {
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const [ecosystem, setEcosystem] = useState("");
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState(() => params().get("id") || "");
  useEffect(() => { const change = () => { if (params().get("view") === "environments") setSelected(params().get("id") || ""); }; addEventListener("hashchange", change); return () => removeEventListener("hashchange", change); }, []);
  useEffect(() => { if (q === query) return; const timer = setTimeout(() => { setQuery(q); setPage(1); }, 250); return () => clearTimeout(timer); }, [q, query]);
  const { data, error, loading, retry } = useResource<Result>(api, `/api/v1/app-environments?${new URLSearchParams({ q: query, ecosystem, page: String(page) })}`, revision, 2000);
  return <>
    <PageTitle title="应用环境与依赖" subtitle="按实际安装位置核对依赖，也包括没有监听端口的后台程序。"><button className="btn subtle" onClick={retry}><ArrowClockwiseIcon />刷新视图</button></PageTitle>
    <ErrorBox message={error} />
    <div className="asset-status"><Pill level="info">已观测进程路径范围</Pill><span className="muted">最近采集 {time(data?.collected_at)}</span></div>
    <div className="metric-grid">
      <div className="metric"><span>独立环境</span><strong>{data?.collection?.environments ?? "—"}</strong><small>按文件视图与安装目录区分</small></div>
      <div className="metric"><span>安装依赖</span><strong>{data?.collection?.dependencies ?? "—"}</strong><small>实际元数据，包含来源未核验项</small></div>
      <div className="metric"><span>搜索路径待核验</span><strong>{data?.collection?.unresolved_processes?.length ?? "—"}</strong><small>解释器进程，未视作运行安全</small></div>
      <div className="metric"><span>元数据读取</span><strong>{data?.collection ? `${(data.collection.bytes_read / 1048576).toFixed(1)} MiB` : "—"}</strong><small>限定预算的只读采集</small></div>
    </div>
    <details className="evidence-summary"><summary>本轮范围与采集缺口</summary><p>从已观测进程的目录、启动路径和映射发现环境。未遍历全部磁盘，也未执行应用或读取进程环境变量。某个安装的元数据版本已排除，不等于其运行代码或业务已经修复。</p>{data?.collection?.gaps?.map((g) => <p key={g}>{gapText(g)}</p>)}</details>
    <Panel>
      <div className="toolbar"><div className="search"><MagnifyingGlassIcon /><input aria-label="搜索应用环境、依赖或版本" placeholder="搜索安装目录、包名或版本" maxLength={256} value={q} onChange={(e) => setQ(e.target.value)} /></div><select aria-label="应用依赖生态" value={ecosystem} onChange={(e) => { setEcosystem(e.target.value); setPage(1); }}><option value="">全部生态</option><option value="npm">Node / npm</option><option value="PyPI">Python / PyPI</option></select></div>
      <div className="table-wrap" aria-busy={loading}><table><thead><tr><th>环境 / 目录</th><th>安装元数据</th><th>进程关系</th><th>版本查询</th><th /></tr></thead><tbody>{data?.items.map((e) => <tr key={e.id}>
        <td><strong>{e.ecosystem}</strong><small className="mono wrap-anywhere">{e.path}</small>{!!e.parent_ids?.length && <small>嵌套依赖位置 · {e.parent_ids.length} 个父环境</small>}</td>
        <td><strong>{e.dependencies} 项</strong><small>{e.position_state === "complete" ? "此位置元数据已采集" : "位置采集存在缺口"}</small></td>
        <td><strong>{e.processes} 个候选 / 映射进程</strong><small>{e.candidate_assets ? `${e.candidate_assets} 个候选监听关联` : "未见监听关联"}</small></td>
        <td><Pill level={e.query_state === "checked" ? "info" : "medium"}>{e.query_state === "checked" ? "此位置版本已查询" : e.query_state === "partial" ? "部分待核验" : "等待查询"}</Pill><small>{e.queried} / {e.dependencies} 项完成查询 · {e.known_risks} 条风险线索 · {e.pending_work} 条待处理</small>{!!e.details_pending && <small>{e.details_pending} 项公告详情未完成核验</small>}</td>
        <td><button className="btn subtle" onClick={() => setSelected(e.id)}>证据<ArrowRightIcon size={15} /></button></td>
      </tr>)}</tbody></table></div>
      {!data?.items.length && !loading && <Empty title="暂无匹配的应用环境" detail="可调整筛选并查看采集范围。没有环境记录不代表整机没有应用依赖。" />}
      <Pager page={page} total={data?.total || 0} onPage={setPage} />
    </Panel>
    <Modal open={!!selected} onOpenChange={(open) => { if (!open) setSelected(""); }} title="应用环境证据" description="区分安装元数据、进程候选关联与真实映射；逐安装查看漏洞依据。" drawer>{selected && <EnvironmentDetail key={selected} id={selected} api={api} revision={revision} />}</Modal>
  </>;
}

function EnvironmentDetail({ id, api, revision }: { id: string; api: Props["api"]; revision: number }) {
  const [page, setPage] = useState(1);
  const { data, error } = useResource<Page<Dependency> & { environment: Environment; related_environments?: { id: string; path: string; kind: string }[]; findings: Finding[]; findings_total: number; findings_limit: number; scan_completed_at: string }>(api, `/api/v1/app-environments/${encodeURIComponent(id)}?page=${page}`, revision, 2000);
  if (!data) return <ErrorBox message={error || "读取应用环境证据…"} />;
  const e = data.environment;
  return <div className="drawer-body"><ErrorBox message={error} /><div className="detail-title"><Pill level="info">{e.ecosystem}</Pill><h2>独立安装位置</h2><p className="mono wrap-anywhere">{e.path}</p></div>
    <dl className="detail-facts"><div><dt>位置元数据</dt><dd>{e.position_state === "complete" ? "已采集" : "采集存在缺口"}</dd></div><div><dt>运行搜索路径</dt><dd>{e.search_path_state === "complete" ? "已核验" : "未完整核验"}</dd></div><div><dt>文件视图</dt><dd>{e.scope_kind === "host" ? "主机范围" : e.scope_kind === "foreign" ? "独立执行范围" : "进程文件视图"}</dd></div><div><dt>最近漏洞扫描</dt><dd>{time(data.scan_completed_at)}</dd></div></dl>
    {!!data.related_environments?.length && <details><summary>父环境与嵌套依赖位置 · {data.related_environments.length}</summary>{data.related_environments.map((other) => <p key={other.id}><a className="link-btn mono wrap-anywhere" href={`#assets?view=environments&id=${encodeURIComponent(other.id)}`}>{other.kind === "parent" ? "父环境" : "子环境"} · {other.path}<ArrowRightIcon size={15} /></a></p>)}</details>}
    {(e.gaps?.length > 0 || e.search_path_gaps?.length > 0) && <div className="collection-warnings"><strong>需要核对</strong><ul>{[...new Set([...(e.gaps || []), ...(e.search_path_gaps || [])])].map((g) => <li key={g}>{gapText(g)}</li>)}</ul></div>}
    {!!e.origin_gaps?.length && <div className="evidence-summary"><strong>安装来源线索</strong>{e.origin_gaps.map((g) => <p key={g}>{gapText(g)}</p>)}<p>这些缺口影响来源判断，与安装元数据是否完整读取分开显示。</p></div>}
    <h3 className="section-title">实际安装元数据 · {data.total}</h3>{data.items.map((d) => <div className="receipt" key={d.id}><strong>{d.name} <span className="mono">{d.version}</span></strong><p><Pill level={d.state === "collected" ? "info" : "medium"}>{d.state === "collected" ? origins[d.origin] || "来源待核验" : "元数据待核验"}</Pill></p><p className="mono wrap-anywhere">{d.metadata_path}</p>{d.gaps?.map((g) => <small key={g}>{gapText(g)}</small>)}<details><summary>安装身份与证据摘要</summary><p className="mono wrap-anywhere">{d.id}</p><p className="mono wrap-anywhere">{d.evidence_id}</p></details></div>)}<Pager page={page} total={data.total} onPage={setPage} />
    <h3 className="section-title">此环境的漏洞依据</h3>{data.findings.map((f) => <div className="receipt" key={f.id}><strong>{f.vulnerability} · {f.installed_version}</strong><p><Pill level={f.disk_assessment === "not_affected" ? "info" : f.severity}>{verdicts[f.disk_assessment || f.status] || "待核验"}</Pill></p><p>运行状态：{f.runtime_assessment === "stale" ? "旧关联实例仍待排除" : "运行代码与搜索路径待核验"}</p><p>{f.reason}</p><a className="link-btn" href={`#vulnerabilities?id=${encodeURIComponent(f.id)}`}>查看原公告与复测<ArrowRightIcon size={15} /></a></div>)}
    {!data.findings.length && <p className="muted">当前没有已列出的漏洞记录；仍须结合上面的版本查询与采集范围判断。</p>}{data.findings_total > data.findings_limit && <p className="muted">显示前 {data.findings_limit} 条，共 {data.findings_total} 条。</p>}
    <h3 className="section-title">进程关联依据</h3>{!!e.discovery_count && <p className="muted">另有 {e.discovery_count} 条仅用于发现的位置线索，最多展示 8 个样本，不占用运行关联名额。</p>}{e.associations?.map((a) => <div className="receipt" key={a.process_key + a.kind + (a.mapping_path || "")}><strong>PID {a.pid} · {associations[a.kind] || "关系待核验"}</strong><p>{a.kind === "maps_loaded_deleted" ? "内核观测中保留了已删除文件的映射，当前磁盘元数据不能代替这份旧代码。" : a.kind === "maps_loaded" ? "已核对实际模块映射；不代表所有解释执行代码均已核验。" : "这是发现或关联线索，不据此断言整个环境已被加载。"}</p>{a.mapping_path && <p className="mono wrap-anywhere">{a.mapping_path} · {a.mapping_identity}</p>}{(a.mapping_count || 0) > 1 && <details><summary>共 {a.mapping_count} 份模块映射 · 最多 8 个路径样本</summary>{a.mapping_samples?.map((m) => <p className="mono wrap-anywhere" key={m.path + m.identity}>{m.path} · {m.identity}</p>)}</details>}{a.asset_ids?.map((asset) => <a className="link-btn" key={asset} href={`#assets?id=${encodeURIComponent(asset)}`}>查看候选监听<ArrowRightIcon size={15} /></a>)}</div>)}
  </div>;
}
