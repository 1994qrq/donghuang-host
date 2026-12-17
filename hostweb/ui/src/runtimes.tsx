import { useEffect, useState } from "react";
import { ArrowClockwiseIcon, ArrowRightIcon, MagnifyingGlassIcon } from "@phosphor-icons/react";
import { useResource } from "./api";
import type { Props } from "./incidents";
import { Empty, ErrorBox, Modal, PageTitle, Pager, Panel, Pill, time } from "./components";
import type { Page } from "./types";

type RuntimeVersion = { version: string; state: string; kind: string };
type RuntimeItem = {
  id: string; component: string; executable: string; state: string; scope_class: string;
  ownership: string; versions: RuntimeVersion[]; instance_count: number; asset_count: number;
  listener_state: string; gaps: string[]; query_state: string; query_detail: string; known_risks: number;
};
export type RuntimeBuild = {
  id: string; file_identity?: string; sha256?: string; version?: string; version_state: string;
  method: string; metadata_digest?: string; checked_at: string; reason_code?: string; reason?: string;
  code_objects?: { role: string; path: string; file_identity?: string; sha256?: string; host_bound: boolean }[];
};
export type RuntimeComponent = {
  id: string; subject_key?: string; persistent: boolean; component: string; executable: string;
  install_prefix?: string; scope_class: string; scope_ids: string[]; ownership: string; ownership_gap?: string;
  packages: { name: string; version: string; architecture?: string }[]; builds: RuntimeBuild[]; disk_builds?: RuntimeBuild[]; standard_library_state?: string;
  instances: { process_key: string; pid: number; start_ticks: string; unit?: string; build_id: string; code_state: string; mapping_state: string; boot_id?: string; generation_evidence?: { evidence_id: string; file_identity: string; sha256: string; observed_upper_tick: number; process_start_ticks: string; tick_hz: number }[] }[];
  instance_count: number; asset_ids: string[]; listener_state: string; state: string; gaps: string[]; evidence_id: string;
};
type RuntimeResponse = Page<RuntimeItem> & {
  counts: Record<string, number>; state: string; detail: string; collected_at: string; warnings: string[];
  collection_status?: Record<string, string>; scan_state: string; scan_detail: string; scan_completed_at: string;
  runtime_collection?: { candidates: number; components: number; unique_objects: number; read_objects?: number; bytes_read: number; truncated_candidates: number };
};
const owners: Record<string, string> = { unowned: "独立安装", package: "包数据库登记", unknown: "归属待核验" };
const states: Record<string, string> = { consistent: "版本证据一致", package_managed: "使用发行版判断", stale: "旧实例待核验", conflict: "存在多个版本", scope_unverified: "范围待核验", unknown: "证据待补充" };
const scopes: Record<string, string> = { host: "主机安装", isolated: "独立文件视图", unknown: "文件视图待核验" };
const queryStates: Record<string, string> = { checked: "已核对版本范围", checked_with_gaps: "目录已查，部分版本线待核验", unchecked: "适用性待核验", stale: "当前版本待复扫", not_scanned: "尚未核对", distribution: "发行版回补匹配" };
const verdicts: Record<string, string> = { affected: "受影响", suspected: "疑似受影响", unknown: "待核验", not_affected: "不受影响", removed: "已移除" };
const gaps: Record<string, string> = {
  subject_identity_missing: "主机主体身份缺失", scope_not_comparable: "运行范围尚不可比较", unbound_same_path_instance: "同一路径仍有身份未确认的实例",
  ownership_unverified: "包库或归属尚未核对", worker_ownership_incomplete: "多个实例的归属不完整", listener_association_incomplete: "监听关联未完整核验",
  exe_replaced: "旧可执行文件仍在运行", lib_replaced: "仍持有旧模块映射", concurrent_versions: "多个运行版本并存", boot_identity_unverified: "启动身份待核验",
  runtime_mapping_stale: "进程仍有已替换的运行库映射", runtime_mapping_unverified: "进程运行映射未完整核验",
  metadata_missing: "缺少安装元数据", metadata_invalid: "安装元数据无法解析", metadata_conflict: "安装元数据互相冲突", metadata_version_conflict: "运行版本与元数据不一致",
  metadata_unreadable_or_changed: "元数据读取受限或发生变化", runtime_byte_budget: "本轮读取预算已用完", binary_count_budget: "本轮唯一文件数量达到上限",
  binary_size_budget: "单个文件超出读取上限", binary_version_unverified: "没有唯一且可核验的运行版本标识", binary_version_conflict: "文件内版本标识冲突",
  binary_not_elf: "没有可核验的 ELF 文件头", binary_read_incomplete: "文件读取未完成", root_unreadable: "进程根目录无法读取",
  scope_binding_unknown: "主机安装归属尚不明确", scope_view_diverged: "进程视图与主机文件不同", mapped_php_not_supported: "PHP 模块候选尚未核验版本",
  instance_budget: "实例详情达到保留上限", build_budget: "版本详情达到保留上限", scope_budget: "范围详情达到保留上限", unknown: "运行状态待核验",
  clock_history_partial: "尚无代码观测早于进程启动的证据，不能据此确认已加载新版本",
  code_unverifiable_since_start: "代码文件属性晚于进程启动，内存版本需要重启后核验", code_generation_unverified: "代码与进程的时间关系未核验",
  code_generation_untrusted_fs: "当前文件系统的代码代际证据尚不支持确认修复", runtime_changed_during_read: "采集期间代码或映射改变，未混用两次观测",
  runtime_core_ambiguous: "启动器与共享核心关系不唯一", multiple_runtime_cores: "存在多个运行核心", runtime_core_dependency_missing: "声明的核心依赖与实际映射未对应",
  core_unreadable: "核心库不可读取", core_mapping_mismatch: "核心库文件身份与进程映射不符", runtime_maps_incomplete: "映射采集未完成，不能确定核心唯一性",
  version_symbol_absent: "当前构建没有可用的版本符号", version_symbol_imported: "启动器引用版本符号，尚未核验其定义", elf_sections_unavailable: "ELF 节表不可用或暂不支持",
  elf_metadata_budget: "ELF 元数据读取达到预算", elf_relocation_unsupported: "当前 ELF 重定位格式尚不支持", version_symbol_not_file_backed: "版本符号没有可验证的文件内容",
  binary_read_or_version_invalid: "代码读取或版本解析未完成", binary_changed_during_read: "代码文件在校验期间改变", development_version: "开发版或非正式版本，未按正式版匹配",
  embedded_runtime_not_supported: "发现嵌入式运行核心，宿主与核心关系待核验", install_layout_unknown: "安装布局尚不支持确定性佐证", metadata_prefix_symlink_or_unreadable: "元数据跨安装前缀或不可读取",
  mixed_code_object_ownership: "启动器与核心库的包归属不一致", package_content_origin_unverified: "仅有包路径登记，原包内容及发行来源尚未核验",
  python_stdlib_unverified: "Python 标准库和扩展尚未完整核验，核心版本不能证明整体修复", node_external_libraries_unverified: "Node 外部链接库需单独核验", node_core_dependencies_unverified: "Node 共享核心的外部依赖尚待核验",
};
function versionLabel(state: string) {
  return state === "corroborated" ? "本地二进制与元数据一致" : state === "package" ? "包库登记版本" : state === "hint" ? "版本线索，尚未佐证" : "版本待核验";
}
function listenerLabel(count: number, state: string) {
  if (state !== "complete") return count ? `${count} 个已关联，其余待核验` : "监听关联待核验";
  return count ? `${count} 个关联监听` : "本轮未见关联监听";
}
function queryParams() { return new URLSearchParams(location.hash.split("?")[1] || ""); }

export function RuntimesPage({ api, revision }: Props) {
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const [ownership, setOwnership] = useState("");
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState(() => queryParams().get("id") || "");
  useEffect(() => {
    const change = () => { const params = queryParams(); if (params.get("view") === "runtimes") setSelected(params.get("id") || ""); };
    addEventListener("hashchange", change);
    return () => removeEventListener("hashchange", change);
  }, []);
  useEffect(() => {
    if (q === query) return;
    const timer = setTimeout(() => { setQuery(q); setPage(1); }, 250);
    return () => clearTimeout(timer);
  }, [q, query]);
  const { data, error, loading, retry } = useResource<RuntimeResponse>(api, `/api/v1/runtimes?${new URLSearchParams({ q: query, ownership, page: String(page) })}`, revision, 2000);
  return <>
    <PageTitle title="独立运行组件" subtitle="从实际进程核对安装与版本，包括没有监听端口的后台程序。">
      <button className="btn subtle" onClick={retry}><ArrowClockwiseIcon />刷新视图</button>
    </PageTitle>
    <ErrorBox message={error} />
    <div className="asset-status">
      <span><Pill level={data?.collection_status?.source_runtime === "complete" ? "info" : "medium"}>{data?.collection_status?.source_runtime === "complete" ? "本轮支持范围已采集" : "组件覆盖待核验"}</Pill></span>
      <span className="muted">最近采集 {time(data?.collected_at)}</span>
    </div>
    <div className="metric-grid">
      {[["已识别组件", "components", "按安装路径与执行范围区分"], ["独立安装", "ownership_unowned", "包库与文件归属核对后确定"], ["未见关联监听", "without_listeners", "仅统计监听关联完整的组件"], ["需要补充证据", "needs_review", "旧实例、身份或版本缺口"]].map(([label, key, note]) => <div className="metric" key={key}><div><span>{label}</span></div><strong>{data ? data.counts[key] || 0 : "—"}</strong><small>{note}</small></div>)}
    </div>
    <details className="evidence-summary">
      <summary>采集范围与读取预算</summary>
      <p>核验 PHP、Node.js 和 Python 的实际运行代码，包括非监听进程。共享核心与启动器分别记录；嵌入式宿主、标准库或来源未核验时显示缺口。</p>
      <p>候选识别使用实际程序名称与核心库映射。静态改名程序、本轮未启动的解释器及未识别的嵌入宿主仍需补充核验。</p>
      <p>本轮读取 {((data?.runtime_collection?.bytes_read || 0) / 1048576).toFixed(1)} MiB · {data?.runtime_collection?.unique_objects || 0} 个唯一文件 · 新读取 {data?.runtime_collection?.read_objects ?? "—"} 个 · {data?.counts.listener_unknown || 0} 个组件的监听关联尚不完整。缓存复用保留原内容核验时间。</p>
      {!!data?.runtime_collection?.truncated_candidates && <p>另有 {data.runtime_collection.truncated_candidates} 个候选达到本轮保留上限，仍需补充核验。</p>}
    </details>
    {data?.scan_state === "error" && <ErrorBox message={data.scan_detail || "本轮漏洞扫描失败，已保留此前线索。"} />}
    <Panel>
      <div className="toolbar">
        <div className="search"><MagnifyingGlassIcon /><input aria-label="搜索运行组件、路径或版本" placeholder="搜索组件、安装路径或版本" value={q} maxLength={256} onChange={(e) => setQ(e.target.value)} /></div>
        <select aria-label="运行组件归属" value={ownership} onChange={(e) => { setOwnership(e.target.value); setPage(1); }}><option value="">全部归属</option><option value="unowned">独立安装</option><option value="package">包库登记</option><option value="unknown">归属待核验</option></select>
      </div>
      <div className="table-wrap" aria-busy={loading}>
        <table><thead><tr><th>组件 / 安装路径</th><th>版本依据</th><th>运行实例</th><th>归属 / 范围</th><th>漏洞核对</th><th /></tr></thead><tbody>
          {data?.items.map((item) => <tr key={item.id}>
            <td><strong>{item.component.toUpperCase()}</strong><small className="mono wrap-anywhere">{item.executable}</small></td>
            <td>{item.versions.length ? item.versions.map((v) => <div key={v.kind + v.version + v.state}><strong className="mono">{v.version}</strong><small>{versionLabel(v.state)}</small></div>) : <span className="muted">版本待核验</span>}</td>
            <td><strong>{item.instance_count} 个实例</strong><small>{listenerLabel(item.asset_count, item.listener_state)}</small><Pill level={item.state === "consistent" || item.state === "package_managed" ? "info" : "medium"}>{states[item.state] || "待核验"}</Pill></td>
            <td><strong>{owners[item.ownership] || "归属待核验"}</strong><small>{scopes[item.scope_class] || "范围待核验"}</small></td>
            <td><Pill level={item.query_state === "checked" || item.query_state === "distribution" ? "info" : "medium"}>{queryStates[item.query_state] || "待核验"}</Pill><small>{item.known_risks ? `${item.known_risks} 条保留的风险线索` : item.query_state === "checked" ? "当前匹配未列出需处理项" : "尚不能根据空结果判断安全"}</small></td>
            <td><button className="btn subtle" onClick={() => setSelected(item.id)}>证据<ArrowRightIcon size={15} /></button></td>
          </tr>)}
        </tbody></table>
      </div>
      {!data?.items.length && !loading && <Empty title="暂无匹配的运行组件" detail={data?.runtime_collection ? "本轮已识别的候选中没有匹配项；可调整筛选并检查采集提示。" : "当前采集结果尚未包含独立运行组件，等待新一轮采集。"} />}
      <Pager page={page} total={data?.total || 0} onPage={setPage} />
    </Panel>
    <Modal open={!!selected} onOpenChange={(open) => { if (!open) setSelected(""); }} title="运行组件证据" description="安装身份、实际版本与进程实例分别核对；有监听才关联网络资产。" drawer>
      {selected && <RuntimeDetail key={selected} id={selected} api={api} revision={revision} />}
    </Modal>
  </>;
}

export function RuntimeEvidence({ component: c, historical = false }: { component: RuntimeComponent; historical?: boolean }) {
  const builds = new Map((c.builds || []).map((b) => [b.id, b]));
  return <>
    {historical && <div className="evidence-summary"><Pill level="medium">历史证据</Pill><p>这是原发现保留的采集事实，不代表这些实例目前仍在运行。后续判断需另有当前证据。</p></div>}
    <dl className="detail-facts">
      <div><dt>归属</dt><dd>{owners[c.ownership] || "待核验"}</dd></div>
      <div><dt>文件视图</dt><dd>{scopes[c.scope_class] || "待核验"}</dd></div>
      <div><dt>安装主体</dt><dd>{c.persistent ? "可跨重启比较的主机安装" : "尚无可比较的持久主体"}</dd></div>
      <div><dt>监听关联</dt><dd>{listenerLabel(c.asset_ids?.length || 0, c.listener_state)}</dd></div>
      {c.component === "python" && <div><dt>标准库与扩展</dt><dd>{c.standard_library_state === "verified" ? "已核验" : "尚未完整核验"}</dd></div>}
    </dl>
    <p className="mono wrap-anywhere">{c.executable}</p>
    {!!c.gaps?.length && <div className="collection-warnings"><strong>需要核对</strong><ul>{c.gaps.map((code) => <li key={code}>{gaps[code] || `尚未完成核验（${code}）`}</li>)}</ul></div>}
    <h3 className="section-title">运行文件与版本</h3>
    {(c.builds || []).map((b) => <div className="receipt" key={b.id}>
      <strong>{c.component.toUpperCase()} {b.version || "版本未知"}</strong><p><Pill level={b.version_state === "corroborated" ? "info" : "medium"}>{versionLabel(b.version_state)}</Pill></p>
      <p>{b.reason || "本地版本证据不代替发行来源、补丁与配置条件核验。"}</p>
      <small className="wrap-anywhere">文件内容核验于 {time(b.checked_at)} · 方法 {b.method}</small>
      <details><summary>文件与元数据摘要</summary><p className="mono wrap-anywhere">SHA256：{b.sha256 || "未取得完整摘要"}</p><p className="mono wrap-anywhere">元数据证据：{b.metadata_digest || "未核验"}</p><p className="mono wrap-anywhere">文件身份：{b.file_identity || "未核验"}</p>
        {b.code_objects?.map((o) => <div className="receipt" key={o.role + o.path}><strong>{o.role === "core" ? "共享核心" : o.role === "launcher" ? "启动器" : "启动器与内置核心"}</strong><p className="mono wrap-anywhere">{o.path}</p><small>{o.host_bound ? "已核对主机文件身份" : "主机绑定待核验"}</small><p className="mono wrap-anywhere">SHA256：{o.sha256 || "未取得"}</p></div>)}
      </details>
    </div>)}
    {!!c.disk_builds?.length && <><h3 className="section-title">待重启核验的磁盘版本</h3>{c.disk_builds.map((b) => <div className="receipt" key={b.id}><strong>{c.component.toUpperCase()} {b.version || "版本未知"}</strong><p><Pill level="medium">磁盘观测，不代表旧进程已更新</Pill></p><p>{b.reason}</p><small>核验于 {time(b.checked_at)}</small><details><summary>磁盘文件摘要</summary><p className="mono wrap-anywhere">SHA256：{b.sha256 || "未取得"}</p></details></div>)}</>}
    {!!c.packages?.length && <><h3 className="section-title">包库登记</h3>{c.packages.map((p) => <div className="software-row" key={p.name + p.version + p.architecture}><strong>{p.name}</strong><span className="mono">{p.version}</span><small>{p.architecture || "架构待核验"}</small></div>)}</>}
    <h3 className="section-title">实际实例 · {c.instance_count}</h3>
    {(c.instances || []).map((p) => <div className="receipt" key={p.process_key + p.build_id}>
      <strong>PID {p.pid} · {p.unit || "非 systemd 单元"}</strong>
      <p>运行版本 {builds.get(p.build_id)?.version || "待核验"} · {p.code_state === "current" ? "运行文件未发现替换" : gaps[p.code_state] || "代码状态待核验"}</p>
      <small>映射：{p.mapping_state === "current" ? "身份已核对" : p.mapping_state === "stale" ? "仍有旧文件映射" : "未完整核验"}</small>
      {!!p.generation_evidence?.length && <details><summary>代码观测与进程启动顺序</summary>{p.generation_evidence.map((g) => <p key={g.evidence_id}>代码观测上界 {g.observed_upper_tick} ticks → 进程启动 {g.process_start_ticks} ticks · 时钟 {g.tick_hz} Hz</p>)}</details>}
    </div>)}
    <details className="evidence-summary"><summary>主体及采集证据标识</summary><p className="mono wrap-anywhere">主体：{c.subject_key || "未建立"}</p><p className="mono wrap-anywhere">证据：{c.evidence_id}</p></details>
  </>;
}

function RuntimeDetail({ id, api, revision }: { id: string; api: Props["api"]; revision: number }) {
  const { data, error } = useResource<{ component: RuntimeComponent; state: string; collected_at: string; query_state: string; query_detail: string; scan_completed_at: string; findings_total: number; findings_limit: number; assets: { id: string; protocol: string; address: string; port: number }[]; findings: { id: string; vulnerability: string; installed_version: string; status: string; severity: string; reason: string }[] }>(api, `/api/v1/runtimes/${encodeURIComponent(id)}`, revision, 2000);
  if (!data) return <ErrorBox message={error || "读取运行组件证据…"} />;
  const c = data.component;
  return <div className="drawer-body">
    <ErrorBox message={error} />
    <div className="detail-title"><Pill level="info">{c.component.toUpperCase()}</Pill><h2>{states[c.state] || "运行组件"}</h2><p>本轮采集 {time(data.collected_at)}</p></div>
    <RuntimeEvidence component={c} />
    <h3 className="section-title">漏洞核对</h3>
    <div className="evidence-summary"><strong>{queryStates[data.query_state] || "待核验"}</strong><p>{data.query_detail}</p><small>最近扫描完成 {time(data.scan_completed_at)}</small></div>
    {data.findings.map((f) => <div className="receipt" key={f.id}><strong>{f.vulnerability} · {f.installed_version}</strong><p><Pill level={f.status === "not_affected" ? "info" : f.severity}>{verdicts[f.status] || f.status}</Pill></p><p>{f.reason}</p><a className="link-btn" href={`#vulnerabilities?${new URLSearchParams({ runtime: c.id, id: f.id })}`}>查看漏洞依据与复测<ArrowRightIcon size={15} /></a></div>)}
    {data.findings_total > data.findings_limit && <p className="muted">显示前 {data.findings_limit} 条，共 {data.findings_total} 条。<a href={`#vulnerabilities?runtime=${encodeURIComponent(c.id)}`}>在漏洞页查看全部</a></p>}
    {!data.findings.length && <p className="muted">{data.query_state === "distribution" ? "请在漏洞中心按上面的包名核对发行版修复状态。" : data.query_state === "checked" ? "本轮未列出需处理的已识别问题，具体查询范围见上方。" : "适用性尚未核对完成，空列表不表示没有漏洞。"}</p>}
    <h3 className="section-title">关联监听</h3>
    {data.assets.map((a) => <div className="software-row" key={a.id}><strong>{a.protocol.toUpperCase()}</strong><span className="mono wrap-anywhere">{a.address}{a.port ? `:${a.port}` : ""}</span><a className="link-btn" href={`#assets?id=${encodeURIComponent(a.id)}`}>查看资产<ArrowRightIcon size={15} /></a></div>)}
    {!data.assets.length && <p className="muted">{listenerLabel(0, c.listener_state)}。该详情不提供端口处置操作。</p>}
  </div>;
}
