import { tr, labelsForUI } from "./language";
import { useEffect, useState } from "react";
import { ArrowClockwiseIcon, ArrowRightIcon, MagnifyingGlassIcon } from "@phosphor-icons/react";
import { useResource } from "./api";
import type { Props } from "./incidents";
import { Empty, ErrorBox, Modal, PageTitle, Pager, Panel, Pill, time } from "./components";
import type { Page } from "./types";
import { recordText } from "./record-text";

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
const owners: Record<string, string> = labelsForUI(() => ({ unowned: tr("独立安装", "Standalone install"), package: tr("包数据库登记", "Package database"), unknown: tr("归属待核验", "Ownership uncertain") }));
const states: Record<string, string> = labelsForUI(() => ({ consistent: tr("版本证据一致", "Version evidence agrees"), package_managed: tr("使用发行版判断", "Use distribution assessment"), stale: tr("旧实例待核验", "Old instance unverified"), conflict: tr("存在多个版本", "Multiple versions"), scope_unverified: tr("范围待核验", "Scope unverified"), unknown: tr("证据待补充", "More evidence needed") }));
const scopes: Record<string, string> = labelsForUI(() => ({ host: tr("主机安装", "Host installation"), isolated: tr("独立文件视图", "Separate filesystem view"), unknown: tr("文件视图待核验", "Filesystem view unverified") }));
const queryStates: Record<string, string> = labelsForUI(() => ({ checked: tr("已核对版本范围", "Version range checked"), checked_with_gaps: tr("目录已查，部分版本线待核验", "Catalogue checked, some branches unverified"), unchecked: tr("适用性待核验", "Applicability unverified"), stale: tr("当前版本待复扫", "Rescan current version"), not_scanned: tr("尚未核对", "Not checked"), distribution: tr("发行版回补匹配", "Distribution backport match") }));
const verdicts: Record<string, string> = labelsForUI(() => ({ affected: tr("受影响", "Affected"), suspected: tr("疑似受影响", "Possibly affected"), unknown: tr("待核验", "Pending verification"), not_affected: tr("不受影响", "Unaffected"), removed: tr("已移除", "Removed") }));
const gaps: Record<string, string> = labelsForUI(() => ({
  subject_identity_missing: tr("主机主体身份缺失", "Missing host identity"), scope_not_comparable: tr("运行范围尚不可比较", "Runtime scopes not comparable"), unbound_same_path_instance: tr("同一路径仍有身份未确认的实例", "Unverified instances at this path"),
  ownership_unverified: tr("包库或归属尚未核对", "Package database or ownership unchecked"), worker_ownership_incomplete: tr("多个实例的归属不完整", "Partial ownership across instances"), listener_association_incomplete: tr("监听关联未完整核验", "Listener links incomplete"),
  exe_replaced: tr("旧可执行文件仍在运行", "Old executable still running"), lib_replaced: tr("仍持有旧模块映射", "Old module still mapped"), concurrent_versions: tr("多个运行版本并存", "Multiple runtime versions"), boot_identity_unverified: tr("启动身份待核验", "Launch identity unknown"),
  runtime_mapping_stale: tr("进程仍有已替换的运行库映射", "Replaced library still mapped"), runtime_mapping_unverified: tr("进程运行映射未完整核验", "Runtime mappings incomplete"),
  metadata_missing: tr("缺少安装元数据", "Missing install metadata"), metadata_invalid: tr("安装元数据无法解析", "Unreadable install metadata"), metadata_conflict: tr("安装元数据互相冲突", "Conflicting install metadata"), metadata_version_conflict: tr("运行版本与元数据不一致", "Runtime differs from metadata"),
  metadata_unreadable_or_changed: tr("元数据读取受限或发生变化", "Metadata limited or changed"), runtime_byte_budget: tr("本轮读取预算已用完", "Read budget exhausted"), binary_count_budget: tr("本轮唯一文件数量达到上限", "Unique file limit"),
  binary_size_budget: tr("单个文件超出读取上限", "File too large"), binary_version_unverified: tr("没有唯一且可核验的运行版本标识", "No unique verifiable runtime version"), binary_version_conflict: tr("文件内版本标识冲突", "Conflicting version markers"),
  binary_not_elf: tr("没有可核验的 ELF 文件头", "ELF header unverified"), binary_read_incomplete: tr("文件读取未完成", "Incomplete file read"), root_unreadable: tr("进程根目录无法读取", "Process root unreadable"),
  scope_binding_unknown: tr("主机安装归属尚不明确", "Host ownership unclear"), scope_view_diverged: tr("进程视图与主机文件不同", "Process view differs from host"), mapped_php_not_supported: tr("PHP 模块候选尚未核验版本", "PHP module version unverified"),
  instance_budget: tr("实例详情达到保留上限", "Instance detail limit"), build_budget: tr("版本详情达到保留上限", "Version detail limit"), scope_budget: tr("范围详情达到保留上限", "Scope detail limit"), unknown: tr("运行状态待核验", "Runtime unverified"),
  clock_history_partial: tr("尚无代码观测早于进程启动的证据，不能据此确认已加载新版本", "No code observation predating process launch. New version unconfirmed."),
  code_unverifiable_since_start: tr("代码文件属性晚于进程启动，内存版本需要重启后核验", "Code attributes postdate launch. Verify in memory after restart."), code_generation_unverified: tr("代码与进程的时间关系未核验", "Code and launch ordering unverified"),
  code_generation_untrusted_fs: tr("当前文件系统的代码代际证据尚不支持确认修复", "Filesystem generation evidence insufficient to confirm a fix"), runtime_changed_during_read: tr("采集期间代码或映射改变，未混用两次观测", "Code or mappings changed. Observations kept separate."),
  runtime_core_ambiguous: tr("启动器与共享核心关系不唯一", "Ambiguous launcher and shared core"), multiple_runtime_cores: tr("存在多个运行核心", "Multiple runtime cores"), runtime_core_dependency_missing: tr("声明的核心依赖与实际映射未对应", "Declared dependency differs from mapping"),
  core_unreadable: tr("核心库不可读取", "Core library unreadable"), core_mapping_mismatch: tr("核心库文件身份与进程映射不符", "Core library differs from mapped identity"), runtime_maps_incomplete: tr("映射采集未完成，不能确定核心唯一性", "Mappings incomplete. Core uniqueness unknown."),
  version_symbol_absent: tr("当前构建没有可用的版本符号", "No usable version symbol"), version_symbol_imported: tr("启动器引用版本符号，尚未核验其定义", "Referenced version symbol definition unverified"), elf_sections_unavailable: tr("ELF 节表不可用或暂不支持", "ELF section table unavailable or unsupported"),
  elf_metadata_budget: tr("ELF 元数据读取达到预算", "ELF metadata budget reached"), elf_relocation_unsupported: tr("当前 ELF 重定位格式尚不支持", "Unsupported ELF relocation"), version_symbol_not_file_backed: tr("版本符号没有可验证的文件内容", "Version symbol lacks verifiable file content"),
  binary_read_or_version_invalid: tr("代码读取或版本解析未完成", "Incomplete code read or version parsing"), binary_changed_during_read: tr("代码文件在校验期间改变", "Code changed during verification"), development_version: tr("开发版或非正式版本，未按正式版匹配", "Development or unofficial build. Stable ranges not applied."),
  embedded_runtime_not_supported: tr("发现嵌入式运行核心，宿主与核心关系待核验", "Embedded runtime found. Host relationship uncertain."), install_layout_unknown: tr("安装布局尚不支持确定性佐证", "Unsupported installation layout"), metadata_prefix_symlink_or_unreadable: tr("元数据跨安装前缀或不可读取", "Metadata unreadable or spans prefixes"),
  mixed_code_object_ownership: tr("启动器与核心库的包归属不一致", "Launcher and core package owners differ"), package_content_origin_unverified: tr("仅有包路径登记，原包内容及发行来源尚未核验", "Only package path registered. Contents and origin unverified."),
  python_stdlib_unverified: tr("Python 标准库和扩展尚未完整核验，核心版本不能证明整体修复", "Python libraries and extensions incomplete. Core version alone cannot verify remediation."), node_external_libraries_unverified: tr("Node 外部链接库需单独核验", "Check Node external libraries separately"), node_core_dependencies_unverified: tr("Node 共享核心的外部依赖尚待核验", "Node shared core dependencies unverified"),
}));
function versionLabel(state: string) {
  return state === "corroborated" ? tr("本地二进制与元数据一致", "Binary agrees with metadata") : state === "package" ? tr("包库登记版本", "Registered package version") : state === "hint" ? tr("版本线索，尚未佐证", "Unconfirmed version clue") : tr("版本待核验", "Version unverified");
}
function listenerLabel(count: number, state: string) {
  if (state !== "complete") return count ? tr("{0} 个已关联，其余待核验", "{0} linked, others unverified", count) : tr("监听关联待核验", "Listener links unverified");
  return count ? tr("{0} 个关联监听", "{0} linked listeners", count) : tr("本轮未见关联监听", "No linked listener this round");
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
    <PageTitle title={tr("独立运行组件", "Running components")} subtitle={tr("从实际进程核对安装与版本，包括没有监听端口的后台程序。", "Check installations against running processes, including workers without listeners.")}>
      <button className="btn subtle" onClick={retry}><ArrowClockwiseIcon />{tr("刷新视图", "Refresh view")}</button>
    </PageTitle>
    <ErrorBox message={error} />
    <div className="asset-status">
      <span><Pill level={data?.collection_status?.source_runtime === "complete" ? "info" : "medium"}>{data?.collection_status?.source_runtime === "complete" ? tr("本轮支持范围已采集", "Supported scope collected") : tr("组件覆盖待核验", "Coverage unverified")}</Pill></span>
      <span className="muted">{tr("最近采集 ", "Last collected ")}{time(data?.collected_at)}</span>
    </div>
    <div className="metric-grid">
      {[[tr("已识别组件", "Identified components"), "components", tr("按安装路径与执行范围区分", "By installation path and execution scope")], [tr("独立安装", "Standalone install"), "ownership_unowned", tr("包库与文件归属核对后确定", "After package and ownership checks")], [tr("未见关联监听", "No linked listener"), "without_listeners", tr("仅统计监听关联完整的组件", "Only components with complete listener checks")], [tr("需要补充证据", "Evidence needed"), "needs_review", tr("旧实例、身份或版本缺口", "Stale instances or identity and version gaps")]].map(([label, key, note]) => <div className="metric" key={key}><div><span>{label}</span></div><strong>{data ? data.counts[key] || 0 : "—"}</strong><small>{note}</small></div>)}
    </div>
    <details className="evidence-summary">
      <summary>{tr("采集范围与读取预算", "Coverage and read budget")}</summary>
      <p>{tr("核验 PHP、Node.js 和 Python 的实际运行代码，包括非监听进程。共享核心与启动器分别记录；嵌入式宿主、标准库或来源未核验时显示缺口。", "Inspect running PHP, Node.js and Python, including background workers. Shared cores and launchers are separate. Gaps include embedded hosts, libraries and origins.")}</p>
      <p>{tr("候选识别使用实际程序名称与核心库映射。静态改名程序、本轮未启动的解释器及未识别的嵌入宿主仍需补充核验。", "Candidates use executable names and library mappings. Renamed static binaries, inactive interpreters and unknown embedded hosts require further checks.")}</p>
      <p>{tr("本轮读取 ", "Read ")}{((data?.runtime_collection?.bytes_read || 0) / 1048576).toFixed(1)} MiB · {tr("{0} 个唯一文件 · 新读取 ", "{0} unique files · New reads: ", data?.runtime_collection?.unique_objects || 0)}{data?.runtime_collection?.read_objects ?? "—"}{tr(" 个 · ", " · ")}{tr("{0} 个组件的监听关联尚不完整。缓存复用保留原内容核验时间。", "{0} components with incomplete listener links. Cached checks keep their original timestamp.", data?.counts.listener_unknown || 0)}</p>
      {!!data?.runtime_collection?.truncated_candidates && <p>{tr("另有 ", "Plus ")}{tr("{0} 个候选达到本轮保留上限，仍需补充核验。", "{0} candidates reached retention limit and still need verification.", data.runtime_collection.truncated_candidates)}</p>}
    </details>
    {data?.scan_state === "error" && <ErrorBox message={data.scan_detail || tr("本轮漏洞扫描失败，已保留此前线索。", "Scan failed. Earlier signals retained.")} />}
    <Panel>
      <div className="toolbar">
        <div className="search"><MagnifyingGlassIcon /><input aria-label={tr("搜索运行组件、路径或版本", "Search runtime, path or version")} placeholder={tr("搜索组件、安装路径或版本", "Search component, installation or version")} value={q} maxLength={256} onChange={(e) => setQ(e.target.value)} /></div>
        <select aria-label={tr("运行组件归属", "Ownership")} value={ownership} onChange={(e) => { setOwnership(e.target.value); setPage(1); }}><option value="">{tr("全部归属", "All owners")}</option><option value="unowned">{tr("独立安装", "Standalone install")}</option><option value="package">{tr("包库登记", "Package database")}</option><option value="unknown">{tr("归属待核验", "Ownership uncertain")}</option></select>
      </div>
      <div className="table-wrap" aria-busy={loading}>
        <table><thead><tr><th>{tr("组件 / 安装路径", "Component / installation")}</th><th>{tr("版本依据", "Version evidence")}</th><th>{tr("运行实例", "Running instances")}</th><th>{tr("归属 / 范围", "Ownership / scope")}</th><th>{tr("漏洞核对", "Vulnerability checks")}</th><th /></tr></thead><tbody>
          {data?.items.map((item) => <tr key={item.id}>
            <td><strong>{item.component.toUpperCase()}</strong><small className="mono wrap-anywhere">{item.executable}</small></td>
            <td>{item.versions.length ? item.versions.map((v) => <div key={v.kind + v.version + v.state}><strong className="mono">{v.version}</strong><small>{versionLabel(v.state)}</small></div>) : <span className="muted">{tr("版本待核验", "Version unverified")}</span>}</td>
            <td><strong>{tr("{0} 个实例", "{0} instances", item.instance_count)}</strong><small>{listenerLabel(item.asset_count, item.listener_state)}</small><Pill level={item.state === "consistent" || item.state === "package_managed" ? "info" : "medium"}>{states[item.state] || tr("待核验", "Pending verification")}</Pill></td>
            <td><strong>{owners[item.ownership] || tr("归属待核验", "Ownership uncertain")}</strong><small>{scopes[item.scope_class] || tr("范围待核验", "Scope unverified")}</small></td>
            <td><Pill level={item.query_state === "checked" || item.query_state === "distribution" ? "info" : "medium"}>{queryStates[item.query_state] || tr("待核验", "Pending verification")}</Pill><small>{item.known_risks ? tr("{0} 条保留的风险线索", "{0} retained risk signals", item.known_risks) : item.query_state === "checked" ? tr("当前匹配未列出需处理项", "No current matches requiring action") : tr("尚不能根据空结果判断安全", "Empty results cannot establish safety")}</small></td>
            <td><button className="btn subtle" onClick={() => setSelected(item.id)}>{tr("证据", "Evidence")}<ArrowRightIcon size={15} /></button></td>
          </tr>)}
        </tbody></table>
      </div>
      {!data?.items.length && !loading && <Empty title={tr("暂无匹配的运行组件", "No matching components")} detail={data?.runtime_collection ? tr("本轮已识别的候选中没有匹配项；可调整筛选并检查采集提示。", "No matches among recognised candidates. Adjust filters and check coverage.") : tr("当前采集结果尚未包含独立运行组件，等待新一轮采集。", "No standalone components in current inventory. Awaiting next collection.")} />}
      <Pager page={page} total={data?.total || 0} onPage={setPage} />
    </Panel>
    <Modal open={!!selected} onOpenChange={(open) => { if (!open) setSelected(""); }} title={tr("运行组件证据", "Runtime evidence")} description={tr("安装身份、实际版本与进程实例分别核对；有监听才关联网络资产。", "Installation identity, version and process instances checked separately. Only listeners link to network assets.")} drawer>
      {selected && <RuntimeDetail key={selected} id={selected} api={api} revision={revision} />}
    </Modal>
  </>;
}

export function RuntimeEvidence({ component: c, historical = false }: { component: RuntimeComponent; historical?: boolean }) {
  const builds = new Map((c.builds || []).map((b) => [b.id, b]));
  return <>
    {historical && <div className="evidence-summary"><Pill level="medium">{tr("历史证据", "Historical evidence")}</Pill><p>{tr("这是原发现保留的采集事实，不代表这些实例目前仍在运行。后续判断需另有当前证据。", "Captured with the original finding. Current execution requires fresh evidence.")}</p></div>}
    <dl className="detail-facts">
      <div><dt>{tr("归属", "Ownership")}</dt><dd>{owners[c.ownership] || tr("待核验", "Pending verification")}</dd></div>
      <div><dt>{tr("文件视图", "Filesystem view")}</dt><dd>{scopes[c.scope_class] || tr("待核验", "Pending verification")}</dd></div>
      <div><dt>{tr("安装主体", "Installation identity")}</dt><dd>{c.persistent ? tr("可跨重启比较的主机安装", "Host installation comparable across reboots") : tr("尚无可比较的持久主体", "No comparable persistent identity")}</dd></div>
      <div><dt>{tr("监听关联", "Listener links")}</dt><dd>{listenerLabel(c.asset_ids?.length || 0, c.listener_state)}</dd></div>
      {c.component === "python" && <div><dt>{tr("标准库与扩展", "Libraries and extensions")}</dt><dd>{c.standard_library_state === "verified" ? tr("已核验", "Verified") : tr("尚未完整核验", "Not fully verified")}</dd></div>}
    </dl>
    <p className="mono wrap-anywhere">{c.executable}</p>
    {!!c.gaps?.length && <div className="collection-warnings"><strong>{tr("需要核对", "Needs checking")}</strong><ul>{c.gaps.map((code) => <li key={code}>{gaps[code] || tr("尚未完成核验（{0}）", "Verification incomplete ({0})", code)}</li>)}</ul></div>}
    <h3 className="section-title">{tr("运行文件与版本", "Executable and version")}</h3>
    {(c.builds || []).map((b) => <div className="receipt" key={b.id}>
      <strong>{c.component.toUpperCase()} {b.version || tr("版本未知", "Unknown version")}</strong><p><Pill level={b.version_state === "corroborated" ? "info" : "medium"}>{versionLabel(b.version_state)}</Pill></p>
      <p>{recordText(b.reason) || tr("本地版本证据不代替发行来源、补丁与配置条件核验。", "Local version checks cannot establish distribution origin, patches or configuration.")}</p>
      <small className="wrap-anywhere">{tr("文件内容核验于 ", "Contents verified ")}{time(b.checked_at)}{tr(" · 方法 ", " · Method ")}{b.method}</small>
      <details><summary>{tr("文件与元数据摘要", "File and metadata digest")}</summary><p className="mono wrap-anywhere">SHA256{tr("：", ": ")}{b.sha256 || tr("未取得完整摘要", "Incomplete digest")}</p><p className="mono wrap-anywhere">{tr("元数据证据：", "Metadata: ")}{b.metadata_digest || tr("未核验", "Unverified")}</p><p className="mono wrap-anywhere">{tr("文件身份：", "File identity: ")}{b.file_identity || tr("未核验", "Unverified")}</p>
        {b.code_objects?.map((o) => <div className="receipt" key={o.role + o.path}><strong>{o.role === "core" ? tr("共享核心", "Shared core") : o.role === "launcher" ? tr("启动器", "Launcher") : tr("启动器与内置核心", "Launcher and built-in core")}</strong><p className="mono wrap-anywhere">{o.path}</p><small>{o.host_bound ? tr("已核对主机文件身份", "Host file identity verified") : tr("主机绑定待核验", "Host binding unverified")}</small><p className="mono wrap-anywhere">SHA256{tr("：", ": ")}{o.sha256 || tr("未取得", "Unavailable")}</p></div>)}
      </details>
    </div>)}
    {!!c.disk_builds?.length && <><h3 className="section-title">{tr("待重启核验的磁盘版本", "Disk version awaiting restart")}</h3>{c.disk_builds.map((b) => <div className="receipt" key={b.id}><strong>{c.component.toUpperCase()} {b.version || tr("版本未知", "Unknown version")}</strong><p><Pill level="medium">{tr("磁盘观测，不代表旧进程已更新", "Disk observation only. Older processes may differ.")}</Pill></p><p>{recordText(b.reason)}</p><small>{tr("核验于 ", "Verified ")}{time(b.checked_at)}</small><details><summary>{tr("磁盘文件摘要", "Disk file digest")}</summary><p className="mono wrap-anywhere">SHA256{tr("：", ": ")}{b.sha256 || tr("未取得", "Unavailable")}</p></details></div>)}</>}
    {!!c.packages?.length && <><h3 className="section-title">{tr("包库登记", "Package database")}</h3>{c.packages.map((p) => <div className="software-row" key={p.name + p.version + p.architecture}><strong>{p.name}</strong><span className="mono">{p.version}</span><small>{p.architecture || tr("架构待核验", "Architecture unknown")}</small></div>)}</>}
    <h3 className="section-title">{tr("实际实例 · ", "Instances · ")}{c.instance_count}</h3>
    {(c.instances || []).map((p) => <div className="receipt" key={p.process_key + p.build_id}>
      <strong>PID {p.pid} · {p.unit || tr("非 systemd 单元", "Outside systemd")}</strong>
      <p>{tr("运行版本 ", "Runtime version ")}{builds.get(p.build_id)?.version || tr("待核验", "Pending verification")} · {p.code_state === "current" ? tr("运行文件未发现替换", "Executable replacement not observed") : gaps[p.code_state] || tr("代码状态待核验", "Code state unverified")}</p>
      <small>{tr("映射：", "Mappings: ")}{p.mapping_state === "current" ? tr("身份已核对", "Identity verified") : p.mapping_state === "stale" ? tr("仍有旧文件映射", "Old file still mapped") : tr("未完整核验", "Partially verified")}</small>
      {!!p.generation_evidence?.length && <details><summary>{tr("代码观测与进程启动顺序", "Code observation and process start")}</summary>{p.generation_evidence.map((g) => <p key={g.evidence_id}>{tr("代码观测上界 ", "Latest possible observation ")}{g.observed_upper_tick}{tr(" ticks → 进程启动 ", " ticks → Process start ")}{g.process_start_ticks}{tr(" ticks · 时钟 ", " ticks · Clock ")}{g.tick_hz} Hz</p>)}</details>}
    </div>)}
    <details className="evidence-summary"><summary>{tr("主体及采集证据标识", "Identity and evidence IDs")}</summary><p className="mono wrap-anywhere">{tr("主体：", "Identity: ")}{c.subject_key || tr("未建立", "Not established")}</p><p className="mono wrap-anywhere">{tr("证据：", "Evidence: ")}{c.evidence_id}</p></details>
  </>;
}

function RuntimeDetail({ id, api, revision }: { id: string; api: Props["api"]; revision: number }) {
  const { data, error } = useResource<{ component: RuntimeComponent; state: string; collected_at: string; query_state: string; query_detail: string; scan_completed_at: string; findings_total: number; findings_limit: number; assets: { id: string; protocol: string; address: string; port: number }[]; findings: { id: string; vulnerability: string; installed_version: string; status: string; severity: string; reason: string }[] }>(api, `/api/v1/runtimes/${encodeURIComponent(id)}`, revision, 2000);
  if (!data) return <ErrorBox message={error || tr("读取运行组件证据…", "Loading runtime evidence…")} />;
  const c = data.component;
  return <div className="drawer-body">
    <ErrorBox message={error} />
    <div className="detail-title"><Pill level="info">{c.component.toUpperCase()}</Pill><h2>{states[c.state] || tr("运行组件", "Running components")}</h2><p>{tr("本轮采集 ", "Current collection ")}{time(data.collected_at)}</p></div>
    <RuntimeEvidence component={c} />
    <h3 className="section-title">{tr("漏洞核对", "Vulnerability checks")}</h3>
    <div className="evidence-summary"><strong>{queryStates[data.query_state] || tr("待核验", "Pending verification")}</strong><p>{recordText(data.query_detail)}</p><small>{tr("最近扫描完成 ", "Last scan completed ")}{time(data.scan_completed_at)}</small></div>
    {data.findings.map((f) => <div className="receipt" key={f.id}><strong>{f.vulnerability} · {f.installed_version}</strong><p><Pill level={f.status === "not_affected" ? "info" : f.severity}>{verdicts[f.status] || f.status}</Pill></p><p>{recordText(f.reason)}</p><a className="link-btn" href={`#vulnerabilities?${new URLSearchParams({ runtime: c.id, id: f.id })}`}>{tr("查看漏洞依据与复测", "View evidence and retest")}<ArrowRightIcon size={15} /></a></div>)}
    {data.findings_total > data.findings_limit && <p className="muted">{tr("显示前 ", "Showing first ")}{data.findings_limit}{tr(" 条，共 ", " of ")}{tr("{0} 条。", "{0} records.", data.findings_total)}<a href={`#vulnerabilities?runtime=${encodeURIComponent(c.id)}`}>{tr("在漏洞页查看全部", "All vulnerabilities")}</a></p>}
    {!data.findings.length && <p className="muted">{data.query_state === "distribution" ? tr("请在漏洞中心按上面的包名核对发行版修复状态。", "Check distribution fix status by package name in Vulnerabilities.") : data.query_state === "checked" ? tr("本轮未列出需处理的已识别问题，具体查询范围见上方。", "No identified issue listed for action. See query scope above.") : tr("适用性尚未核对完成，空列表不表示没有漏洞。", "Applicability incomplete. Empty results cannot exclude vulnerabilities.")}</p>}
    <h3 className="section-title">{tr("关联监听", "Linked listeners")}</h3>
    {data.assets.map((a) => <div className="software-row" key={a.id}><strong>{a.protocol.toUpperCase()}</strong><span className="mono wrap-anywhere">{a.address}{a.port ? `:${a.port}` : ""}</span><a className="link-btn" href={`#assets?id=${encodeURIComponent(a.id)}`}>{tr("查看资产", "View assets")}<ArrowRightIcon size={15} /></a></div>)}
    {!data.assets.length && <p className="muted">{listenerLabel(0, c.listener_state)}{tr("。该详情不提供端口处置操作。", ". Port actions unavailable here.")}</p>}
  </div>;
}
