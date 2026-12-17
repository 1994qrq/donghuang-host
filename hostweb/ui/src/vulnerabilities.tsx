import { hasScanEvidence, ScanEvidenceNotice } from "./scan-evidence-notice";
import { Fragment, useEffect, useState } from "react";
import "./vulnerabilities.css";
import { CapacityDetails, capacityWarning, type SnapshotCapacity } from "./snapshot-capacity";
import {
  ArrowClockwiseIcon,
  BugIcon,
  SparkleIcon,
  ShieldWarningIcon,
  MagnifyingGlassIcon,
  GearSixIcon,
  DownloadSimpleIcon,
  UploadSimpleIcon,
  CopyIcon,
  ArrowUpRightIcon,
  CheckCircleIcon,
  WarningCircleIcon,
  CircleNotchIcon,
  CaretDownIcon,
} from "@phosphor-icons/react";
import { useResource } from "./api";
import { AnalyzeButton } from "./chat";
import { RuntimeEvidence } from "./runtimes";
import type { RuntimeComponent } from "./runtimes";
import { VulnerabilityWork } from "./vulnerability-work";
import type { WorkReview } from "./vulnerability-work";
import type { Props } from "./incidents";
import {
  Empty,
  ErrorBox,
  Modal,
  PageTitle,
  Pager,
  Panel,
  Pill,
  time,
} from "./components";

type Source = {
  id: string;
  url: string;
  state: string;
  detail?: string;
  retrieved_at: string;
  checked_at: string;
  published_at?: string;
  sha256: string;
  imported: boolean;
  records: number;
};
type Ref = {
  url: string;
  title?: string;
  published_at?: string;
  updated_at?: string;
  retrieved_at: string;
  sha256: string;
  excerpt: string;
};
type Finding = {
  id: string;
  vulnerability: string;
  aliases: string[];
  component: string;
  source_package?: string;
  direct_asset_ids?: string[];
  indirect_asset_ids?: string[];
  binary_packages?: {
    id: string;
    name: string;
    installed_version: string;
    fixed_version?: string;
    status: string;
    reason: string;
    runtime_disposition?: string;
  }[];
  next_action?: string;
  ecosystem: string;
  installed_version: string;
  fixed_version?: string;
  status: string;
  severity: string;
  priority: number;
  summary: string;
  reason: string;
  reason_code?: string;
  source_verification?: string;
  path: string;
  asset_ids: string[];
  runtime_component_ids?: string[];
  runtime_subject_key?: string;
  runtime_members?: { id: string; subject_key?: string; component_ids: string[]; version: string; status: string; reason: string }[];
  unassessed_runtime_ids?: string[];
  legacy_runtime?: { status: string; reason: string; recorded_at: string };
  evidence_ids: string[];
  references: Ref[];
  conditions: { description: string; status: string; evidence_ids: string[] }[];
  remediation: string;
  command?: string;
  mitigation?: string;
  detection_candidate?: string;
  kev: boolean;
  epss?: number;
  runtime_stale: boolean;
  first_seen: string;
  last_seen: string;
  previous_status?: string;
  model?: string;
  record_kind?: string;
  subject_kind?: string;
  app_installation_id?: string;
  app_environment_ids?: string[];
  app_location_candidates?: { installation_id: string; environment_ids: string[]; path: string; version: string }[];
  app_installation_path?: string;
  disk_assessment?: string;
  runtime_assessment?: string;
  app_origin?: string;
  runtime_disposition?: string;
  last_confirmed_status?: string;
  last_confirmed_at?: string;
  needs_revalidation?: boolean;
  pending_kernel_version?:string;
  kernel_restart_ready?:boolean;
  last_removal?: {proof_id:string; collected_at:string; scope:string; exclusions:string[]; previous_evidence_ids?:string[]};
};
type Options = {
  enabled: boolean;
  online: boolean;
  recent_ai: boolean;
  feed_doh_fallback: boolean;
  interval_minutes: number;
};
type EvidenceRead = { source: "sqlite" | "legacy"; reason?: string };
type CoverageRecord = { component: string; version?: string; state: string; detail: string; records: number };

function EvidenceReadNotice({ value }: { value?: EvidenceRead }) {
  if (!value || value.source !== "legacy" || value.reason === "individual_record") return null;
  const reasons: Record<string, string> = {
    expired: "漏洞证据视图已过期",
    inputs_changed: "资产或扫描证据已更新",
    snapshot_changed: "漏洞证据快照已更新",
    busy: "漏洞证据正在整理",
    read_budget: "证据查询超出读取预算",
    work_review_unavailable: "人工归档记录暂不可核对",
  };
  return <p className="help" role="status">{reasons[value.reason || ""] || "漏洞证据视图暂不可用"}，当前显示原扫描结果。</p>;
}

type Response = {
  evidence_version?: string;
  general_unchecked?: number;
  source_counts?: {available:number; total:number};
  evidence_read?: EvidenceRead;
  work_reviews?: Record<string, WorkReview>;
  work_review_storage_error?: string;
  kernel_assessment_counts?:Record<string,number>;
  collection_status?: Record<string,string>;
  record_counts?: {cves:number; security_advisories:number; other_advisories:number; risk_objects:number; unchecked_components?:number; unassessed_component_advisory_pairs?:number};
  kernel?: {release?:string; architecture?:string; state:string; detail:string; default_release?:string; default_state:string; boot_state:string; boot_detail:string; livepatch:string; boot_audit?:{state:string; detail:string; exclusions:string[]}; images?:{release:string; boot_entry:boolean; package?:{name:string;version:string}}[]};
  coverage_counts?: Record<string, number>;
  general_coverage_counts?: Record<string,number>;
  target_coverage_counts?: Record<string,number>;
  target_review_counts?: Record<string,number>;
  snapshot_capacity?: SnapshotCapacity;
  items: Finding[];
  total: number;
  page: number;
  limit: number;
  counts: Record<string, number>;
  reason_counts: Record<string, number>;
  state: string;
  detail: string;
  completed_at: string;
  inventory_time: string;
  sources?: Source[];
  warnings?: string[];
  coverage?: CoverageRecord[];
  packages: number;
  dependencies: number;
  ai_state: string;
  ai_calls: number;
  ai_pending: number;
  ai_pending_batches: number;
  ai_estimated_minutes: number;
  revision: number;
  options: Options;
  running: boolean;
  scan_attempt?: {
    trigger: string;
    started_at: string;
    phase: string;
    phase_since: string;
    last_progress: string;
    finished_at: string;
    reason: string;
    consecutive_interruptions: number;
    retry_at: string;
  };
  retests?: Retest[];
};
type Retest = {
  original?: { outcome: string; detail: string; finished?: string };
  members?: {
    key: string;
    component: string;
    outcome: Retest["outcome"];
    detail: string;
  }[];
  proof_ids?: string[];
  finding_id: string;
  vulnerability: string;
  component: string;
  installed_before: string;
  requested: string;
  outcome: "pending" | "fixed" | "restart" | "still" | "unsure" | "failed";
  detail: string;
  finished?: string;
};
type CoverageReceipt = {
  id: string;
  component: string;
  version?: string;
  path?: string;
  state: string;
  detail: string;
  collected_at?: string;
  source_hashes?: string[];
  kind?:string;
  reason_code?:string;
  architecture?:string;
  unassessed_cves?:number;
  unassessed_security_advisories?:number;
  unassessed_severity_counts?:Record<string,number>;
  absorbed_ids_digest?:string;
  runtime_proof_id?: string;
  process_observed_start?: string;
  process_observed_end?: string;
};
const reviewGuides: Record<string,[string,string]> = {
  no_published_fix_record: ["缺少公开修复记录", "先查发行版安全公告和回补记录。尚无修复记录时，保留待核验状态，不能据此认定安全。"],
  application_assessment: ["应用安装与加载", "核对安装目录、依赖锁定版本和服务实际加载路径。更新后复扫，确认旧实例已退出。"],
  package_assessment: ["系统包与运行状态", "对照已安装的发行版包、实际运行进程和下方缺失的依据。只更新了磁盘文件时仍需核对运行状态。"],
  package_provenance_unknown: ["软件包来源不明", "核对安装来源、发行版、签名记录和架构。自建包请另查供应方的修复说明。"],
  repository_membership_unknown: ["仓库归属待核实", "核对仓库元数据里是否有该包的精确版本、构建和架构，随后复扫。"],
  repository_identity_conflict: ["仓库身份不一致", "请核对仓库来源和包摘要冲突，确认采用的构建后复扫。"],
  module_unverified: ["模块版本未确认", "先确认软件包所属模块流，再对照相应模块的发行版公告。"],
  version_unverified: ["版本依据不完整", "核对完整包版本、构建号和发行版回补记录。"],
  runtime_unverified: ["运行证据不足", "核对正在运行的实例和旧文件映射。确认业务变更窗口后按需重启相关服务，再复扫。"],
  kernel_unverified: ["内核身份待核实", "对照当前运行内核、已安装包和默认启动项。安装新内核后还需确认实际启动版本。"],
  installation_unverified: ["安装位置或版本缺失", "先重新清点资产，检查安装目录、包库和依赖采集情况。"],
  source_unverified: ["缺少匹配的公告证据", "打开本轮情报来源，检查对应公告与版本是否一致，恢复数据后复扫。"],
  feed_unavailable: ["公告源不可用", "核对本轮情报来源的更新时间和错误，恢复后再复扫。"],
  component_gap: ["组件适用性未确认", "对照具体公告、组件来源和安装条件，优先核对正在对外提供服务的组件。"],
  other: ["其他待核实依据", "请先看下方记录中的具体缺口，补齐证据后复扫。"],
};
function TargetCoverage({
  api,
  version,
  revision,
  counts,
  reasons,
}: {
  api: Props["api"];
  version?: string;
  revision: number;
  counts: Record<string, number>;
  reasons?: Record<string,number>;
}) {
  const [open, setOpen] = useState(false);
  return (
    <details className="target-coverage" onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>
        目标覆盖 · {counts.total} 项 · {counts.unchecked || 0} 项待核验
      </summary>
      <p className="help">按具体组件和运行对象的核验记录统计。同一资产可以对应多项记录，待核验数量不等于漏洞数量。</p>
      {open && (
        <CoverageRows
          key={version}
          api={api}
          version={version}
          revision={revision}
          initialState={counts.unchecked ? "unchecked" : ""}
          reasons={reasons || {}}
          counts={counts}
        />
      )}
    </details>
  );
}
function CoverageRows({
  api,
  version,
  revision,
  initialState,
  reasons,
  counts,
}: {
  api: Props["api"];
  version?: string;
  revision: number;
  initialState: string;
  reasons: Record<string,number>;
  counts: Record<string,number>;
}) {
  const [page, setPage] = useState(1);
  const [state, setState] = useState(initialState);
  const [reason,setReason] = useState("");
  const groups = Object.entries(reasons).filter(([,n])=>n>0).sort((a,b)=>b[1]-a[1]);
  const guide = reviewGuides[reason] || reviewGuides.other;
  const expected = reason ? reasons[reason] : counts[state || "total"];
  const { data, error } = useResource<{
    items: CoverageReceipt[];
    total: number;
  }>(
    api,
    `/api/v1/vulnerabilities/coverage?page=${page}&limit=20&state=${state}&version=${encodeURIComponent(version || "")}${reason ? `&reason=${encodeURIComponent(reason)}` : ""}`,
    revision,
  );
  return (
    <div className="coverage-review">
      <div className="coverage-filters">
      <label>
        覆盖状态{" "}
        <select
          value={state}
          onChange={(e) => {
            setState(e.target.value);
            setReason("");
            setPage(1);
          }}
        >
          <option value="">全部 · {counts.total}</option>
          <option value="unchecked">待核验 · {counts.unchecked || 0}</option>
          <option value="checked">本轮已核对 · {counts.checked || 0}</option>
          {!!counts.checked_with_gaps && <option value="checked_with_gaps">有缺口 · {counts.checked_with_gaps}</option>}
          {!!counts.partial && <option value="partial">部分完成 · {counts.partial}</option>}
        </select>
      </label>
      {state === "unchecked" && groups.length > 0 && <label>核验方向
        <select value={reason} onChange={e=>{setReason(e.target.value);setPage(1)}}>
          <option value="">全部方向 · {counts.unchecked}</option>
          {groups.map(([key,n])=><option key={key} value={key}>{reviewGuides[key]?.[0] || "其他待核实依据"} · {n}</option>)}
        </select>
      </label>}
      </div>
      {reason && <p className="coverage-help" role="status"><strong>建议先做</strong> {guide[1]}</p>}
      <ErrorBox message={error} />
      {data && expected != null && data.total !== expected && <p role="status">统计和当前列表的数量不一致，请刷新后重新核对。</p>}
      {data && !error ? (
        <>
          <ul>
            {data.items.map((c) => (
              <li key={c.id}>
                <strong>
                  {c.component} {c.version} ·{" "}
                  {c.state === "checked" ? "已核对" : c.state === "checked_with_gaps" ? "有缺口" : c.state === "partial" ? "部分完成" : "待核验"}
                </strong>
                <p>{c.detail}</p>
                {c.state === "unchecked" && !reason && c.reason_code && reviewGuides[c.reason_code] && <p className="help">{reviewGuides[c.reason_code][1]}</p>}
                {c.runtime_proof_id && <p className="help">运行证明包含全体进程观测、旧映射检查和同一批包库身份。观测窗口 {time(c.process_observed_start)} 至 {time(c.process_observed_end)}；不包含两次枚举之间未观测到的短命进程。</p>}
                {c.kind==="component_gap" && !!(c.unassessed_cves || c.unassessed_security_advisories) && <small>仍有 {c.unassessed_cves||0} 个 CVE 和 {c.unassessed_security_advisories||0} 份安全公告待判定，其中严重 {c.unassessed_severity_counts?.critical||0} 项、高危 {c.unassessed_severity_counts?.high||0} 项。级别来自公告，本机适用性尚未确认。{c.architecture&&` 架构 ${c.architecture}`}</small>}
                <small>
                  {paths[c.path || ""] || c.path} · 采集 {time(c.collected_at)}
                </small>
              </li>
            ))}
          </ul>
          {data.total === 0 && (
            <p>当前筛选没有覆盖记录，不代表未采集的目标没有风险。</p>
          )}
          <div className="toolbar">
            <button
              className="btn subtle"
              disabled={page <= 1}
              onClick={() => setPage((x) => x - 1)}
            >
              上一页
            </button>
            <span>
              第 {page} 页 · 共 {data.total} 项
            </span>
            <button
              className="btn subtle"
              disabled={page * 20 >= data.total}
              onClick={() => setPage((x) => x + 1)}
            >
              下一页
            </button>
          </div>
        </>
      ) : error ? null : (
        <p>正在读取目标覆盖…</p>
      )}
    </div>
  );
}
const retestTone: Record<Retest["outcome"], string> = {
  pending: "pending",
  fixed: "ok",
  restart: "warn",
  still: "warn",
  unsure: "muted",
  failed: "muted",
};
const retestWord: Record<Retest["outcome"], string> = {
  pending: "正在复测",
  fixed: "已确认修复",
  restart: "还需要重启服务",
  still: "还没修好",
  unsure: "暂时无法确认",
  failed: "复测没有完成",
};

// What the last retest of a vulnerability found, in the host's own words.
function RetestNote({ r, title }: { r: Retest; title?: boolean }) {
  const Icon =
    r.outcome === "fixed"
      ? CheckCircleIcon
      : r.outcome === "pending"
        ? CircleNotchIcon
        : WarningCircleIcon;
  return (
    <div className={`retest-note ${retestTone[r.outcome]}`} role="status">
      <Icon size={20} weight={r.outcome === "fixed" ? "fill" : "regular"} />
      <div>
        <strong>
          {retestWord[r.outcome]}
          {title && (
            <span>
              {r.vulnerability} · {r.component}
            </span>
          )}
        </strong>
        <p>{r.detail}</p>
        {!!r.members?.length && (
          <details>
            <summary>逐成员复测结果</summary>
            <ul>
              {r.members.map((m) => (
                <li key={m.key}>
                  <strong>
                    {m.component} · {retestWord[m.outcome] || m.outcome}
                  </strong>
                  <p>{m.detail}</p>
                </li>
              ))}
            </ul>
          </details>
        )}
        {r.original && (
          <details>
            <summary>保留的历史原始结论</summary>
            <p>
              {r.original.outcome} · {time(r.original.finished)}
            </p>
            <p>{r.original.detail}</p>
          </details>
        )}
        {!!r.proof_ids?.length && (
          <small>
            已保存 {r.proof_ids.length} 项目标覆盖证明；业务可用性另行核验。
          </small>
        )}
        <small>
          {r.outcome === "pending"
            ? `${time(r.requested)} 提交`
            : `${time(r.finished)} 复测`}
        </small>
      </div>
    </div>
  );
}
const statuses: Record<string, string> = {
  affected: "版本受影响",
  suspected: "疑似受影响",
  unknown: "需要核验",
  not_affected: "版本不受影响",
  removed: "已移除 · 非修复",
};
const reasons: Record<string, string> = {
  distro_pending: "发行版待修复",
  distro_unfixed: "暂无修复计划 / 支持结束",
  distro_triage: "发行版待确认",
  condition_unverified: "运行或版本条件待核验",
  version_missing: "版本信息不足",
  ai_pending: "等待 AI 分析",
  range_unverified: "上游范围待核验",
  runtime_stale: "旧进程等待重启",
  runtime_unverified: "运行文件未能核验",
  feed_unavailable: "情报来源不可用",
  evidence_missing: "原问题本轮未核对",
  coverage_incomplete: "目标覆盖或修复证明不足",
  upstream_match: "上游范围命中 · 待发行版确认",
  vendor_fix_available: "发行版已有修复",
  vendor_fix_installed: "磁盘已达修复版本",
  fix_branch_ambiguous: "修复分支待核验",
  module_unverified: "模块流待核验",
  package_provenance_unknown: "包来源线索不足",
  repository_membership_unknown: "官方构建身份待核验",
  version_unverified: "EVR 版本待核验",
  duplicate_installed_versions: "并存版本待核验",
  repository_identity_conflict: "官方构建来源冲突",
  kernel_branch_uncovered: "内核版本分支未覆盖",
  kernel_fix_unverified: "内核修复文件未核验",
  kernel_fix_identity_conflict: "内核修复构建冲突",
  kernel_removed: "本地移除已核验",
  kernel_boot_residual: "旧内核启动残留",
  kernel_removal_unverified: "旧内核移除待核验",
};
const states: Record<string, string> = {
  ready: "扫描已更新",
  running: "扫描进行中",
  partial: "部分覆盖待核验",
  error: "扫描失败",
  stale: "结果待刷新",
  disabled: "扫描已关闭",
  not_scanned: "等待首次扫描",
  interrupted: "扫描被中断",
  imported: "离线导入",
  missing: "未导入",
};
const paths: Record<string, string> = {
  ubuntu: "Ubuntu 安全公告",
  debian: "Debian 跟踪器",
  osv: "OSV 精确依赖",
  recent_ai: "新公告 · AI 分析",
  upstream_runtime: "运行组件 · 历史上游范围",
  alinux: "Alinux 官方安全公告",
  alinux_kernel: "Alinux 当前运行内核",
};
const runtimeDispositions:Record<string,string>={running:"当前运行",default_boot:"默认启动 · 当前未运行",dormant:"当前未运行",unverified:"运行状态待核验",mixed:"包含多个运行状态",removed:"本地已移除",boot_residual:"启动文件仍有残留"};
function safeURL(raw: string) {
  try {
    const u = new URL(raw);
    return u.protocol === "https:" && !u.username && !u.password
      ? u.href
      : undefined;
  } catch {
    return undefined;
  }
}

export function VulnerabilitiesPage({ api, revision, refresh }: Props) {
  const routeParams = () => new URLSearchParams(location.hash.split("?")[1] || "");
  const routeStatus = (params: URLSearchParams) => {
    const requested = params.get("status") || "";
    return Object.hasOwn(statuses, requested) ? requested : params.has("runtime") || params.get("kev") === "true" ? "" : "pending";
  };
  const [q, setQ] = useState(() => routeParams().get("q") || "");
  const [query, setQuery] = useState(() => routeParams().get("q") || "");
  const [runtimeID, setRuntimeID] = useState(() => routeParams().get("runtime") || "");
  const [status, setStatus] = useState(() => routeStatus(routeParams()));
  const [kevOnly, setKevOnly] = useState(() => routeParams().get("kev") === "true");
  const [reason, setReason] = useState("");
  const [path, setPath] = useState("");
  const [severity, setSeverity] = useState("");
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState(() => routeParams().get("id") || "");
  // Every row carried six or seven stacked lines, so a page of the list was a
  // wall of near-identical text. One line per finding, the rest on demand.
  const [opened, setOpened] = useState<Set<string>>(new Set());
  const toggleRow = (id: string) =>
    setOpened((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  const [settings, setSettings] = useState(false);
  const [showEvidence, setShowEvidence] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const filterKnown = (next: string, only: boolean) => {
    setStatus(next);
    setKevOnly(only);
    setReason("");
    setSeverity("");
    setPath("");
    setPage(1);
    setQ("");
    setQuery("");
    const params = new URLSearchParams();
    if (runtimeID) params.set("runtime", runtimeID);
    if (only) params.set("kev", "true");
    if (next) params.set("status", next);
    history.replaceState(null, "", `#vulnerabilities${params.size ? "?"+params.toString() : ""}`);
  };
  useEffect(() => {
    const change = () => { const p = routeParams(); setQ(p.get("q") || ""); setQuery(p.get("q") || ""); setRuntimeID(p.get("runtime") || ""); setSelected(p.get("id") || ""); setStatus(routeStatus(p)); setKevOnly(p.get("kev") === "true"); setSeverity(""); setPath(""); setReason(""); setPage(1); };
    addEventListener("hashchange", change);
    return () => removeEventListener("hashchange", change);
  }, []);
  useEffect(() => {
    const t = setTimeout(() => {
      setQuery(q);
      setPage(1);
    }, 250);
    return () => clearTimeout(t);
  }, [q]);
  const result = useResource<Response>(
    api,
    `/api/v1/vulnerabilities?${new URLSearchParams({ view:"list", q: query, kev:String(kevOnly), status: ["pending", "archived", "version_excluded_runtime_pending"].includes(status) ? "" : status, work: ["pending", "archived", "version_excluded_runtime_pending"].includes(status) ? status : "", reason, path, severity, runtime_id: runtimeID, page: String(page) })}`,
    revision,
  );
  const list = result.data;
  const version = list?.evidence_version;
  const metadata = useResource<Pick<Response,"evidence_version"|"kernel"|"coverage"|"sources"|"warnings">>(api, showEvidence && version ? `/api/v1/vulnerabilities/metadata?version=${encodeURIComponent(version)}` : "", 0);
  const matched = showEvidence && !metadata.error && metadata.data && version && metadata.data.evidence_version === version ? metadata.data : undefined;
  const data = list && matched ? {...list, ...matched} : list;
  const coverageGroups = data?.coverage?.reduce((groups, item) => {
    const key = `${item.component}\u0000${item.state}\u0000${item.detail}`;
    const existing = groups.get(key);
    if (existing) existing.items.push(item);
    else groups.set(key, { ...item, items: [item] });
    return groups;
  }, new Map<string, CoverageRecord & { items: CoverageRecord[] }>()) ?? new Map<string, CoverageRecord & { items: CoverageRecord[] }>();
  async function scan() {
    if (!data) return;
    setBusy(true);
    setError("");
    try {
      await api("/api/v1/vulnerabilities/scan", {
        method: "POST",
        headers: { "If-Match": String(data.revision) },
        body: "{}",
      });
      setNotice("重新采集和漏洞扫描已排队，结果会实时更新。");
      refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function exportReport() {
    setError("");
    try {
      const report = await api("/api/v1/vulnerabilities/export");
      const blob = new Blob([JSON.stringify(report, null, 2)], {
        type: "application/json",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "donghuang-vulnerabilities.json";
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) {
      setError((e as Error).message);
    }
  }
  return (
    <>
      <PageTitle
        title="漏洞与修复"
        subtitle="把装在这台服务器上的软件和公开的安全公告对照，先修真正有影响的。"
      >
        <div className="button-row">
          <button className="btn subtle" onClick={() => setSettings(true)}>
            <GearSixIcon />
            扫描设置
          </button>
          <button
            className="btn primary"
            disabled={!data || busy || data.running || !data.options.enabled}
            onClick={scan}
          >
            <ArrowClockwiseIcon />
            {data?.running ? "正在扫描…" : "重新扫描"}
          </button>
        </div>
      </PageTitle>
      <ErrorBox message={result.error || error} />
      <ErrorBox message={data?.work_review_storage_error || ""} />
      <EvidenceReadNotice value={data?.evidence_read} />
      <ScanEvidenceNotice state={data?.state} completed={data?.completed_at} />
      {notice && (
        <p className="help" role="status">
          {notice}
        </p>
      )}
      <div className="metric-grid">
        <button
          className="metric vuln-metric"
          onClick={() => {
            setStatus("affected");
            setReason("");
            setPage(1);
          }}
        >
          <div>
            <span>需要修复</span>
            <BugIcon />
          </div>
          <strong>{hasScanEvidence(data?.completed_at) ? data?.counts.affected ?? "—" : "—"}</strong>
          <small>版本判定受影响，仍需核实运行环境</small>
        </button>
        <button
          className="metric vuln-metric"
          onClick={() => {
            setStatus("suspected");
            setReason("");
            setPage(1);
          }}
        >
          <div>
            <span>可能受影响</span>
            <ShieldWarningIcon />
          </div>
          <strong>{hasScanEvidence(data?.completed_at) ? data?.counts.suspected ?? "—" : "—"}</strong>
          <small>系统可能已经打过补丁，需要核对</small>
        </button>
        <button
          className="metric vuln-metric"
          onClick={() => {
            setStatus("unknown");
            setReason("");
            setPage(1);
          }}
        >
          <div>
            <span>暂时无法判断</span>
            <SparkleIcon />
          </div>
          <strong>{hasScanEvidence(data?.completed_at) ? data?.counts.unknown ?? "—" : "—"}</strong>
          <small>信息还不够，等待补充</small>
        </button>
        <button className="metric vuln-metric" onClick={() => filterKnown("affected", true)}>
          <div>
            <span>在野利用目录 · KEV</span>
            <ShieldWarningIcon />
          </div>
          <strong>{hasScanEvidence(data?.completed_at) ? data?.counts.kev ?? "—" : "—"}</strong>
          <small>含疑似与未知，排除已移除和不受影响。点击先看确定受影响的对象。</small>
        </button>
      </div>
      {!!data?.retests?.length && (
        <section className="retests" aria-label="复测结果">
          <h2>复测结果</h2>
          {data.retests.map((r) =>
            // A fixed vulnerability has left the list; there is nothing to open.
            r.outcome === "fixed" ? (
              <RetestNote key={r.finding_id} r={r} title />
            ) : (
              <div key={r.finding_id} className="retest-row">
                <RetestNote r={r} title />
                {!r.original && (
                  <button
                    className="link-btn"
                    onClick={() => setSelected(r.finding_id)}
                  >
                    查看当前漏洞详情
                  </button>
                )}
              </div>
            ),
          )}
        </section>
      )}
      <div className="vuln-scan-status">
        <div>
          <Pill level={data?.state === "ready" ? "low" : "medium"}>
            {data ? states[data.state] || data.state : "扫描状态待核对"}
          </Pill>
          <span>{!data ? result.error ? "暂时无法读取扫描状态" : "正在读取扫描状态…" : !data.options.enabled ? "漏洞扫描已关闭，已有记录仅供回顾。可在扫描设置中开启。" : data.detail || (data.running ? "采集与核验进行中" : hasScanEvidence(data.completed_at) ? "请结合下面的核验范围和情报来源判断。" : "尚未取得完整扫描结果，请核对采集范围和情报来源。")}</span>
        </div>
        <small>
          上次完成 {time(data?.completed_at)} · {hasScanEvidence(data?.completed_at) ? data?.packages ?? "—" : "—"} 个系统包 /{" "}
          {hasScanEvidence(data?.completed_at) ? data?.dependencies ?? "—" : "—"} 项实际依赖
          {data?.collection_status?.packages && data.collection_status.packages!=="complete"&&" · 安装包采集不完整，数量不代表没有漏洞"}
        </small>
        {data?.running && data.scan_attempt?.phase && <p className="help">当前阶段开始于 {time(data.scan_attempt.phase_since)} · 最近推进 {time(data.scan_attempt.last_progress)}。等待资源或外部情报时会保留上次完成的证据。</p>}
        {!!data?.scan_attempt?.consecutive_interruptions && !data.running && <p className="help">连续 {data.scan_attempt.consecutive_interruptions} 次扫描未完成。请先核对上方原因；自动重试不早于 {time(data.scan_attempt.retry_at)}，问题解决后也可以点击“重新扫描”。</p>}
        {data && <details className="scan-capacity" key={capacityWarning(data.snapshot_capacity)} open={!!capacityWarning(data.snapshot_capacity)}>
          <summary>漏洞快照容量{capacityWarning(data.snapshot_capacity) ? " · 需要核对" : ""}</summary>
          <CapacityDetails value={data.snapshot_capacity} />
        </details>}
      </div>
      <Panel
        title="修复清单"
        action={
          <button className="btn subtle" onClick={exportReport}>
            <DownloadSimpleIcon />
            导出原始证据
          </button>
        }
      >
        {data?.record_counts && <p className="help">本轮涉及 {data.record_counts.cves} 个 CVE、{data.record_counts.security_advisories} 份未列 CVE 的安全公告及 {data.record_counts.other_advisories} 份其他公告，共 {data.record_counts.risk_objects} 个核验对象。多个对象可能关联同一 CVE。</p>}
        {!!data?.record_counts?.unchecked_components&&<p className="help">另有 {data.record_counts.unchecked_components} 个组件覆盖缺口，{data.record_counts.unassessed_component_advisory_pairs||0} 条组件与公告的适用性尚未判定。包含重复 CVE，不能与漏洞数量相加。</p>}
        {!!data?.counts.needs_revalidation&&<p className="help">{data.counts.needs_revalidation} 个对象含上次受影响或疑似受影响、尚未重新确认的记录，继续列入待处置；与待核验计数可能重叠。</p>}
        <div className="toolbar">
          {!!data?.general_coverage_counts?.total ? <span className="help">通用检查 {data.general_coverage_counts.total} 项 · 已核对 {data.general_coverage_counts.checked || 0} · 待核验 {data.general_coverage_counts.unchecked || 0} · 有缺口 {data.general_coverage_counts.checked_with_gaps || 0} · 部分完成 {data.general_coverage_counts.partial || 0}</span> : !!data?.general_unchecked && <Pill level="medium">{data.general_unchecked} 条通用覆盖记录未核对完成</Pill>}
          {!!data?.kernel_assessment_counts?.affected && <Pill level="high">运行内核：{data.kernel_assessment_counts.affected} 条受影响记录</Pill>}
          {!!data?.kernel_assessment_counts?.default_affected && <Pill level="high">默认启动项：{data.kernel_assessment_counts.default_affected} 条版本风险</Pill>}
          {!!data?.kernel_assessment_counts?.unassessed && <Pill level="medium">{data.kernel_assessment_counts.unassessed} 条内核公告尚未判定</Pill>}
          <button className="link-btn" onClick={() => { const panel = document.getElementById("scan-evidence") as HTMLDetailsElement | null; if (panel) { panel.open = true; panel.scrollIntoView({block:"start"}); } }}>查看本轮覆盖与情报来源</button>
        </div>
        {!!data?.target_coverage_counts?.total ? (
          <TargetCoverage api={api} version={version} revision={revision} counts={data.target_coverage_counts} reasons={data.target_review_counts} />
        ) : data?.target_coverage_counts ? <p className="help">本轮暂无可逐项核对的目标记录，请查看通用检查和情报来源。</p> : !!data?.coverage_counts?.total && <p className="help">共 {data.coverage_counts.total} 条覆盖记录，包含通用检查。当前服务没有单独提供目标数量，请核对服务版本。</p>}

        {runtimeID && <div className="evidence-summary"><strong>当前列表限定为所选运行组件</strong><p>完整实例与版本证据可在漏洞详情中查看。</p><button className="btn subtle" onClick={() => { setRuntimeID(""); setPage(1); const p = routeParams(); p.delete("runtime"); history.replaceState(null, "", `#vulnerabilities${p.size ? "?" + p.toString() : ""}`); }}>取消组件筛选</button></div>}
        <div className="toolbar" aria-label="在野利用筛选">
          <button className="btn subtle" aria-pressed={kevOnly && status === "affected"} onClick={()=>filterKnown("affected",true)}>KEV · 受影响</button>
          <button className="btn subtle" aria-pressed={kevOnly && status === "suspected"} onClick={()=>filterKnown("suspected",true)}>KEV · 疑似</button>
          <button className="btn subtle" aria-pressed={kevOnly && status === "unknown"} onClick={()=>filterKnown("unknown",true)}>KEV · 待核实</button>
          <button className="btn subtle" aria-pressed={kevOnly && !status} onClick={()=>filterKnown("",true)}>全部 KEV（含历史）</button>
          {kevOnly && <button className="link-btn" onClick={()=>filterKnown(runtimeID ? "" : "pending",false)}>取消 KEV 筛选</button>}
        </div>
        {kevOnly && <p className="help" role="status">当前仅显示 KEV · {statuses[status] || (status ? "按工作状态筛选" : "含已移除和已排除对象")}，{data && !result.error ? `${data.total} 个匹配对象` : "数量待核实"}。入选目录是其他环境已有利用记录，不能证明本机已遭入侵。</p>}
        <div className="toolbar">
          <label className="search">
            <MagnifyingGlassIcon />
            <input
              aria-label="搜索漏洞、组件或公告"
              placeholder="搜索 CVE、组件或公告…"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </label>
          <select
            aria-label="适用性状态"
            value={status}
            onChange={(e) => {
              setStatus(e.target.value);
              setReason("");
              setPage(1);
            }}
          >
            <option value="pending">待处理工作（{data?.counts.pending_work ?? "—"}）</option>
            <option value="archived">人工接管（{data?.counts.manual_archived ?? "—"}）</option>
            <option value="version_excluded_runtime_pending">元数据版本已排除 · 运行待核验</option>
            <option value="actionable">全部风险线索（含接管）</option>
            <option value="">全部适用性</option>
            {Object.entries(statuses).map(([k, v]) => (
              <option value={k} key={k}>
                {v}
              </option>
            ))}
          </select>
          <select
            aria-label="核验原因"
            value={reason}
            onChange={(e) => {
              setReason(e.target.value);
              if (e.target.value) setStatus("unknown");
              setPage(1);
            }}
          >
            <option value="">全部核验原因</option>
            {Object.entries(reasons)
              .filter(([key]) => key !== "upstream_match")
              .map(([key, label]) => (
                <option key={key} value={key}>
                  {label}（{data?.reason_counts?.[key] || 0}）
                </option>
              ))}
          </select>
          <select
            aria-label="匹配路径"
            value={path}
            onChange={(e) => {
              setPath(e.target.value);
              setPage(1);
            }}
          >
            <option value="">全部路径</option>
            {Object.entries(paths).map(([k, v]) => (
              <option value={k} key={k}>
                {v}
              </option>
            ))}
          </select>
          <select
            aria-label="漏洞严重程度"
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value);
              setPage(1);
            }}
          >
            <option value="">全部级别</option>
            <option value="critical">严重</option>
            <option value="high">高风险</option>
            <option value="medium">中风险</option>
            <option value="low">低风险</option>
            <option value="unknown">未定级</option>
          </select>
        </div>
        {data?.items.length ? (
          <div className="table-wrap">
            <table className="vuln-table">
              <thead>
                <tr>
                  <th>优先级 / 漏洞</th>
                  <th>组件与版本</th>
                  <th>判断</th>
                  <th>建议动作</th>
                  <th>证据</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((f) => {
                  const isOpen = opened.has(f.id);
                  const severityText = (
                          {
                            critical: "严重",
                            high: "高风险",
                            medium: "中风险",
                            low: "低风险",
                            unknown: "未定级",
                          } as Record<string, string>
                        )[f.severity];
                  return (
                    <Fragment key={f.id}>
                      <tr className={isOpen ? "is-open" : ""}>
                        <td>
                          <div className="vuln-id">
                            <span className="priority-score">{f.priority}</span>
                            <div>
                              <strong>{f.vulnerability}</strong>
                              <small>
                                {f.kev ? "KEV · 已有在野利用" : paths[f.path]}
                              </small>
                            </div>
                          </div>
                        </td>
                        <td>
                          <strong>{f.component}</strong>
                          <small className="mono">{f.installed_version}</small>
                        </td>
                        <td>
                          <div className="vuln-judge">
                            <Pill
                              level={
                                f.status === "not_affected"
                                  ? "low"
                                  : f.status === "unknown" || f.status === "removed"
                                    ? "info"
                                    : f.severity
                              }
                            >
                              {statuses[f.status]}
                            </Pill>
                            <Pill level={f.severity}>{severityText}</Pill>
                          </div>
                        </td>
                        <td>
                          <span className="vuln-next">
                            {f.next_action || f.remediation}
                          </span>
                        </td>
                        <td className="vuln-actions">
                          <button
                            className="btn subtle"
                            onClick={() => setSelected(f.id)}
                          >
                            查看详情
                            <ArrowUpRightIcon />
                          </button>
                          <button
                            className="icon-btn vuln-more-btn"
                            aria-expanded={isOpen}
                            aria-label={isOpen ? "收起这一条的细节" : "展开这一条的细节"}
                            onClick={() => toggleRow(f.id)}
                          >
                            <CaretDownIcon size={15} weight="bold" />
                          </button>
                        </td>
                      </tr>
                      {isOpen && (
                        <tr className="vuln-more">
                          <td colSpan={5}>
                            <div className="vuln-more-grid">
                              <div>
                                <h4>为什么这样判断</h4>
                                <div className="vuln-more-list">
                                  {f.record_kind === "advisory" && (
                                    <p>安全公告 · 未列 CVE</p>
                                  )}
                                  {f.subject_kind && (
                                    <p>
                                      {f.subject_kind === "application_installation"
                                        ? "独立应用依赖"
                                        : f.subject_kind === "source_runtime"
                                          ? "独立运行组件"
                                          : f.subject_kind === "running_kernel"
                                            ? "当前运行内核"
                                            : f.status === "removed"
                                              ? "历史安装包"
                                              : "已安装包"}
                                      {f.runtime_disposition
                                        ? " · " +
                                          (runtimeDispositions[f.runtime_disposition] ||
                                            f.runtime_disposition)
                                        : ""}
                                    </p>
                                  )}
                                  {!!f.runtime_members?.length && (
                                    <p>
                                      {f.runtime_members.length} 条安装与版本记录
                                      {f.unassessed_runtime_ids?.length
                                        ? ` · 另有 ${f.unassessed_runtime_ids.length} 个安装待核验`
                                        : ""}
                                    </p>
                                  )}
                                  {f.binary_packages &&
                                    f.binary_packages.length > 1 && (
                                      <details>
                                        <summary>
                                          {f.binary_packages.length} 个二进制包
                                        </summary>
                                        {f.binary_packages.map((p) => (
                                          <p key={p.id}>
                                            {p.name} · {statuses[p.status]}
                                            {p.runtime_disposition &&
                                              " · " +
                                                (runtimeDispositions[
                                                  p.runtime_disposition
                                                ] || p.runtime_disposition)}
                                          </p>
                                        ))}
                                      </details>
                                    )}
                                  {f.runtime_stale && <p>等待重启确认</p>}
                                  {f.app_installation_id && (
                                    <p className="mono wrap-anywhere">
                                      {f.app_installation_path}
                                    </p>
                                  )}
                                  {f.disk_assessment === "not_affected" &&
                                    f.status === "unknown" && (
                                      <p>元数据版本已排除 · 运行待核验</p>
                                    )}
                                  {data.work_reviews?.[f.id]?.work_state ===
                                    "archived" && (
                                    <p>人工接管中 · 风险判断保留</p>
                                  )}
                                  {f.pending_kernel_version && (
                                    <p>
                                      修复内核已安装 ·{" "}
                                      {f.kernel_restart_ready
                                        ? "待整机重启"
                                        : "待核对启动项"}
                                    </p>
                                  )}
                                  {f.needs_revalidation && (
                                    <p>
                                      上次
                                      {statuses[f.last_confirmed_status || ""] ||
                                        "存在风险"}{" "}
                                      · 仍待复核
                                    </p>
                                  )}
                                  {f.reason_code && reasons[f.reason_code] && (
                                    <p>{reasons[f.reason_code]}</p>
                                  )}
                                </div>
                              </div>
                              <div>
                                <h4>怎么修</h4>
                                <div className="vuln-more-list">
                                  <p>{f.next_action || f.remediation}</p>
                                  {f.fixed_version && (
                                    <p>修复版本 {f.fixed_version}</p>
                                  )}
                                  {f.subject_kind !== "running_kernel" && (
                                    <p>
                                      {f.direct_asset_ids?.length || 0} 个直接运行资产
                                      · {f.indirect_asset_ids?.length || 0} 个间接依赖
                                    </p>
                                  )}
                                </div>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <Empty
            title={result.loading ? "正在读取…" : result.error || !data ? "暂时无法读取记录" : "当前筛选下没有记录"}
            detail={
              data?.state === "ready" && !result.error
                ? "可以切换到需要核验、版本不受影响或其他匹配路径。"
                : "来源尚未完整更新；没有记录不等于系统没有漏洞。"
            }
          />
        )}
        <Pager page={page} total={data?.total || 0} onPage={setPage} />
      </Panel>
      <details id="scan-evidence" className="vuln-sources" onToggle={event => setShowEvidence(event.currentTarget.open)}>
        <summary>
          情报来源与覆盖 ·{" "}
          {data?.source_counts?.available ?? data?.sources?.filter(s => s.state === "ready" || s.state === "imported").length ?? "—"}
          /{data?.source_counts?.total ?? data?.sources?.length ?? "—"} 可用 · AI 本轮 {data?.ai_calls ?? "—"} 次 /
          等待 AI 分析 {data?.ai_pending ?? "—"} 条
          {data?.ai_pending_batches
            ? data.ai_estimated_minutes > 0
              ? `（${data.ai_pending_batches} 批；按本轮预计间隔和模型额度估算约 ${data.ai_estimated_minutes < 60 ? `${data.ai_estimated_minutes} 分钟` : `${Math.ceil(data.ai_estimated_minutes / 60)} 小时`}，后续退避、共享竞争和新公告会改变时间）`
              : `（${data.ai_pending_batches} 批；等待模型服务可用后估算时间）`
            : ""}
        </summary>
        {data?.kernel && <details><summary>运行与启动内核 · {data.kernel.release || "未采集"} · {data.kernel_assessment_counts?.unassessed ? `${data.kernel_assessment_counts.unassessed} 条公告尚未判定适用性` : (data.kernel_assessment_counts?.affected||0)>0 ? `${data.kernel_assessment_counts!.affected} 条版本受影响记录` : "查看公告核验与覆盖"}</summary>
          <p>运行内核公告记录：版本受影响 {data.kernel_assessment_counts?.affected||0}，待核验 {data.kernel_assessment_counts?.unknown||0}，已有不受影响证据 {data.kernel_assessment_counts?.not_affected||0}。没有记录不表示已排除漏洞。</p>
          <p>{data.kernel.state==="verified"?"运行身份已核验":"运行身份待核验"} · {data.kernel.architecture || "架构未知"} · {data.kernel.detail}</p>
          <p>默认启动：{data.kernel.default_release || "未知"}（{data.kernel.default_state==="verified"?"配置与包归属已核对":"待核验"}）。{data.kernel.boot_detail}</p>
          {data.kernel.boot_audit&&<p>本地启动残留核验：{data.kernel.boot_audit.state==="complete"?"范围内读取完整":"有未核验范围"} · {data.kernel.boot_audit.detail}。{data.kernel.boot_audit.exclusions.join("；")}</p>}
          {!!data.kernel_assessment_counts?.default_affected&&<p><Pill level="high">默认启动项有版本风险</Pill> 当前未运行的默认内核关联 {data.kernel_assessment_counts.default_affected} 条受影响公告；下次重启可能回到旧版本。</p>}
          {!!data.kernel_assessment_counts?.default_needs_revalidation&&<p>默认启动内核还包含 {data.kernel_assessment_counts.default_needs_revalidation} 条历史风险待复核。</p>}
          <p>Livepatch：{data.kernel.livepatch==="none_observed"?"未观测到补丁项":data.kernel.livepatch==="present_unverified"?"存在补丁项，具体修复效果未验证":"未核验"}</p>
          {data.kernel.images?.map(image=><p key={image.release}><code>{image.release}</code> · {image.package?image.package.name+" "+image.package.version:"无可确认 RPM 归属，风险未知"}{image.boot_entry?" · 启动菜单引用":""}</p>)}
          <small>安装新内核不等于当前内核已切换；运行内核与磁盘包分别核验。观测时间 {time(data.inventory_time)}</small>
        </details>}
        {showEvidence && version && !matched && <p role="status">{metadata.error || "正在读取对应扫描的来源证据…"}{metadata.error && <button className="btn subtle" onClick={() => {result.retry(); metadata.retry();}}>重新读取</button>}</p>}
        {showEvidence && !!data?.coverage?.length && <div className="coverage-notes">{Array.from(coverageGroups.values()).map((c, i) => <details key={i}><summary><strong>{c.component} · {c.state === "checked" ? "已核对来源" : "未核对完成"}</strong>：{c.detail}（{c.items.length} 条覆盖记录）</summary><ul>{c.items.map((item, j) => <li key={j}>{item.version || "版本未知"} · {item.records} 条来源记录</li>)}</ul></details>)}</div>}
        {data?.warnings?.length ? (
          <ul className="coverage-notes">
            {[...new Set(data.warnings)].map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        ) : null}
        <div className="source-grid">
          {data?.sources?.map((s, i) => (
            <div className="source-card" key={`${s.id}-${i}`}>
              <strong>{s.id}</strong>
              <Pill level={s.state === "ready" ? "low" : "medium"}>
                {states[s.state] || s.state}
              </Pill>
              <small>
                检索 {time(s.retrieved_at)} · 校验 {time(s.checked_at)}
              </small>
              {s.detail && <p>{s.detail}</p>}
              <a href={safeURL(s.url)} target="_blank" rel="noreferrer">
                查看来源
              </a>
            </div>
          ))}
        </div>
        <p className="help">
          按源码包与 CVE
          聚合，原始二进制包结论保留在详情与导出。全部网卡绑定尚未证明公网可达；疑似判断目前要求实际运行证据，仅被
          cron 或脚本间歇调用的组件可能不进入疑似状态。
        </p>
      </details>
      {selected && (
        <VulnerabilityDrawer
          id={selected}
          close={() => setSelected("")}
          api={api}
          revision={revision}
          onWorkChanged={refresh}
        />
      )}
      {settings && (
        <ScanSettings
          api={api}
          close={() => setSettings(false)}
          refresh={refresh}
        />
      )}
    </>
  );
}
export function VulnerabilityDrawer({
  id,
  close,
  api,
  revision,
  onWorkChanged,
}: {
  id: string;
  close: () => void;
  api: Props["api"];
  revision: number;
  onWorkChanged?: () => void;
}) {
  const [tick, setTick] = useState(0);
  const { data, error } = useResource<{
    finding: Finding;
    evidence_read?: EvidenceRead;
    work_review?: WorkReview;
    asset_links: {
      id: string;
      protocol: string;
      address: string;
      port: number;
      type: string;
      bind_scope: string;
      reachability: string;
      association: string;
    }[];
    state: string;
    completed_at: string;
    revision: number;
    running: boolean;
    retest?: Retest | null;
    verification_coverage?: CoverageReceipt[];
    runtime_evidence?: { component: RuntimeComponent; historical: boolean; current_available: boolean }[];
    runtime_evidence_total?: number;
  }>(api, `/api/v1/vulnerabilities/${encodeURIComponent(id)}`, revision + tick);
  const f = data?.finding;
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState("");
  const [asking, setAsking] = useState(false);
  const retest = data?.retest;
  async function askRetest() {
    if (!data || !f) return;
    setAsking(true);
    setCopyError("");
    try {
      await api("/api/v1/vulnerabilities/retest", {
        method: "POST",
        headers: { "If-Match": String(data.revision) },
        body: JSON.stringify({ id: f.id }),
      });
      setTick((t) => t + 1);
    } catch (e) {
      setCopyError((e as Error).message);
    } finally {
      setAsking(false);
    }
  }
  return (
    <Modal
      open
      onOpenChange={(open) => {
        if (!open) close();
      }}
      title="漏洞详情"
      description="适用性、修复方案与本次检索证据"
      drawer
    >
      <div className="drawer-body">
        <ErrorBox message={error || copyError} />
        <EvidenceReadNotice value={data?.evidence_read} />
        {f && (
          <>
            <div className="detail-title">
              <Pill level={f.status==="removed"?"info":f.severity}>{statuses[f.status]}</Pill>
              <h2>{f.vulnerability}</h2>
              {f.record_kind==="advisory"&&<p>这是一份未列出 CVE 的发行版安全公告，单独计数。</p>}
              <p>{f.summary}</p>
              {!!f.runtime_members?.length && <p className="help">这是按漏洞汇总的安装视图。单独修复时，请先进入下方对应安装的判断与处置。</p>}
              {f.status!=="removed"&&<AnalyzeButton
                api={api}
                subject={{ kind: "vulnerability", id: f.id }}
                onStarted={close}
                className="btn primary"
                label={f.runtime_members?.length ? "AI 分析此汇总范围" : "AI 修复方案"}
              />}
            </div>
            {(f.app_installation_id || f.reason_code === "legacy_app_subject") && data?.work_review && <VulnerabilityWork key={f.id} id={f.id} value={data.work_review} api={api} revision={data.revision} legacy={f.reason_code === "legacy_app_subject"} changed={() => { setTick((t) => t + 1); onWorkChanged?.(); }} />}
            <div className="evidence-summary">
              <strong>{f.reason}</strong>
              {f.source_verification === "official_only" && <p className="muted">版本结论依据为官方公告；本轮 NVD 交叉核对未完成。实际运行状态和复测证据仍单独校验。</p>}
              {f.source_verification === "secondary_unmapped" && <p className="muted">NVD 已查询，但尚无此问题可比较的适用性记录；当前版本结论使用官方公告依据。</p>}
              {f.pending_kernel_version&&<p>磁盘修复内核：{f.pending_kernel_version}。当前仍按运行版本保留风险，整机重启并复扫后才能确认切换。</p>}
              {f.needs_revalidation&&<p>上次判断：{statuses[f.last_confirmed_status||""]||"存在风险"}，本轮证据不足，仍保留待处置。{f.last_confirmed_at&&" 最后确认时间："+time(f.last_confirmed_at)}</p>}
              {f.legacy_runtime && <p>旧契约原记录：{statuses[f.legacy_runtime.status] || f.legacy_runtime.status} · {time(f.legacy_runtime.recorded_at)}。{f.legacy_runtime.reason}。该历史记录没有独立安装的完整身份，不能继承其他安装的新结论。</p>}
              {!!f.app_location_candidates?.length && <details><summary>同一根环境中的新安装位置候选</summary><p>这些关系只用于核对位置变更，不表示原安装已移除或修复。最多显示 16 个候选。</p>{f.app_location_candidates.map((candidate) => <div className="receipt" key={candidate.installation_id}><p className="mono wrap-anywhere">{candidate.path} · {candidate.version}</p>{candidate.environment_ids.map((environment) => <a key={environment} className="link-btn" href={`#assets?view=environments&id=${encodeURIComponent(environment)}`}>核对新位置的实际证据<ArrowUpRightIcon size={15} /></a>)}</div>)}</details>}
              <p>
                {f.status==="removed"?"这是明确版本对象的本地移除判断，未认证救援镜像或整机安全。":f.runtime_stale
                  ? "关联进程仍可能使用升级前代码，需要重启并复扫确认。"
                  : "这是版本与条件判断；当前记录本身不表示攻击已在本机发生。"}
              </p>
            </div>
            {!!data?.verification_coverage?.length && (
              <details>
                <summary>本目标的覆盖与验证依据</summary>
                {data.verification_coverage.map((c) => (
                  <p key={c.id}>
                    <strong>
                      {c.component} {c.version} ·{" "}
                      {c.state === "checked" ? "本轮已核对" : "未核对完成"}
                    </strong>
                    <br />
                    {c.detail}
                    <br />
                    <small>
                      采集 {time(c.collected_at)} ·{" "}
                      {c.source_hashes?.length || 0} 份来源回执
                    </small>
                  </p>
                ))}
              </details>
            )}
            <dl className="detail-facts">
              <div>
                <dt>组件</dt>
                <dd>
                  {f.component} · {f.ecosystem}
                </dd>
              </div>
              <div>
                <dt>优先级</dt>
                <dd>{f.priority} / 100</dd>
              </div>
              <div>
                <dt>{f.status==="removed"?"原安装版本":"安装版本"}</dt>
                <dd>{f.installed_version}</dd>
              </div>
              {f.subject_kind&&<div><dt>核验对象</dt><dd>{f.subject_kind==="application_installation"?"独立应用依赖安装":f.subject_kind==="source_runtime"?(f.runtime_subject_key?"独立运行安装":"运行安装汇总"):f.subject_kind==="running_kernel"?"当前运行内核":f.status==="removed"?"历史安装软件包":"已安装软件包"}{f.runtime_disposition?" · "+(runtimeDispositions[f.runtime_disposition]||f.runtime_disposition):""}</dd></div>}
              {f.app_installation_id&&<><div><dt>安装位置</dt><dd className="mono wrap-anywhere">{f.app_installation_path}</dd></div><div><dt>元数据版本判断</dt><dd>{f.disk_assessment==="not_affected"?"原公告范围已排除此元数据版本":f.disk_assessment==="affected"?"元数据版本命中公告":"仍需核验"}</dd></div><div><dt>运行状态</dt><dd>{f.runtime_assessment==="stale"?"旧关联实例尚未排除":"运行代码及搜索路径未完整核验"}</dd></div><div><dt>所属应用环境</dt><dd>{f.app_environment_ids?.map((environment)=><a key={environment} className="link-btn" href={`#assets?view=environments&id=${encodeURIComponent(environment)}`}>查看环境与元数据依据<ArrowUpRightIcon size={15}/></a>)}</dd></div></>}
              <div>
                <dt>修复版本</dt>
                <dd>{f.fixed_version || "上游尚无可直接匹配版本"}</dd>
              </div>
              <div>
                <dt>在野利用</dt>
                <dd>{f.kev ? "已列入 CISA KEV" : "未命中已获取的 KEV 目录"}</dd>
              </div>
              <div>
                <dt>EPSS</dt>
                <dd>
                  {f.epss === undefined
                    ? "未获取"
                    : `${(f.epss * 100).toFixed(2)}%`}
                </dd>
              </div>
              <div>
                <dt>首次发现</dt>
                <dd>{time(f.first_seen)}</dd>
              </div>
              <div>
                <dt>本次复扫</dt>
                <dd>{time(f.last_seen)}</dd>
              </div>
            </dl>
            {!!f.runtime_members?.length && <section>
              <h3>逐安装判断 · {f.runtime_members.length} 条记录</h3>
              {f.runtime_members.slice(0, 100).map((member) => {
                const component = data?.runtime_evidence?.find((entry) => member.component_ids.includes(entry.component.id))?.component;
                return <div className="condition-row" key={member.id}>
                  <strong className="mono wrap-anywhere">{component?.executable || "历史安装 · 当前路径待核对"}</strong>
                  <p><Pill level={member.status === "not_affected" ? "info" : "medium"}>{statuses[member.status] || member.status}</Pill> · {member.version || "版本待核验"}</p>
                  <p>{member.reason}</p>
                  <a className="link-btn" href={`#vulnerabilities?${new URLSearchParams({ id: member.id, ...(member.component_ids.length === 1 ? { runtime: member.component_ids[0] } : {}) })}`}>查看此安装的判断与处置<ArrowUpRightIcon size={15} /></a>
                </div>;
              })}
              {f.runtime_members.length > 100 && <p className="muted">显示前 100 条；可从资产页按安装筛选其余记录。</p>}
              {!!f.unassessed_runtime_ids?.length && <div className="evidence-summary"><strong>另有 {f.unassessed_runtime_ids.length} 个安装尚未完整核验</strong><p>这些是采集或版本证据缺口，尚不能为它们下该 CVE 的结论。</p>{f.unassessed_runtime_ids.slice(0, 32).map((runtime, index) => <p key={runtime}><a className="link-btn" href={`#assets?${new URLSearchParams({ view: "runtimes", id: runtime })}`}>查看待核验安装 {index + 1}<ArrowUpRightIcon size={15} /></a></p>)}</div>}
            </section>}
            {!!f.binary_packages?.length && (
              <details>
                <summary>
                  二进制包与逐项结论（{f.binary_packages.length}）
                </summary>
                {f.binary_packages.map((p) => (
                  <div className="condition-row" key={p.id}>
                    <strong>{p.name}</strong>
                    <p>
                      {p.installed_version} · {statuses[p.status]}
                      {p.runtime_disposition&&" · "+(runtimeDispositions[p.runtime_disposition]||p.runtime_disposition)}
                    </p>
                    <small>{p.reason}</small>
                  </div>
                ))}
              </details>
            )}
            {f.previous_status && (
              <p className="help">
                复扫变化：{statuses[f.previous_status]} → {statuses[f.status]}
              </p>
            )}
            <section className="vuln-remediation">
              <h3>{f.status==="removed"?"移除回执":"修复与验证"}</h3>
              {f.last_removal&&<div className="evidence-summary"><strong>{f.status==="removed"?"本轮移除回执":"历史移除回执 · 当前状态需看本轮判断"}</strong><p>{f.last_removal.scope}</p><p>{f.last_removal.exclusions.join("；")}</p><small>核验时间 {time(f.last_removal.collected_at)} · 回执 <code>{f.last_removal.proof_id}</code></small></div>}
              {f.next_action && <strong>{f.next_action}</strong>}
              <p>{f.remediation}</p>
              {f.command && (
                <>
                  <pre>{f.command}</pre>
                  <button
                    className="btn subtle"
                    onClick={async () => {
                      try {
                        await navigator.clipboard.writeText(f.command!);
                        setCopied(true);
                      } catch {
                        setCopyError("复制失败，请手动选择命令文本。");
                      }
                    }}
                  >
                    <CopyIcon />
                    {copied ? "已复制" : "复制升级命令"}
                  </button>
                  <small>
                    由可信包名生成；请在维护窗口审核执行。控制台不会自动安装补丁。
                  </small>
                </>
              )}
              {f.mitigation && (
                <>
                  <h4>临时缓解建议</h4>
                  <p>{f.mitigation}</p>
                </>
              )}
              {f.status!=="removed"&&<div className="retest-ask">
                {retest && <RetestNote r={retest} />}
                <button
                  className="btn primary"
                  disabled={asking || retest?.outcome === "pending"}
                  onClick={askRetest}
                >
                  <ArrowClockwiseIcon />
                  {retest?.outcome === "pending"
                    ? "正在复测…"
                    : retest
                      ? "再复测一次"
                      : "我修好了，复测"}
                </button>
                <small>
                  按上面的步骤修完后点这里：东皇钟会重新检查这台服务器上安装和运行的版本，告诉你到底修好没有。通常半分钟到几分钟。
                </small>
              </div>}
            </section>
            {!!data?.runtime_evidence?.length && <section><h3>独立运行组件与原始依据</h3>{data.runtime_evidence.map((entry, index) => <details className="reference-card" key={entry.component.evidence_id} open={index === 0 && !entry.historical}><summary>{entry.historical ? "历史证据" : "当前事实"} · {entry.component.component.toUpperCase()} · {entry.component.executable}</summary><RuntimeEvidence component={entry.component} historical={entry.historical} />{entry.current_available && <a className="link-btn" href={`#assets?${new URLSearchParams({ view: "runtimes", id: entry.component.id })}`}>查看此安装的当前状态<ArrowUpRightIcon size={15} /></a>}</details>)}{(data.runtime_evidence_total || 0) > data.runtime_evidence.length && <p className="muted">显示前 {data.runtime_evidence.length} 份，共 {data.runtime_evidence_total} 份运行证据；完整内容保留在导出报告中。</p>}</section>}
            {data?.asset_links?.length ? (
              <section>
                <h3>直接运行的监听服务</h3>
                {data.asset_links
                  .filter((a) => a.association === "direct")
                  .map((a) => (
                    <div className="condition-row" key={a.id}>
                      <strong>{a.type}</strong>
                      <p className="mono">
                        {a.protocol} · {a.address}
                        {a.port ? `:${a.port}` : ""}
                      </p>
                      <small>
                        {a.reachability === "local_only"
                          ? "本地 Unix 套接字"
                          : a.bind_scope === "loopback"
                            ? "仅回环绑定"
                            : "已确认监听绑定，公网可达性尚未验证"}
                      </small>
                    </div>
                  ))}
                <details>
                  <summary>
                    间接动态链接依赖（
                    {
                      data.asset_links.filter((a) => a.association !== "direct")
                        .length
                    }
                    ）· 不加暴露权重
                  </summary>
                  {data.asset_links
                    .filter((a) => a.association !== "direct")
                    .map((a) => (
                      <div className="condition-row" key={a.id}>
                        <strong>{a.type}</strong>
                        <p className="mono">
                          {a.protocol} · {a.address}
                          {a.port ? `:${a.port}` : ""}
                        </p>
                      </div>
                    ))}
                </details>
              </section>
            ) : null}
            {f.conditions?.length > 0 && (
              <section>
                <h3>版本与触发条件</h3>
                {f.conditions.map((c, i) => (
                  <div className="condition-row" key={i}>
                    <Pill level={c.status === "unknown" ? "info" : "medium"}>
                      {
                        (
                          {
                            met: "证据支持",
                            not_met: "证据不支持",
                            unknown: "待核验",
                          } as Record<string, string>
                        )[c.status]
                      }
                    </Pill>
                    <p>{c.description}</p>
                  </div>
                ))}
              </section>
            )}
            {f.detection_candidate && (
              <details>
                <summary>检测特征候选 · 未发布</summary>
                <p>{f.detection_candidate}</p>
                <small>需要影子验证与管理员审核；没有自动部署规则。</small>
              </details>
            )}
            <section>
              <h3>公告与检索证据</h3>
              {f.references?.map((r, i) => (
                <details className="reference-card" key={i} open={i === 0}>
                  <summary>
                    {r.title ||
                      new URL(safeURL(r.url) || "https://invalid.local")
                        .hostname}
                  </summary>
                  <a href={safeURL(r.url)} target="_blank" rel="noreferrer">
                    {r.url}
                  </a>
                  <small>
                    发布 {time(r.published_at)} · 更新 {time(r.updated_at)} ·
                    检索 {time(r.retrieved_at)}
                  </small>
                  <p className="source-excerpt">{r.excerpt}</p>
                  <code>SHA256 {r.sha256}</code>
                </details>
              ))}
            </section>
            <details>
              <summary>关联资产与原始证据 ID</summary>
              <p>
                {f.asset_ids?.length || 0} 个监听资产 · 模型{" "}
                {f.model || "确定性匹配"}
              </p>
              <pre>
                {JSON.stringify(
                  {
                    asset_ids: f.asset_ids,
                    evidence_ids: f.evidence_ids,
                    aliases: f.aliases,
                  },
                  null,
                  2,
                )}
              </pre>
            </details>
          </>
        )}
      </div>
    </Modal>
  );
}
function ScanSettings({
  api,
  close,
  refresh,
}: {
  api: Props["api"];
  close: () => void;
  refresh: () => void;
}) {
  const [record, setRecord] = useState<{
    config: Record<string, unknown>;
    revision: number;
  }>();
  const [options, setOptions] = useState<Options>();
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let live = true;
    api<{ config: Record<string, unknown>; revision: number }>("/api/config")
      .then((v) => {
        if (live) {
          setRecord(v);
          setOptions(v.config.vulnerabilities as Options);
        }
      })
      .catch((e) => {
        if (live) setError(e.message);
      });
    return () => {
      live = false;
    };
  }, [api]);
  async function save() {
    if (!record || !options) return;
    setBusy(true);
    setError("");
    try {
      const v = await api<{
        config: Record<string, unknown>;
        revision: number;
      }>("/api/config", {
        method: "PUT",
        headers: { "If-Match": String(record.revision) },
        body: JSON.stringify({ ...record.config, vulnerabilities: options }),
      });
      setRecord(v);
      setNotice("扫描设置已保存；可返回工作台立即重新扫描。");
      refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function importFile(file?: File) {
    if (!file || !record) return;
    if (file.size > 128 * 1024 * 1024) {
      setError("文件超过 128 MiB");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const result = await api<{ detail: string }>(
        "/api/v1/vulnerabilities/import?kind=distro",
        {
          method: "POST",
          headers: {
            "If-Match": String(record.revision),
            "Content-Type": "application/octet-stream",
          },
          body: file,
        },
      );
      setNotice(result.detail);
      refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal
      open
      onOpenChange={(v) => {
        if (!v && !busy) close();
      }}
      title="漏洞扫描设置"
      description="来源访问、周期和离线情报"
    >
      <div className="drawer-body form-stack">
        <ErrorBox message={error} />
        {options && (
          <>
            <label className="check">
              <input
                type="checkbox"
                checked={options.enabled}
                onChange={(e) =>
                  setOptions({ ...options, enabled: e.target.checked })
                }
              />
              启用周期扫描
            </label>
            <label className="check">
              <input
                type="checkbox"
                checked={options.online}
                onChange={(e) =>
                  setOptions({ ...options, online: e.target.checked })
                }
              />
              联网更新官方情报与查询实际依赖
            </label>
            <label className="check">
              <input
                type="checkbox"
                checked={options.recent_ai}
                onChange={(e) =>
                  setOptions({ ...options, recent_ai: e.target.checked })
                }
              />
              检索新公告并调用已配置模型分析
            </label>
            <label className="check">
              <input
                type="checkbox"
                checked={options.feed_doh_fallback ?? false}
                onChange={(e) =>
                  setOptions({
                    ...options,
                    feed_doh_fallback: e.target.checked,
                  })
                }
              />
              允许公共 DoH 解析兜底（默认关闭）
            </label>
            <p className="help">
              开启后，系统 DNS 失败或返回非公网地址时，会向 Cloudflare / Google
              发送情报域名查询；企业环境请先核对 DNS 策略。关闭时可配置系统 DNS
              或导入离线情报。
            </p>
            <label>
              自动复扫间隔（分钟）
              <input
                type="number"
                min={5}
                max={10080}
                value={options.interval_minutes}
                onChange={(e) =>
                  setOptions({
                    ...options,
                    interval_minutes: Number(e.target.value),
                  })
                }
              />
            </label>
            <p className="help">
              AI 复用设置页的模型与外发授权，只发送组件、版本、脱敏证据 ID
              和检索文本。仅为补充公告研判时，默认至少间隔 30 分钟；没有进展会逐步退回常规扫描周期。模型不可用时不为该队列加速扫描。
            </p>
            <button className="btn primary" disabled={busy} onClick={save}>
              保存扫描设置
            </button>
            <section className="vuln-import">
              <h3>
                <UploadSimpleIcon />
                离线导入发行版情报
              </h3>
              <p>
                Ubuntu 使用对应版本的 Canonical OVAL .xml.bz2；Debian 使用
                Security Tracker JSON。导入后关闭联网并复扫。
              </p>
              <label>
                选择情报文件
                <input
                  type="file"
                  accept=".bz2,.json"
                  disabled={busy}
                  onChange={(e) => importFile(e.target.files?.[0])}
                />
              </label>
              <small>
                验证发行版与解析格式，最多 128 MiB；文件保留导入来源标记。
              </small>
            </section>
          </>
        )}
        {(busy || notice) && (
          <p role="status">{busy ? "正在保存或验证情报文件…" : notice}</p>
        )}
      </div>
    </Modal>
  );
}
