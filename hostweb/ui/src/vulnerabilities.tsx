import { tr, labelsForUI } from "./language";
import { recordText } from "./record-text";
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
  HourglassIcon,
} from "@phosphor-icons/react";
import { useResource } from "./api";
import { AnalyzeButton } from "./chat";
import { advisoryName } from "./advisory-name";
import { nextAction } from "./next-action";
import { RuntimeEvidence } from "./runtimes";
import { SettledPackages, SettledSearchNotice, type SettledMatch, type SettledSummary } from "./settled-packages";
import type { WorkCounts } from "./types";
import type { RuntimeComponent } from "./runtimes";
import { SoftwareList } from "./vulnerability-software";
import { UncheckedPrograms, type UncheckedProgram } from "./unchecked-programs";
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
    expired: tr("漏洞证据视图已过期", "Evidence view expired"),
    inputs_changed: tr("资产或扫描证据已更新", "Asset or scan evidence updated"),
    snapshot_changed: tr("漏洞证据快照已更新", "Evidence snapshot updated"),
    busy: tr("漏洞证据正在整理", "Preparing evidence"),
    read_budget: tr("证据查询超出读取预算", "Evidence query exceeds budget"),
    work_review_unavailable: tr("人工归档记录暂不可核对", "Manual archive temporarily unavailable"),
  };
  return <p className="help" role="status">{reasons[value.reason || ""] || tr("漏洞证据视图暂不可用", "Evidence view unavailable")}{tr("，当前显示原扫描结果。", ". Showing original scan results.")}</p>;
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
  work_counts?: WorkCounts;
  work_classes?: Record<string, string>;
  kernel_gap?: string;
  unchecked_programs?: UncheckedProgram[];
  settled_packages?: SettledSummary;
  settled_match?: SettledMatch;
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
const reviewGuides: Record<string,[string,string]> = labelsForUI(() => ({
  no_published_fix_record: [tr("缺少公开修复记录", "Missing public fix records"), tr("先查发行版安全公告和回补记录。尚无修复记录时，保留待核验状态，不能据此认定安全。", "Check distribution advisories and backports. Without a fix record, keep this unverified.")],
  application_assessment: [tr("应用安装与加载", "Application installation and loading"), tr("核对安装目录、依赖锁定版本和服务实际加载路径。更新后复扫，确认旧实例已退出。", "Check paths, locked versions and actual loaded code. Rescan after updating and confirm old instances exited.")],
  package_assessment: [tr("系统包与运行状态", "Packages and runtime"), tr("对照已安装的发行版包、实际运行进程和下方缺失的依据。只更新了磁盘文件时仍需核对运行状态。", "Compare installed packages, processes and gaps below. Disk updates require separate runtime checks.")],
  package_provenance_unknown: [tr("软件包来源不明", "Unknown package origin"), tr("核对安装来源、发行版、签名记录和架构。自建包请另查供应方的修复说明。", "Check origin, distribution, signatures and architecture. Consult the supplier for custom builds.")],
  repository_membership_unknown: [tr("仓库归属待核实", "Repository unverified"), tr("核对仓库元数据里是否有该包的精确版本、构建和架构，随后复扫。", "Check exact version, build and architecture against repository metadata. Rescan afterwards.")],
  repository_identity_conflict: [tr("仓库身份不一致", "Repository identity mismatch"), tr("请核对仓库来源和包摘要冲突，确认采用的构建后复扫。", "Resolve repository origin and digest conflicts before rescanning.")],
  module_unverified: [tr("模块版本未确认", "Module version unknown"), tr("先确认软件包所属模块流，再对照相应模块的发行版公告。", "Identify the module stream and check matching distribution advisories.")],
  version_unverified: [tr("版本依据不完整", "Incomplete version evidence"), tr("核对完整包版本、构建号和发行版回补记录。", "Check full package version, build and backports.")],
  runtime_unverified: [tr("运行证据不足", "Insufficient runtime evidence"), tr("核对正在运行的实例和旧文件映射。确认业务变更窗口后按需重启相关服务，再复扫。", "Check instances and old mappings. Schedule restarts as needed, then rescan.")],
  kernel_unverified: [tr("内核身份待核实", "Kernel identity unverified"), tr("对照当前运行内核、已安装包和默认启动项。安装新内核后还需确认实际启动版本。", "Compare running kernel, packages and default boot entry. Verify the booted version after installation.")],
  installation_unverified: [tr("安装位置或版本缺失", "Missing path or version"), tr("先重新清点资产，检查安装目录、包库和依赖采集情况。", "Refresh inventory. Check directories, package database and dependency collection.")],
  source_unverified: [tr("缺少匹配的公告证据", "No matching advisory evidence"), tr("打开本轮情报来源，检查对应公告与版本是否一致，恢复数据后复扫。", "Check advisory and version in current sources. Restore data and rescan.")],
  feed_unavailable: [tr("公告源不可用", "Advisory source unavailable"), tr("核对本轮情报来源的更新时间和错误，恢复后再复扫。", "Review feed errors and update times. Rescan after recovery.")],
  component_gap: [tr("组件适用性未确认", "Applicability unknown"), tr("对照具体公告、组件来源和安装条件，优先核对正在对外提供服务的组件。", "Check advisory, origin and install conditions. Prioritise exposed components.")],
  other: [tr("其他待核实依据", "Other checks"), tr("请先看下方记录中的具体缺口，补齐证据后复扫。", "Review gaps below, collect evidence and rescan.")],
}));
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
        {tr("目标覆盖 · ", "Target coverage · ")}{tr("{0} 项 · ", "{0} items · ", counts.total)}{tr("{0} 项待核验", "{0} pending checks", counts.unchecked || 0)}
      </summary>
      <p className="help">{tr("按具体组件和运行对象的核验记录统计。同一资产可以对应多项记录，待核验数量不等于漏洞数量。", "Counts by component and runtime target. One asset may have multiple checks. Pending checks are not vulnerability counts.")}</p>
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
        {tr("覆盖状态", "Coverage")}{" "}
        <select
          value={state}
          onChange={(e) => {
            setState(e.target.value);
            setReason("");
            setPage(1);
          }}
        >
          <option value="">{tr("全部 · ", "All · ")}{counts.total}</option>
          <option value="unchecked">{tr("待核验 · ", "Pending · ")}{counts.unchecked || 0}</option>
          <option value="checked">{tr("本轮已核对 · ", "Checked · ")}{counts.checked || 0}</option>
          {!!counts.checked_with_gaps && <option value="checked_with_gaps">{tr("有缺口 · ", "Gaps · ")}{counts.checked_with_gaps}</option>}
          {!!counts.partial && <option value="partial">{tr("部分完成 · ", "Partial · ")}{counts.partial}</option>}
        </select>
      </label>
      {state === "unchecked" && groups.length > 0 && <label>{tr("核验方向", "Check area")}
        <select value={reason} onChange={e=>{setReason(e.target.value);setPage(1)}}>
          <option value="">{tr("全部方向 · ", "All areas · ")}{counts.unchecked}</option>
          {groups.map(([key,n])=><option key={key} value={key}>{reviewGuides[key]?.[0] || tr("其他待核实依据", "Other checks")} · {n}</option>)}
        </select>
      </label>}
      </div>
      {reason && <p className="coverage-help" role="status"><strong>{tr("建议先做", "Suggested first step")}</strong> {guide[1]}</p>}
      <ErrorBox message={error} />
      {data && expected != null && data.total !== expected && <p role="status">{tr("统计和当前列表的数量不一致，请刷新后重新核对。", "Totals differ from this list. Refresh and check again.")}</p>}
      {data && !error ? (
        <>
          <ul>
            {data.items.map((c) => (
              <li key={c.id}>
                <strong>
                  {c.component} {c.version} ·{" "}
                  {c.state === "checked" ? tr("已核对", "Checked") : c.state === "checked_with_gaps" ? tr("有缺口", "Gaps") : c.state === "partial" ? tr("部分完成", "Partial") : tr("待核验", "Pending verification")}
                </strong>
                <p>{recordText(c.detail)}</p>
                {c.state === "unchecked" && !reason && c.reason_code && reviewGuides[c.reason_code] && <p className="help">{reviewGuides[c.reason_code][1]}</p>}
                {c.runtime_proof_id && <p className="help">{tr("运行证明包含全体进程观测、旧映射检查和同一批包库身份。观测窗口 ", "Runtime evidence covers observed processes, stale mappings and matching package identity. Window: ")}{time(c.process_observed_start)}{tr(" 至 ", " to ")}{time(c.process_observed_end)}{tr("；不包含两次枚举之间未观测到的短命进程。", ". Excludes short-lived processes missed between enumerations.")}</p>}
                {c.kind==="component_gap" && !!(c.unassessed_cves || c.unassessed_security_advisories) && <small>{tr("仍有 ", "Remaining: ")}{c.unassessed_cves||0}{tr(" 个 CVE 和 ", " CVEs and ")}{tr("{0} 份安全公告待判定，其中严重 ", "{0} advisories pending. Critical: ", c.unassessed_security_advisories||0)}{c.unassessed_severity_counts?.critical||0}{tr(" 项、高危 ", ", high: ")}{c.unassessed_severity_counts?.high||0}{tr(" 项。级别来自公告，本机适用性尚未确认。", ". Advisory severity only. Local applicability unconfirmed. ")}{c.architecture&&tr(" 架构 {0}", " Architecture {0}", c.architecture)}</small>}
                <small>
                  {paths[c.path || ""] || c.path}{tr(" · 采集 ", " · Collected ")}{time(c.collected_at)}
                </small>
              </li>
            ))}
          </ul>
          {data.total === 0 && (
            <p>{tr("当前筛选没有覆盖记录，不代表未采集的目标没有风险。", "No coverage records for this filter. Unobserved risks may exist.")}</p>
          )}
          <div className="toolbar">
            <button
              className="btn subtle"
              disabled={page <= 1}
              onClick={() => setPage((x) => x - 1)}
            >
              {tr("上一页", "Previous")}
            </button>
            <span>
              {tr("第 ", "Page ")}{page}{tr(" 页 · 共 ", " · Total ")}{tr("{0} 项", "{0} entries", data.total)}
            </span>
            <button
              className="btn subtle"
              disabled={page * 20 >= data.total}
              onClick={() => setPage((x) => x + 1)}
            >
              {tr("下一页", "Next")}
            </button>
          </div>
        </>
      ) : error ? null : (
        <p>{tr("正在读取目标覆盖…", "Loading target coverage…")}</p>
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
const retestWord: Record<Retest["outcome"], string> = labelsForUI(() => ({
  pending: tr("正在复测", "Retesting"),
  fixed: tr("已确认修复", "Fix confirmed"),
  restart: tr("还需要重启服务", "Restart service"),
  still: tr("还没修好", "Not fixed"),
  unsure: tr("暂时无法确认", "Unknown"),
  failed: tr("复测没有完成", "Retest incomplete"),
}));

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
        <p>{recordText(r.detail)}</p>
        {!!r.members?.length && (
          <details>
            <summary>{tr("逐成员复测结果", "Retest per member")}</summary>
            <ul>
              {r.members.map((m) => (
                <li key={m.key}>
                  <strong>
                    {m.component} · {retestWord[m.outcome] || m.outcome}
                  </strong>
                  <p>{recordText(m.detail)}</p>
                </li>
              ))}
            </ul>
          </details>
        )}
        {r.original && (
          <details>
            <summary>{tr("保留的历史原始结论", "Original historical assessment")}</summary>
            <p>
              {r.original.outcome} · {time(r.original.finished)}
            </p>
            <p>{recordText(r.original.detail)}</p>
          </details>
        )}
        {!!r.proof_ids?.length && (
          <small>
            {tr("已保存 ", "Saved ")}{tr("{0} 项目标覆盖证明；业务可用性另行核验。", "{0} target coverage records. Verify application availability separately.", r.proof_ids.length)}
          </small>
        )}
        <small>
          {r.outcome === "pending"
            ? tr("{0} 提交", "Submitted {0}", time(r.requested))
            : tr("{0} 复测", "Retested {0}", time(r.finished))}
        </small>
      </div>
    </div>
  );
}
const statuses: Record<string, string> = labelsForUI(() => ({
  affected: tr("版本受影响", "Affected version"),
  suspected: tr("疑似受影响", "Possibly affected"),
  unknown: tr("需要核验", "Needs verification"),
  not_affected: tr("版本不受影响", "Unaffected version"),
  removed: tr("已移除 · 非修复", "Removed · Not a fix"),
}));
// What the owner can do about a record. "Affected" alone cannot tell an upgrade
// that is ready from a problem the distribution has not fixed for anyone yet.
const workLabels: Record<keyof WorkCounts, string> = labelsForUI(() => ({
  repair: tr("需要修复", "Fix needed"),
  suspected: tr("疑似受影响", "Possibly affected"),
  awaiting: tr("等待发行版修复", "Awaiting distribution fix"),
  undetermined: tr("暂时无法判断", "Unknown"),
  settled: tr("无需处理", "No action needed"),
}));
const isWork = (value: string): value is keyof WorkCounts => Object.hasOwn(workLabels, value);
const workLists = ["pending", "archived", "version_excluded_runtime_pending"];
// One select covers both a version verdict and a work list. Work classes carry
// a prefix because "suspected" exists in both.
function listFilter(value: string): { status: string; work: string } {
  if (value.startsWith("work:")) return { status: "", work: value.slice(5) };
  return workLists.includes(value) ? { status: "", work: value } : { status: value, work: "" };
}
function filterLabel(value: string) {
  const { work } = listFilter(value);
  return isWork(work) ? workLabels[work] : statuses[value];
}
function judgement(f: Finding, work?: string) {
  if (f.reason_code === "fixed_on_disk") return tr("已装修复", "Fix installed");
  if (f.reason_code === "distro_unimportant") return tr("影响轻微", "Minor impact");
  if (f.reason_code === "package_removed") return tr("已卸载", "Uninstalled");
  return work === "awaiting" ? workLabels.awaiting : statuses[f.status];
}
const reasons: Record<string, string> = labelsForUI(() => ({
  fixed_on_disk: tr("已装修复 · 待核对进程", "Fix installed · Processes unverified"),
  distro_unimportant: tr("发行版评为影响轻微", "Rated minor by the distribution"),
  package_removed: tr("软件包已卸载", "Package uninstalled"),
  package_content_origin_unverified: tr("软件包来源待核验", "Package origin unverified"),
  distro_pending: tr("发行版待修复", "Awaiting distribution fix"),
  distro_unfixed: tr("暂无修复计划 / 支持结束", "No planned fix / End of support"),
  distro_triage: tr("发行版待确认", "Distribution status unconfirmed"),
  condition_unverified: tr("运行或版本条件待核验", "Runtime or version conditions unknown"),
  version_missing: tr("版本信息不足", "Insufficient version data"),
  ai_pending: tr("等待 AI 分析", "Awaiting AI review"),
  range_unverified: tr("上游范围待核验", "Upstream scope unverified"),
  runtime_stale: tr("旧进程等待重启", "Old process needs restart"),
  runtime_unverified: tr("运行文件未能核验", "Executable unverified"),
  feed_unavailable: tr("情报来源不可用", "Feed unavailable"),
  evidence_missing: tr("原问题本轮未核对", "Original issue not rechecked"),
  coverage_incomplete: tr("目标覆盖或修复证明不足", "Insufficient coverage or fix evidence"),
  upstream_match: tr("上游范围命中 · 待发行版确认", "Upstream match · Check distribution"),
  vendor_fix_available: tr("发行版已有修复", "Distribution fix available"),
  vendor_fix_installed: tr("磁盘已达修复版本", "Fixed version on disk"),
  fix_branch_ambiguous: tr("修复分支待核验", "Fix branch unverified"),
  module_unverified: tr("模块流待核验", "Module stream unverified"),
  package_provenance_unknown: tr("包来源线索不足", "Insufficient origin clues"),
  repository_membership_unknown: tr("官方构建身份待核验", "Official build identity unverified"),
  version_unverified: tr("EVR 版本待核验", "EVR unverified"),
  duplicate_installed_versions: tr("并存版本待核验", "Parallel versions unverified"),
  repository_identity_conflict: tr("官方构建来源冲突", "Conflicting build origins"),
  kernel_branch_uncovered: tr("内核版本分支未覆盖", "Kernel branch not covered"),
  kernel_fix_unverified: tr("内核修复文件未核验", "Kernel fix file unverified"),
  kernel_fix_identity_conflict: tr("内核修复构建冲突", "Kernel fix build conflict"),
  kernel_removed: tr("本地移除已核验", "Local removal verified"),
  kernel_boot_residual: tr("旧内核启动残留", "Old kernel boot entries"),
  kernel_removal_unverified: tr("旧内核移除待核验", "Old kernel removal unverified"),
}));
const states: Record<string, string> = labelsForUI(() => ({
  ready: tr("扫描已更新", "Scan updated"),
  running: tr("扫描进行中", "Scan running"),
  partial: tr("部分覆盖待核验", "Coverage partly unverified"),
  error: tr("扫描失败", "Scan failed"),
  stale: tr("结果待刷新", "Refresh needed"),
  disabled: tr("扫描已关闭", "Scanning disabled"),
  not_scanned: tr("等待首次扫描", "Awaiting first scan"),
  interrupted: tr("扫描被中断", "Scan interrupted"),
  imported: tr("离线导入", "Offline import"),
  missing: tr("未导入", "Not imported"),
}));
const paths: Record<string, string> = labelsForUI(() => ({
  ubuntu: tr("Ubuntu 安全公告", "Ubuntu advisories"),
  debian: tr("Debian 跟踪器", "Debian tracker"),
  osv: tr("OSV 精确依赖", "OSV exact dependency"),
  recent_ai: tr("新公告 · AI 分析", "New advisories · AI analysis"),
  upstream_runtime: tr("运行组件 · 历史上游范围", "Runtime · Historical upstream ranges"),
  alinux: tr("Alinux 官方安全公告", "Alinux official advisories"),
  alinux_kernel: tr("Alinux 当前运行内核", "Alinux running kernel"),
}));
const runtimeDispositions:Record<string,string>=labelsForUI(() => ({running:tr("当前运行", "Running"),default_boot:tr("默认启动 · 当前未运行", "Default boot · Inactive"),dormant:tr("当前未运行", "Inactive"),unverified:tr("运行状态待核验", "Runtime unverified"),mixed:tr("包含多个运行状态", "Mixed runtime states"),removed:tr("本地已移除", "Removed locally"),boot_residual:tr("启动文件仍有残留", "Boot artefacts remain")}));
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
    const work = params.get("work") || "";
    if (isWork(work)) return `work:${work}`;
    if (workLists.includes(work)) return work;
    const requested = params.get("status") || "";
    return Object.hasOwn(statuses, requested) ? requested : params.has("runtime") || params.get("kev") === "true" ? "" : "pending";
  };
  // A link that names a filter wants the records; everything else starts with
  // what to update.
  const routeView = (params: URLSearchParams) => ["q", "status", "work", "kev", "runtime", "software"].some((name) => params.has(name)) ? "findings" : "software";
  const [view, setView] = useState(() => routeView(routeParams()));
  const [software, setSoftware] = useState(() => routeParams().get("software") || "");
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
  const filterKnown = (next: string, only: boolean, subject = "") => {
    setView("findings");
    setSoftware(subject);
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
    if (subject) params.set("software", subject);
    if (only) params.set("kev", "true");
    const { status: verdict, work } = listFilter(next);
    if (work) params.set("work", work);
    if (verdict) params.set("status", verdict);
    history.replaceState(null, "", `#vulnerabilities${params.size ? "?"+params.toString() : ""}`);
  };
  useEffect(() => {
    const change = () => { const p = routeParams(); setView(routeView(p)); setSoftware(p.get("software") || ""); setQ(p.get("q") || ""); setQuery(p.get("q") || ""); setRuntimeID(p.get("runtime") || ""); setSelected(p.get("id") || ""); setStatus(routeStatus(p)); setKevOnly(p.get("kev") === "true"); setSeverity(""); setPath(""); setReason(""); setPage(1); };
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
    `/api/v1/vulnerabilities?${new URLSearchParams({ view:"list", q: query, kev:String(kevOnly), ...listFilter(status), reason, path, severity, runtime_id: runtimeID, software, page: String(page) })}`,
    revision,
  );
  const list = result.data;
  const version = list?.evidence_version;
  const metadata = useResource<Pick<Response,"evidence_version"|"kernel"|"coverage"|"sources"|"warnings">>(api, showEvidence && version ? `/api/v1/vulnerabilities/metadata?version=${encodeURIComponent(version)}` : "", 0);
  const matched = showEvidence && !metadata.error && metadata.data && version && metadata.data.evidence_version === version ? metadata.data : undefined;
  const data = list && matched ? {...list, ...matched} : list;
  const first = data?.items[0];
  const softwareName = !software || !first ? "" : first.app_installation_path ? first.app_installation_path.split("/node_modules")[0] : first.component;
  const showSoftware = () => {
    setView("software");
    setSoftware("");
    setRuntimeID("");
    history.replaceState(null, "", "#vulnerabilities");
  };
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
      setNotice(tr("重新采集和漏洞扫描已排队，结果会实时更新。", "Inventory and scan queued. Results update automatically."));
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
        title={tr("漏洞与修复", "Vulnerabilities and fixes")}
        subtitle={tr("把装在这台服务器上的软件和公开的安全公告对照，先修真正有影响的。", "Compare installed software with published advisories and prioritise applicable fixes.")}
      >
        <div className="button-row">
          <button className="btn subtle" onClick={() => setSettings(true)}>
            <GearSixIcon />
            {tr("扫描设置", "Scan settings")}
          </button>
          <button
            className="btn primary"
            disabled={!data || busy || data.running || !data.options.enabled}
            onClick={scan}
          >
            <ArrowClockwiseIcon />
            {data?.running ? tr("正在扫描…", "Scanning…") : tr("重新扫描", "Rescan")}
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
      <div className="metric-grid five">
        <button className="metric vuln-metric" onClick={() => filterKnown("work:repair", false)}>
          <div>
            <span>{workLabels.repair}</span>
            <BugIcon />
          </div>
          <strong>{hasScanEvidence(data?.completed_at) ? data?.work_counts?.repair ?? "—" : "—"}</strong>
          <small>{tr("版本受影响，请按建议升级或重启", "Affected version. Upgrade or restart as advised.")}</small>
        </button>
        <button className="metric vuln-metric" onClick={() => filterKnown("work:suspected", false)}>
          <div>
            <span>{workLabels.suspected}</span>
            <ShieldWarningIcon />
          </div>
          <strong>{hasScanEvidence(data?.completed_at) ? data?.work_counts?.suspected ?? "—" : "—"}</strong>
          <small>{tr("系统可能已经打过补丁，需要核对", "Check for backported patches")}</small>
        </button>
        <button className="metric vuln-metric" onClick={() => filterKnown("work:awaiting", false)}>
          <div>
            <span>{workLabels.awaiting}</span>
            <HourglassIcon />
          </div>
          <strong>{hasScanEvidence(data?.completed_at) ? data?.work_counts?.awaiting ?? "—" : "—"}</strong>
          <small>{tr("已受影响，发行版还没有发布修复", "Affected. No distribution fix released yet.")}</small>
        </button>
        <button className="metric vuln-metric" onClick={() => filterKnown("work:undetermined", false)}>
          <div>
            <span>{workLabels.undetermined}</span>
            <SparkleIcon />
          </div>
          <strong>{hasScanEvidence(data?.completed_at) ? data?.work_counts?.undetermined ?? "—" : "—"}</strong>
          <small>{tr("信息还不够，等待补充", "Evidence pending")}</small>
        </button>
        <button className="metric vuln-metric" onClick={() => filterKnown("pending", true)}>
          <div>
            <span>{tr("在野利用目录 · KEV", "Known Exploited Vulnerabilities · KEV")}</span>
            <ShieldWarningIcon />
          </div>
          <strong>{hasScanEvidence(data?.completed_at) ? data?.counts.kev ?? "—" : "—"}</strong>
          <small>{tr("其他环境已有利用记录，含疑似与无法判断", "Exploited elsewhere. Includes possible and unknown.")}</small>
        </button>
      </div>
      {!!data?.retests?.length && (
        <section className="retests" aria-label={tr("复测结果", "Retest results")}>
          <h2>{tr("复测结果", "Retest results")}</h2>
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
                    {tr("查看当前漏洞详情", "Current details")}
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
            {data ? states[data.state] || data.state : tr("扫描状态待核对", "Scan status unverified")}
          </Pill>
          <span>{!data ? result.error ? tr("暂时无法读取扫描状态", "Scan status unavailable") : tr("正在读取扫描状态…", "Reading scan status…") : !data.options.enabled ? tr("漏洞扫描已关闭，已有记录仅供回顾。可在扫描设置中开启。", "Scanning disabled. Previous records are historical only. Enable in Scan settings.") : recordText(data.detail) || (data.running ? tr("采集与核验进行中", "Collecting and verifying") : hasScanEvidence(data.completed_at) ? tr("请结合下面的核验范围和情报来源判断。", "Review coverage and feeds below.") : tr("尚未取得完整扫描结果，请核对采集范围和情报来源。", "Incomplete results. Check collection scope and feeds."))}</span>
        </div>
        <small>
          {tr("上次完成 ", "Last completed ")}{time(data?.completed_at)} · {hasScanEvidence(data?.completed_at) ? data?.packages ?? "—" : "—"}{tr(" 个系统包 /", " system packages / ")}{" "}
          {hasScanEvidence(data?.completed_at) ? data?.dependencies ?? "—" : "—"}{tr(" 项实际依赖", " installed dependencies")}
          {data?.collection_status?.packages && data.collection_status.packages!=="complete"&&tr(" · 安装包采集不完整，数量不代表没有漏洞", " · Partial inventory. Counts cannot exclude vulnerabilities.")}
        </small>
        {data?.running && data.scan_attempt?.phase && <p className="help">{tr("当前阶段开始于 ", "Current stage started ")}{time(data.scan_attempt.phase_since)}{tr(" · 最近推进 ", " · Last progress ")}{time(data.scan_attempt.last_progress)}{tr("。等待资源或外部情报时会保留上次完成的证据。", ". Previous evidence is retained while waiting for resources or feeds.")}</p>}
        {!!data?.scan_attempt?.consecutive_interruptions && !data.running && <p className="help">{tr("连续 ", "Consecutive incomplete scans: ")}{data.scan_attempt.consecutive_interruptions}{tr(" 次扫描未完成。请先核对上方原因；自动重试不早于 ", ". Check the cause above. Automatic retry no earlier than ")}{time(data.scan_attempt.retry_at)}{tr("，问题解决后也可以点击“重新扫描”。", ". Rescan manually after recovery.")}</p>}
        {data && <details className="scan-capacity" key={capacityWarning(data.snapshot_capacity)} open={!!capacityWarning(data.snapshot_capacity)}>
          <summary>{tr("漏洞快照容量", "Vulnerability snapshot size ")}{capacityWarning(data.snapshot_capacity) ? tr(" · 需要核对", " · Check required ") : ""}</summary>
          <CapacityDetails value={data.snapshot_capacity} />
        </details>}
      </div>
      <Panel
        className="remediation"
        title={tr("修复清单", "Remediation list")}
        action={
          <button className="btn subtle" onClick={exportReport}>
            <DownloadSimpleIcon />
            {tr("导出原始证据", "Export raw evidence")}
          </button>
        }
      >
        {data?.kernel_gap && <p className="help" role="status">{tr("运行内核未核对：正在运行的内核没有与安全公告比对，这份清单不包含内核漏洞。请按发行版公告更新内核并重启。", "Running kernel not checked against advisories. Kernel vulnerabilities are missing from this list. Follow distribution advisories, update the kernel and reboot.")}</p>}
        <UncheckedPrograms rows={data?.unchecked_programs} />
        <div className="toolbar">
          <div className="segmented" role="group" aria-label={tr("清单的排列方式", "List arrangement")}>
            <button className={view === "software" ? "active" : ""} aria-pressed={view === "software"} onClick={showSoftware}>{tr("按软件看", "By software")}</button>
            <button className={view === "findings" ? "active" : ""} aria-pressed={view === "findings"} onClick={() => filterKnown("pending", false)}>{tr("按漏洞看", "By vulnerability")}</button>
          </div>
          <span className="help">{view === "software" ? tr("一行是一次更新能解决的全部漏洞。", "Each row is everything one update settles.") : tr("一行是一条漏洞，可按状态、原因和级别筛选。", "Each row is one vulnerability. Filter by status, reason and severity.")}</span>
        </div>
        {view === "software" ? (
          <SoftwareList api={api} revision={revision} complete={data?.state === "ready"} onOpen={(key) => filterKnown("pending", false, key)} />
        ) : (
          <>
        {runtimeID && <div className="evidence-summary"><strong>{tr("当前列表限定为所选运行组件", "Filtered to selected runtime component")}</strong><p>{tr("完整实例与版本证据可在漏洞详情中查看。", "See vulnerability details for full instance and version evidence.")}</p><button className="btn subtle" onClick={() => { setRuntimeID(""); setPage(1); const p = routeParams(); p.delete("runtime"); history.replaceState(null, "", `#vulnerabilities${p.size ? "?" + p.toString() : ""}`); }}>{tr("取消组件筛选", "Clear component")}</button></div>}
        {software && <div className="evidence-summary"><strong>{softwareName ? tr("只看 {0} 的漏洞", "Only findings of {0}", softwareName) : tr("只看所选软件的漏洞", "Only findings of the selected software")}</strong><button className="btn subtle" onClick={() => filterKnown("pending", false)}>{tr("查看全部漏洞", "Show all findings")}</button></div>}
        <div className="toolbar" aria-label={tr("在野利用筛选", "KEV filter")}>
          {(kevOnly || !!data?.counts.kev) && (["repair", "suspected", "awaiting", "undetermined"] as const).map((work) => (
            <button key={work} className="btn subtle" aria-pressed={kevOnly && status === `work:${work}`} onClick={() => filterKnown(`work:${work}`, true)}>KEV · {workLabels[work]}</button>
          ))}
          <button className="btn subtle" aria-pressed={kevOnly && !status} onClick={()=>filterKnown("",true)}>{tr("全部 KEV（含历史）", "All KEV incl. history")}</button>
          {kevOnly && <button className="link-btn" onClick={()=>filterKnown(runtimeID ? "" : "pending",false)}>{tr("取消 KEV 筛选", "Clear KEV filter")}</button>}
        </div>
        {kevOnly && <p className="help" role="status">{tr("当前仅显示 KEV · ", "Showing KEV only · ")}{filterLabel(status) || (status ? tr("按工作状态筛选", "Filter by work status") : tr("含已移除和已排除对象", "Include removed and excluded"))}{tr("，", ", ")}{data && !result.error ? tr("{0} 个匹配对象", "{0} matching targets", data.total) : tr("数量待核实", "Count unknown")}{tr("。入选目录是其他环境已有利用记录，不能证明本机已遭入侵。", ". KEV indicates exploitation elsewhere. Local compromise is not established.")}</p>}
        <div className="toolbar">
          <label className="search">
            <MagnifyingGlassIcon />
            <input
              aria-label={tr("搜索漏洞、组件或公告", "Search vulnerabilities, components or advisories")}
              placeholder={tr("搜索 CVE、组件或公告…", "Search CVE, component or advisory…")}
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </label>
          <select
            aria-label={tr("适用性状态", "Applicability")}
            value={status}
            onChange={(e) => {
              setStatus(e.target.value);
              setReason("");
              setPage(1);
            }}
          >
            <option value="pending">{tr("待处理工作（", "Pending work (")}{data?.counts.pending_work ?? "—"}{tr("）", ")")}</option>
            {(["repair", "suspected", "awaiting", "undetermined"] as const).map((work) => (
              <option value={`work:${work}`} key={work}>{workLabels[work]}{tr("（", " (")}{data?.work_counts?.[work] ?? "—"}{tr("）", ")")}</option>
            ))}
            <option value="archived">{tr("人工接管（", "Manually tracked (")}{data?.counts.manual_archived ?? "—"}{tr("）", ")")}</option>
            <option value="version_excluded_runtime_pending">{tr("元数据版本已排除 · 运行待核验", "Metadata excluded · Runtime pending")}</option>
            <option value="actionable">{tr("全部风险线索（含接管）", "All signals incl. manual")}</option>
            <option value="">{tr("全部适用性", "All applicability")}</option>
            {Object.entries(statuses).map(([k, v]) => (
              <option value={k} key={k}>
                {v}
              </option>
            ))}
          </select>
          <select
            aria-label={tr("核验原因", "Check reason")}
            value={reason}
            onChange={(e) => {
              setReason(e.target.value);
              if (e.target.value) setStatus("unknown");
              setPage(1);
            }}
          >
            <option value="">{tr("全部核验原因", "All reasons")}</option>
            {Object.entries(reasons)
              .filter(([key]) => key !== "upstream_match")
              .map(([key, label]) => (
                <option key={key} value={key}>
                  {label}{tr("（", " (")}{data?.reason_counts?.[key] || 0}{tr("）", ")")}
                </option>
              ))}
          </select>
          <select
            aria-label={tr("匹配路径", "Match path")}
            value={path}
            onChange={(e) => {
              setPath(e.target.value);
              setPage(1);
            }}
          >
            <option value="">{tr("全部路径", "All paths")}</option>
            {Object.entries(paths).map(([k, v]) => (
              <option value={k} key={k}>
                {v}
              </option>
            ))}
          </select>
          <select
            aria-label={tr("漏洞严重程度", "Vulnerability severity")}
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value);
              setPage(1);
            }}
          >
            <option value="">{tr("全部级别", "All severities")}</option>
            <option value="critical">{tr("严重", "Critical")}</option>
            <option value="high">{tr("高风险", "High")}</option>
            <option value="medium">{tr("中风险", "Medium")}</option>
            <option value="low">{tr("低风险", "Low")}</option>
            <option value="unknown">{tr("未定级", "Unrated")}</option>
          </select>
        </div>
        <SettledSearchNotice value={data?.settled_match} />
        {data?.items.length ? (
          <div className="table-wrap">
            <table className="vuln-table">
              <thead>
                <tr>
                  <th>{tr("优先级 / 漏洞", "Priority / vulnerability")}</th>
                  <th>{tr("组件与版本", "Component and version")}</th>
                  <th>{tr("判断", "Assessment")}</th>
                  <th>{tr("建议动作", "Recommended action")}</th>
                  <th>{tr("证据", "Evidence")}</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((f) => {
                  const isOpen = opened.has(f.id);
                  const severityText = (
                          {
                            critical: tr("严重", "Critical"),
                            high: tr("高风险", "High"),
                            medium: tr("中风险", "Medium"),
                            low: tr("低风险", "Low"),
                            unknown: tr("未定级", "Unrated"),
                          } as Record<string, string>
                        )[f.severity];
                  return (
                    <Fragment key={f.id}>
                      <tr className={isOpen ? "is-open" : ""}>
                        <td>
                          <div className="vuln-id">
                            <span className="priority-score">{f.priority}</span>
                            <div>
                              <strong>{advisoryName(f)}</strong>
                              {advisoryName(f) !== f.vulnerability && <small>{f.vulnerability}</small>}
                              <small>
                                {f.kev ? tr("KEV · 已有在野利用", "KEV · Exploited in the wild") : paths[f.path]}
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
                              {judgement(f, data.work_classes?.[f.id])}
                            </Pill>
                            <Pill level={f.severity}>{severityText}</Pill>
                          </div>
                        </td>
                        <td>
                          <span className="vuln-next">
                            {nextAction(f.next_action || f.remediation)}
                          </span>
                        </td>
                        <td className="vuln-actions">
                          <button
                            className="btn subtle"
                            onClick={() => setSelected(f.id)}
                          >
                            {tr("查看详情", "View details")}
                            <ArrowUpRightIcon />
                          </button>
                          <button
                            className="icon-btn vuln-more-btn"
                            aria-expanded={isOpen}
                            aria-label={isOpen ? tr("收起这一条的细节", "Collapse details") : tr("展开这一条的细节", "Expand details")}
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
                                <h4>{tr("为什么这样判断", "Why this assessment")}</h4>
                                <div className="vuln-more-list">
                                  {f.record_kind === "advisory" && (
                                    <p>{tr("安全公告 · 未列 CVE", "Advisory · No CVE")}</p>
                                  )}
                                  {f.subject_kind && (
                                    <p>
                                      {f.subject_kind === "application_installation"
                                        ? tr("独立应用依赖", "Application dependency")
                                        : f.subject_kind === "source_runtime"
                                          ? tr("独立运行组件", "Running components")
                                          : f.subject_kind === "running_kernel"
                                            ? tr("当前运行内核", "Running kernel")
                                            : f.status === "removed"
                                              ? tr("历史安装包", "Historical package")
                                              : tr("已安装包", "Installed package")}
                                      {f.runtime_disposition
                                        ? " · " +
                                          (runtimeDispositions[f.runtime_disposition] ||
                                            f.runtime_disposition)
                                        : ""}
                                    </p>
                                  )}
                                  {!!f.runtime_members?.length && (
                                    <p>
                                      {tr("{0} 条安装与版本记录", "{0} installation and version records", f.runtime_members.length)}
                                      {f.unassessed_runtime_ids?.length
                                        ? tr(" · 另有 {0} 个安装待核验", " · {0} more installations unverified", f.unassessed_runtime_ids.length)
                                        : ""}
                                    </p>
                                  )}
                                  {f.binary_packages &&
                                    f.binary_packages.length > 1 && (
                                      <details>
                                        <summary>
                                          {tr("{0} 个二进制包", "{0} binary packages", f.binary_packages.length)}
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
                                  {f.runtime_stale && <p>{tr("等待重启确认", "Awaiting restart")}</p>}
                                  {f.app_installation_id && (
                                    <p className="mono wrap-anywhere">
                                      {f.app_installation_path}
                                    </p>
                                  )}
                                  {f.disk_assessment === "not_affected" &&
                                    f.status === "unknown" && (
                                      <p>{tr("元数据版本已排除 · 运行待核验", "Metadata excluded · Runtime pending")}</p>
                                    )}
                                  {data.work_reviews?.[f.id]?.work_state ===
                                    "archived" && (
                                    <p>{tr("人工接管中 · 风险判断保留", "Tracked manually · Risk retained")}</p>
                                  )}
                                  {f.pending_kernel_version && (
                                    <p>
                                      {tr("修复内核已安装 ·", "Fixed kernel installed · ")}{" "}
                                      {f.kernel_restart_ready
                                        ? tr("待整机重启", "Reboot pending")
                                        : tr("待核对启动项", "Check boot entry")}
                                    </p>
                                  )}
                                  {f.needs_revalidation && (
                                    <p>
                                      {tr("上次", "Previously ")}
                                      {statuses[f.last_confirmed_status || ""] ||
                                        tr("存在风险", "At risk")}{" "}
                                      {tr("· 仍待复核", "· Review pending")}
                                    </p>
                                  )}
                                  {f.reason_code && reasons[f.reason_code] && (
                                    <p>{reasons[f.reason_code]}</p>
                                  )}
                                </div>
                              </div>
                              <div>
                                <h4>{tr("怎么修", "Remediation")}</h4>
                                <div className="vuln-more-list">
                                  <p>{nextAction(f.next_action || f.remediation)}</p>
                                  {f.fixed_version && (
                                    <p>{tr("修复版本 ", "Fixed version ")}{f.fixed_version}</p>
                                  )}
                                  {f.subject_kind !== "running_kernel" && (
                                    <p>
                                      {tr("{0} 个直接运行资产 · ", "{0} directly running assets · ", f.direct_asset_ids?.length || 0)}{tr("{0} 个间接依赖", "{0} indirect dependencies", f.indirect_asset_ids?.length || 0)}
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
            title={result.loading ? tr("正在读取…", "Loading…") : result.error || !data ? tr("暂时无法读取记录", "Records unavailable") : tr("当前筛选下没有记录", "No matching records")}
            detail={
              data?.state === "ready" && !result.error
                ? tr("可以切换到需要核验、版本不受影响或其他匹配路径。", "Try unverified, unaffected or another match path.")
                : tr("来源尚未完整更新；没有记录不等于系统没有漏洞。", "Feeds incomplete. Empty results cannot rule out vulnerabilities.")
            }
          />
        )}
        <Pager page={page} total={data?.total || 0} onPage={setPage} />
          </>
        )}
        <section className="vuln-notes" aria-label={tr("本轮核对范围", "What this scan covered")}>
          <h3>{tr("本轮核对范围", "What this scan covered")}</h3>
        {data?.record_counts && <p className="help">{tr("本轮涉及 ", "This scan includes ")}{data.record_counts.cves}{tr(" 个 CVE、", " CVEs, ")}{tr("{0} 份未列 CVE 的安全公告及 ", "{0} security advisories without CVEs and ", data.record_counts.security_advisories)}{tr("{0} 份其他公告，共 ", "{0} other advisories, across ", data.record_counts.other_advisories)}{tr("{0} 个核验对象。多个对象可能关联同一 CVE。", "{0} targets. Multiple targets may share one CVE.", data.record_counts.risk_objects)}</p>}
        {!!data?.record_counts?.unchecked_components&&<p className="help">{tr("另有 ", "Plus ")}{tr("{0} 个组件覆盖缺口，", "{0} component coverage gaps, ", data.record_counts.unchecked_components)}{tr("{0} 条组件与公告的适用性尚未判定。包含重复 CVE，不能与漏洞数量相加。", "{0} applicability checks pending. Counts may overlap. Do not add to vulnerability totals.", data.record_counts.unassessed_component_advisory_pairs||0)}</p>}
        {!!data?.counts.needs_revalidation&&<p className="help">{tr("{0} 个对象含上次受影响或疑似受影响、尚未重新确认的记录，继续列入待处置；与待核验计数可能重叠。", "{0} targets still pending due to previous confirmed or potential risk. May overlap with pending checks.", data.counts.needs_revalidation)}</p>}
        <div className="toolbar">
          {!!data?.general_coverage_counts?.total ? <span className="help">{tr("通用检查 ", "General checks: ")}{data.general_coverage_counts.total}{tr(" 项 · 已核对 ", " · Checked ")}{data.general_coverage_counts.checked || 0}{tr(" · 待核验 ", " · Unverified ")}{data.general_coverage_counts.unchecked || 0}{tr(" · 有缺口 ", " · Gaps ")}{data.general_coverage_counts.checked_with_gaps || 0}{tr(" · 部分完成 ", " · Partial ")}{data.general_coverage_counts.partial || 0}</span> : !!data?.general_unchecked && <Pill level="medium">{tr("{0} 条通用覆盖记录未核对完成", "{0} general checks incomplete", data.general_unchecked)}</Pill>}
          {!!data?.kernel_assessment_counts?.affected && <Pill level="high">{tr("运行内核：", "Running kernel: ")}{tr("{0} 条受影响记录", "{0} affected records", data.kernel_assessment_counts.affected)}</Pill>}
          {!!data?.kernel_assessment_counts?.default_affected && <Pill level="high">{tr("默认启动项：", "Default boot: ")}{data.kernel_assessment_counts.default_affected}{tr(" 条版本风险", " version risks")}</Pill>}
          {!!data?.kernel_assessment_counts?.unassessed && <Pill level="medium">{tr("{0} 条内核公告尚未判定", "{0} kernel advisories unverified", data.kernel_assessment_counts.unassessed)}</Pill>}
          <button className="link-btn" onClick={() => { const panel = document.getElementById("scan-evidence") as HTMLDetailsElement | null; if (panel) { panel.open = true; panel.scrollIntoView({block:"start"}); } }}>{tr("查看本轮覆盖与情报来源", "View coverage and feeds")}</button>
        </div>
        <SettledPackages api={api} revision={revision} summary={data?.settled_packages} />
        {!!data?.target_coverage_counts?.total ? (
          <TargetCoverage api={api} version={version} revision={revision} counts={data.target_coverage_counts} reasons={data.target_review_counts} />
        ) : data?.target_coverage_counts ? <p className="help">{tr("本轮暂无可逐项核对的目标记录，请查看通用检查和情报来源。", "No individual target records yet. Check general coverage and sources.")}</p> : !!data?.coverage_counts?.total && <p className="help">{tr("共 ", "Total ")}{tr("{0} 条覆盖记录，包含通用检查。当前服务没有单独提供目标数量，请核对服务版本。", "{0} coverage records including general checks. Service does not report a separate target count. Check version.", data.coverage_counts.total)}</p>}
        </section>
      </Panel>
      <details id="scan-evidence" className="vuln-sources" onToggle={event => setShowEvidence(event.currentTarget.open)}>
        <summary>
          {tr("情报来源与覆盖 ·", "Feeds and coverage · ")}{" "}
          {data?.source_counts?.available ?? data?.sources?.filter(s => s.state === "ready" || s.state === "imported").length ?? "—"}
          /{data?.source_counts?.total ?? data?.sources?.length ?? "—"}{tr(" 可用 · AI 本轮 ", " available · AI this scan: ")}{data?.ai_calls ?? "—"}{tr(" 次 / 等待 AI 分析 ", " calls / Pending AI: ")}{data?.ai_pending ?? "—"}{tr(" 条", " records")}
          {data?.ai_pending_batches
            ? data.ai_estimated_minutes > 0
              ? tr("（{0} 批；按本轮预计间隔和模型额度估算约 {1}，后续退避、共享竞争和新公告会改变时间）", " ({0} batches, about {1} at current intervals and quota. Backoff, contention and new advisories may change this.)", data.ai_pending_batches, data.ai_estimated_minutes < 60 ? tr("{0} 分钟", "{0} min", data.ai_estimated_minutes) : tr("{0} 小时", "{0} h", Math.ceil(data.ai_estimated_minutes / 60)))
              : tr("（{0} 批；等待模型服务可用后估算时间）", " ({0} batches. Estimate pending model availability.)", data.ai_pending_batches)
            : ""}
        </summary>
        {data?.kernel && <details><summary>{tr("运行与启动内核 · ", "Running and boot kernels · ")}{data.kernel.release || tr("未采集", "Not collected")} · {data.kernel_assessment_counts?.unassessed ? tr("{0} 条公告尚未判定适用性", "{0} advisories with unknown applicability", data.kernel_assessment_counts.unassessed) : (data.kernel_assessment_counts?.affected||0)>0 ? tr("{0} 条版本受影响记录", "{0} affected version records", data.kernel_assessment_counts!.affected) : tr("查看公告核验与覆盖", "View checks and coverage")}</summary>
          <p>{tr("运行内核公告记录：版本受影响 ", "Running kernel advisories: affected ")}{data.kernel_assessment_counts?.affected||0}{tr("，待核验 ", ", unverified ")}{data.kernel_assessment_counts?.unknown||0}{tr("，已有不受影响证据 ", ", evidence of unaffected version ")}{data.kernel_assessment_counts?.not_affected||0}{tr("。没有记录不表示已排除漏洞。", ". Empty records cannot rule out vulnerabilities.")}</p>
          <p>{data.kernel.state==="verified"?tr("运行身份已核验", "Runtime identity verified"):tr("运行身份待核验", "Runtime identity unknown")} · {data.kernel.architecture || tr("架构未知", "Unknown architecture")} · {recordText(data.kernel.detail)}</p>
          <p>{tr("默认启动：", "Default boot: ")}{data.kernel.default_release || tr("未知", "Unknown")}{tr("（", " (")}{data.kernel.default_state==="verified"?tr("配置与包归属已核对", "Configuration and ownership verified"):tr("待核验", "Pending verification")}{tr("）。", ").")}{recordText(data.kernel.boot_detail)}</p>
          {data.kernel.boot_audit&&<p>{tr("本地启动残留核验：", "Local boot artefacts: ")}{data.kernel.boot_audit.state==="complete"?tr("范围内读取完整", "In-scope read complete"):tr("有未核验范围", "Unverified areas")} · {recordText(data.kernel.boot_audit.detail)}{tr("。", ".")}{data.kernel.boot_audit.exclusions.map((t) => recordText(t)).join(tr("；", "; "))}</p>}
          {!!data.kernel_assessment_counts?.default_affected&&<p><Pill level="high">{tr("默认启动项有版本风险", "Default boot version risk")}</Pill>{tr(" 当前未运行的默认内核关联 ", " Inactive default kernel linked to ")}{tr("{0} 条受影响公告；下次重启可能回到旧版本。", "{0} affected advisories. Reboot could load old code.", data.kernel_assessment_counts.default_affected)}</p>}
          {!!data.kernel_assessment_counts?.default_needs_revalidation&&<p>{tr("默认启动内核还包含 ", "Default kernel also has ")}{data.kernel_assessment_counts.default_needs_revalidation}{tr(" 条历史风险待复核。", " historical risks pending review.")}</p>}
          <p>Livepatch{tr("：", ": ")}{data.kernel.livepatch==="none_observed"?tr("未观测到补丁项", "No patch entry seen"):data.kernel.livepatch==="present_unverified"?tr("存在补丁项，具体修复效果未验证", "Patch entries present. Effect unverified."):tr("未核验", "Unverified")}</p>
          {data.kernel.images?.map(image=><p key={image.release}><code>{image.release}</code> · {image.package?image.package.name+" "+image.package.version:tr("无可确认 RPM 归属，风险未知", "RPM ownership unknown. Risk undetermined. ")}{image.boot_entry?tr(" · 启动菜单引用", " · Boot menu references "):""}</p>)}
          <small>{tr("安装新内核不等于当前内核已切换；运行内核与磁盘包分别核验。观测时间 ", "Installing a kernel does not switch the running kernel. Disk packages and runtime are checked separately. Observed ")}{time(data.inventory_time)}</small>
        </details>}
        {showEvidence && version && !matched && <p role="status">{metadata.error || tr("正在读取对应扫描的来源证据…", "Loading feed evidence for this scan…")}{metadata.error && <button className="btn subtle" onClick={() => {result.retry(); metadata.retry();}}>{tr("重新读取", "Reload")}</button>}</p>}
        {showEvidence && !!data?.coverage?.length && <div className="coverage-notes">{Array.from(coverageGroups.values()).map((c, i) => <details key={i}><summary><strong>{recordText(c.component)} · {c.state === "checked" ? tr("已核对来源", "Checked feeds") : tr("未核对完成", "Incomplete")}</strong>{tr("：", ": ")}{recordText(c.detail)}{tr("（", " (")}{tr("{0} 条覆盖记录）", "{0} coverage records)", c.items.length)}</summary><ul>{c.items.map((item, j) => <li key={j}>{item.version || tr("版本未知", "Unknown version")} · {tr("{0} 条来源记录", "{0} source records", item.records)}</li>)}</ul></details>)}</div>}
        {data?.warnings?.length ? (
          <ul className="coverage-notes">
            {[...new Set(data.warnings)].map((w) => (
              <li key={w}>{recordText(w)}</li>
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
                {tr("检索 ", "Retrieved ")}{time(s.retrieved_at)}{tr(" · 校验 ", " · Verified ")}{time(s.checked_at)}
              </small>
              {s.detail && <p>{recordText(s.detail)}</p>}
              <a href={safeURL(s.url)} target="_blank" rel="noreferrer">
                {tr("查看来源", "View source")}
              </a>
            </div>
          ))}
        </div>
        <p className="help">
          {tr("按源码包与 CVE 聚合，原始二进制包结论保留在详情与导出。全部网卡绑定尚未证明公网可达；疑似判断目前要求实际运行证据，仅被 cron 或脚本间歇调用的组件可能不进入疑似状态。", "Grouped by source package and CVE. Binary assessments remain in details and exports. Binding all interfaces does not prove public reachability. Possible matches require runtime evidence and may omit intermittent jobs.")}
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
    work_class?: string;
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
      title={tr("漏洞详情", "Vulnerability details")}
      description={tr("适用性、修复方案与本次检索证据", "Applicability, remediation and evidence")}
      drawer
    >
      <div className="drawer-body">
        <ErrorBox message={error || copyError} />
        <EvidenceReadNotice value={data?.evidence_read} />
        {f && (
          <>
            <div className="detail-title">
              <Pill level={f.status==="removed"?"info":f.severity}>{judgement(f, data?.work_class)}</Pill>
              <h2>{advisoryName(f)}</h2>
              {f.record_kind==="advisory"&&<p>{tr("这是一份未列出 CVE 的发行版安全公告，单独计数。", "Distribution advisory without a CVE. Counted separately.")}</p>}
              <p>{recordText(f.summary)}</p>
              {!!f.runtime_members?.length && <p className="help">{tr("这是按漏洞汇总的安装视图。单独修复时，请先进入下方对应安装的判断与处置。", "Grouped installation view. Select an installation below to review and act individually.")}</p>}
              {f.status!=="removed"&&<AnalyzeButton
                api={api}
                subject={{ kind: "vulnerability", id: f.id }}
                onStarted={close}
                className="btn primary"
                label={f.runtime_members?.length ? tr("AI 分析此汇总范围", "Analyse this group with AI") : tr("AI 修复方案", "AI repair plan")}
              />}
            </div>
            {(f.app_installation_id || f.reason_code === "legacy_app_subject") && data?.work_review && <VulnerabilityWork key={f.id} id={f.id} value={data.work_review} api={api} revision={data.revision} legacy={f.reason_code === "legacy_app_subject"} changed={() => { setTick((t) => t + 1); onWorkChanged?.(); }} />}
            <div className="evidence-summary">
              <strong>{recordText(f.reason)}</strong>
              {f.source_verification === "official_only" && <p className="muted">{tr("版本结论依据为官方公告；本轮 NVD 交叉核对未完成。实际运行状态和复测证据仍单独校验。", "Official advisory used. NVD cross-check incomplete. Runtime and retest evidence checked separately.")}</p>}
              {f.source_verification === "secondary_unmapped" && <p className="muted">{tr("NVD 已查询，但尚无此问题可比较的适用性记录；当前版本结论使用官方公告依据。", "No comparable NVD applicability record. Assessment based on official advisory.")}</p>}
              {f.pending_kernel_version&&<p>{tr("磁盘修复内核：", "Fixed kernel on disk: ")}{f.pending_kernel_version}{tr("。当前仍按运行版本保留风险，整机重启并复扫后才能确认切换。", ". Running version still at risk. Reboot and rescan to confirm.")}</p>}
              {f.needs_revalidation&&<p>{tr("上次判断：", "Previous assessment: ")}{statuses[f.last_confirmed_status||""]||tr("存在风险", "At risk")}{tr("，本轮证据不足，仍保留待处置。", ". Insufficient new evidence. Still pending. ")}{f.last_confirmed_at&&tr(" 最后确认时间：", " Last confirmed: ")+time(f.last_confirmed_at)}</p>}
              {f.legacy_runtime && <p>{tr("旧契约原记录：", "Legacy record: ")}{statuses[f.legacy_runtime.status] || f.legacy_runtime.status} · {time(f.legacy_runtime.recorded_at)}{tr("。", ".")}{recordText(f.legacy_runtime.reason)}{tr("。该历史记录没有独立安装的完整身份，不能继承其他安装的新结论。", ". Incomplete installation identity prevents inheriting conclusions from other installations.")}</p>}
              {!!f.app_location_candidates?.length && <details><summary>{tr("同一根环境中的新安装位置候选", "Possible new paths under the same root")}</summary><p>{tr("这些关系只用于核对位置变更，不表示原安装已移除或修复。最多显示 16 个候选。", "Path review only. Removal or remediation unverified. Up to 16 candidates.")}</p>{f.app_location_candidates.map((candidate) => <div className="receipt" key={candidate.installation_id}><p className="mono wrap-anywhere">{candidate.path} · {candidate.version}</p>{candidate.environment_ids.map((environment) => <a key={environment} className="link-btn" href={`#assets?view=environments&id=${encodeURIComponent(environment)}`}>{tr("核对新位置的实际证据", "Check new location evidence")}<ArrowUpRightIcon size={15} /></a>)}</div>)}</details>}
              <p>
                {f.reason_code==="package_removed"?tr("软件包已从本机卸载。容器、备份和手工复制的同名文件不在核对范围内。", "The package is no longer installed. Containers, backups and manually copied files were not checked."):f.status==="removed"?tr("这是明确版本对象的本地移除判断，未认证救援镜像或整机安全。", "Confirms local removal of a specific version only. Rescue images and host safety unverified."):f.runtime_stale
                  ? tr("关联进程仍可能使用升级前代码，需要重启并复扫确认。", "Linked processes may still use old code. Restart and rescan.")
                  : tr("这是版本与条件判断；当前记录本身不表示攻击已在本机发生。", "Version and condition assessment only. Local exploitation is unconfirmed.")}
              </p>
            </div>
            {!!data?.verification_coverage?.length && (
              <details>
                <summary>{tr("本目标的覆盖与验证依据", "Target coverage and verification")}</summary>
                {data.verification_coverage.map((c) => (
                  <p key={c.id}>
                    <strong>
                      {c.component} {c.version} ·{" "}
                      {c.state === "checked" ? tr("本轮已核对", "Checked this scan") : tr("未核对完成", "Incomplete")}
                    </strong>
                    <br />
                    {recordText(c.detail)}
                    <br />
                    <small>
                      {tr("采集 ", "Collected ")}{time(c.collected_at)} ·{" "}
                      {c.source_hashes?.length || 0}{tr(" 份来源回执", " source receipts")}
                    </small>
                  </p>
                ))}
              </details>
            )}
            <dl className="detail-facts">
              <div>
                <dt>{tr("组件", "Component")}</dt>
                <dd>
                  {f.component} · {f.ecosystem}
                </dd>
              </div>
              <div>
                <dt>{tr("优先级", "Priority")}</dt>
                <dd>{f.priority} / 100</dd>
              </div>
              <div>
                <dt>{f.status==="removed"?tr("原安装版本", "Previous version"):tr("安装版本", "Installed version")}</dt>
                <dd>{f.installed_version}</dd>
              </div>
              {f.subject_kind&&<div><dt>{tr("核验对象", "Target")}</dt><dd>{f.subject_kind==="application_installation"?tr("独立应用依赖安装", "App dependency installation"):f.subject_kind==="source_runtime"?(f.runtime_subject_key?tr("独立运行安装", "Standalone runtime"):tr("运行安装汇总", "Runtime summary")):f.subject_kind==="running_kernel"?tr("当前运行内核", "Running kernel"):f.status==="removed"?tr("历史安装软件包", "Historical package"):tr("已安装软件包", "Installed package ")}{f.runtime_disposition?" · "+(runtimeDispositions[f.runtime_disposition]||f.runtime_disposition):""}</dd></div>}
              {f.app_installation_id&&<><div><dt>{tr("安装位置", "Install path")}</dt><dd className="mono wrap-anywhere">{f.app_installation_path}</dd></div><div><dt>{tr("元数据版本判断", "Metadata assessment")}</dt><dd>{f.disk_assessment==="not_affected"?tr("原公告范围已排除此元数据版本", "Advisory excludes metadata version"):f.disk_assessment==="affected"?tr("元数据版本命中公告", "Metadata version in range"):tr("仍需核验", "Verification needed")}</dd></div><div><dt>{tr("运行状态", "Runtime status")}</dt><dd>{f.runtime_assessment==="stale"?tr("旧关联实例尚未排除", "Old linked instances not ruled out"):tr("运行代码及搜索路径未完整核验", "Running code and search paths incomplete")}</dd></div><div><dt>{tr("所属应用环境", "App environment")}</dt><dd>{f.app_environment_ids?.map((environment)=><a key={environment} className="link-btn" href={`#assets?view=environments&id=${encodeURIComponent(environment)}`}>{tr("查看环境与元数据依据", "View environment evidence")}<ArrowUpRightIcon size={15}/></a>)}</dd></div></>}
              <div>
                <dt>{tr("修复版本", "Fixed version")}</dt>
                <dd>{f.fixed_version || (data?.work_class === "awaiting" ? tr("发行版尚未发布修复", "No distribution fix released yet") : tr("上游尚无可直接匹配版本", "No directly comparable upstream version"))}</dd>
              </div>
              <div>
                <dt>{tr("在野利用", "Known exploitation")}</dt>
                <dd>{f.kev ? tr("已列入 CISA KEV", "Listed in CISA KEV") : tr("未命中已获取的 KEV 目录", "No match in fetched KEV data")}</dd>
              </div>
              <div>
                <dt>EPSS</dt>
                <dd>
                  {f.epss === undefined
                    ? tr("未获取", "Not retrieved")
                    : `${(f.epss * 100).toFixed(2)}%`}
                </dd>
              </div>
              <div>
                <dt>{tr("首次发现", "First seen")}</dt>
                <dd>{time(f.first_seen)}</dd>
              </div>
              <div>
                <dt>{tr("本次复扫", "This rescan")}</dt>
                <dd>{time(f.last_seen)}</dd>
              </div>
            </dl>
            {!!f.runtime_members?.length && <section>
              <h3>{tr("逐安装判断 · ", "Per installation · ")}{tr("{0} 条记录", "{0} records", f.runtime_members.length)}</h3>
              {f.runtime_members.slice(0, 100).map((member) => {
                const component = data?.runtime_evidence?.find((entry) => member.component_ids.includes(entry.component.id))?.component;
                return <div className="condition-row" key={member.id}>
                  <strong className="mono wrap-anywhere">{component?.executable || tr("历史安装 · 当前路径待核对", "Historical · Check current path")}</strong>
                  <p><Pill level={member.status === "not_affected" ? "info" : "medium"}>{statuses[member.status] || member.status}</Pill> · {member.version || tr("版本待核验", "Version unverified")}</p>
                  <p>{recordText(member.reason)}</p>
                  <a className="link-btn" href={`#vulnerabilities?${new URLSearchParams({ id: member.id, ...(member.component_ids.length === 1 ? { runtime: member.component_ids[0] } : {}) })}`}>{tr("查看此安装的判断与处置", "Review and respond for this installation")}<ArrowUpRightIcon size={15} /></a>
                </div>;
              })}
              {f.runtime_members.length > 100 && <p className="muted">{tr("显示前 100 条；可从资产页按安装筛选其余记录。", "First 100 shown. Filter by installation in Assets for more.")}</p>}
              {!!f.unassessed_runtime_ids?.length && <div className="evidence-summary"><strong>{tr("另有 ", "Plus ")}{tr("{0} 个安装尚未完整核验", "{0} installations not fully checked", f.unassessed_runtime_ids.length)}</strong><p>{tr("这些是采集或版本证据缺口，尚不能为它们下该 CVE 的结论。", "Missing collection or version evidence prevents a CVE assessment.")}</p>{f.unassessed_runtime_ids.slice(0, 32).map((runtime, index) => <p key={runtime}><a className="link-btn" href={`#assets?${new URLSearchParams({ view: "runtimes", id: runtime })}`}>{tr("查看待核验安装 ", "View unverified installations ")}{index + 1}<ArrowUpRightIcon size={15} /></a></p>)}</div>}
            </section>}
            {!!f.binary_packages?.length && (
              <details>
                <summary>
                  {tr("二进制包与逐项结论（", "Binary packages and assessments (")}{f.binary_packages.length}{tr("）", ")")}
                </summary>
                {f.binary_packages.map((p) => (
                  <div className="condition-row" key={p.id}>
                    <strong>{p.name}</strong>
                    <p>
                      {p.installed_version} · {statuses[p.status]}
                      {p.runtime_disposition&&" · "+(runtimeDispositions[p.runtime_disposition]||p.runtime_disposition)}
                    </p>
                    <small>{recordText(p.reason)}</small>
                  </div>
                ))}
              </details>
            )}
            {f.previous_status && (
              <p className="help">
                {tr("复扫变化：", "Rescan changes: ")}{statuses[f.previous_status]} → {statuses[f.status]}
              </p>
            )}
            <section className="vuln-remediation">
              <h3>{f.status==="removed"?tr("移除回执", "Removal receipt"):tr("修复与验证", "Remediation and verification")}</h3>
              {f.last_removal&&<div className="evidence-summary"><strong>{f.status==="removed"?tr("本轮移除回执", "Current removal receipt"):tr("历史移除回执 · 当前状态需看本轮判断", "Historical removal receipt · Check current assessment")}</strong><p>{recordText(f.last_removal.scope)}</p><p>{f.last_removal.exclusions.map((t) => recordText(t)).join(tr("；", "; "))}</p><small>{tr("核验时间 ", "Checked ")}{time(f.last_removal.collected_at)}{tr(" · 回执 ", " · Receipt ")}<code>{f.last_removal.proof_id}</code></small></div>}
              {f.next_action && <strong>{nextAction(f.next_action)}</strong>}
              <p>{recordText(f.remediation)}</p>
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
                        setCopyError(tr("复制失败，请手动选择命令文本。", "Copy failed. Select the command manually."));
                      }
                    }}
                  >
                    <CopyIcon />
                    {copied ? tr("已复制", "Copied") : tr("复制升级命令", "Copy upgrade command")}
                  </button>
                  <small>
                    {tr("由可信包名生成；请在维护窗口审核执行。控制台不会自动安装补丁。", "Generated from a trusted package name. Review in a maintenance window. The console does not install automatically.")}
                  </small>
                </>
              )}
              {f.mitigation && (
                <>
                  <h4>{tr("临时缓解建议", "Temporary mitigation")}</h4>
                  <p>{recordText(f.mitigation)}</p>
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
                    ? tr("正在复测…", "Retesting…")
                    : retest
                      ? tr("再复测一次", "Retest again")
                      : tr("我修好了，复测", "Retest my fix")}
                </button>
                <small>
                  {tr("按上面的步骤修完后点这里：东皇钟会重新检查这台服务器上安装和运行的版本，告诉你到底修好没有。通常半分钟到几分钟。", "After applying the fix, recheck installed and running versions. Allow 30 seconds to several minutes.")}
                </small>
              </div>}
            </section>
            {!!data?.runtime_evidence?.length && <section><h3>{tr("独立运行组件与原始依据", "Runtime components and evidence")}</h3>{data.runtime_evidence.map((entry, index) => <details className="reference-card" key={entry.component.evidence_id} open={index === 0 && !entry.historical}><summary>{entry.historical ? tr("历史证据", "Historical evidence") : tr("当前事实", "Current facts")} · {entry.component.component.toUpperCase()} · {entry.component.executable}</summary><RuntimeEvidence component={entry.component} historical={entry.historical} />{entry.current_available && <a className="link-btn" href={`#assets?${new URLSearchParams({ view: "runtimes", id: entry.component.id })}`}>{tr("查看此安装的当前状态", "Current installation state")}<ArrowUpRightIcon size={15} /></a>}</details>)}{(data.runtime_evidence_total || 0) > data.runtime_evidence.length && <p className="muted">{tr("显示前 ", "Showing first ")}{data.runtime_evidence.length}{tr(" 份，共 ", " of ")}{tr("{0} 份运行证据；完整内容保留在导出报告中。", "{0} runtime evidence records. Export for full details.", data.runtime_evidence_total)}</p>}</section>}
            {data?.asset_links?.length ? (
              <section>
                <h3>{tr("直接运行的监听服务", "Direct listeners")}</h3>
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
                          ? tr("本地 Unix 套接字", "Local Unix socket")
                          : a.bind_scope === "loopback"
                            ? tr("仅回环绑定", "Loopback only")
                            : tr("已确认监听绑定，公网可达性尚未验证", "Listener binding confirmed. Public access unverified.")}
                      </small>
                    </div>
                  ))}
                <details>
                  <summary>
                    {tr("间接动态链接依赖（", "Indirect dynamic dependencies (")}
                    {
                      data.asset_links.filter((a) => a.association !== "direct")
                        .length
                    }
                    {tr("）· 不加暴露权重", ") · No exposure weight")}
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
                <h3>{tr("版本与触发条件", "Version and trigger conditions")}</h3>
                {f.conditions.map((c, i) => (
                  <div className="condition-row" key={i}>
                    <Pill level={c.status === "unknown" ? "info" : "medium"}>
                      {
                        (
                          {
                            met: tr("证据支持", "Supported by evidence"),
                            not_met: tr("证据不支持", "Unsupported by evidence"),
                            unknown: tr("待核验", "Pending verification"),
                          } as Record<string, string>
                        )[c.status]
                      }
                    </Pill>
                    <p>{recordText(c.description)}</p>
                  </div>
                ))}
              </section>
            )}
            {f.detection_candidate && (
              <details>
                <summary>{tr("检测特征候选 · 未发布", "Detection candidate · Unpublished")}</summary>
                <p>{recordText(f.detection_candidate)}</p>
                <small>{tr("需要影子验证与管理员审核；没有自动部署规则。", "Shadow validation and administrator review required. No rule deployed automatically.")}</small>
              </details>
            )}
            <section>
              <h3>{tr("公告与检索证据", "Advisories and retrieval evidence")}</h3>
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
                    {tr("发布 ", "Published ")}{time(r.published_at)}{tr(" · 更新 ", " · Updated ")}{time(r.updated_at)}{tr(" · 检索 ", " · Retrieved ")}{time(r.retrieved_at)}
                  </small>
                  {r.excerpt && <p className="source-excerpt">{r.excerpt}</p>}
                  {r.sha256 && <code>SHA256 {r.sha256}</code>}
                </details>
              ))}
            </section>
            <details>
              <summary>{tr("关联资产与原始证据 ID", "Linked assets and evidence IDs")}</summary>
              <p>
                {tr("{0} 个监听资产 · 模型", "{0} listener assets · Model ", f.asset_ids?.length || 0)}{" "}
                {f.model || tr("确定性匹配", "Rule-based match")}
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
      setNotice(tr("扫描设置已保存；可返回工作台立即重新扫描。", "Scan settings saved. Return to the dashboard to rescan."));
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
      setError(tr("文件超过 128 MiB", "File exceeds 128 MiB"));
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
      title={tr("漏洞扫描设置", "Vulnerability scan settings")}
      description={tr("来源访问、周期和离线情报", "Sources, frequency and offline data")}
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
              {tr("启用周期扫描", "Enable scheduled scans")}
            </label>
            <label className="check">
              <input
                type="checkbox"
                checked={options.online}
                onChange={(e) =>
                  setOptions({ ...options, online: e.target.checked })
                }
              />
              {tr("联网更新官方情报与查询实际依赖", "Fetch official feeds and query installed dependencies")}
            </label>
            <label className="check">
              <input
                type="checkbox"
                checked={options.recent_ai}
                onChange={(e) =>
                  setOptions({ ...options, recent_ai: e.target.checked })
                }
              />
              {tr("检索新公告并调用已配置模型分析", "Retrieve new advisories for configured AI analysis")}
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
              {tr("允许公共 DoH 解析兜底（默认关闭）", "Allow public DoH fallback (off by default)")}
            </label>
            <p className="help">
              {tr("开启后，系统 DNS 失败或返回非公网地址时，会向 Cloudflare / Google 发送情报域名查询；企业环境请先核对 DNS 策略。关闭时可配置系统 DNS 或导入离线情报。", "Cloudflare or Google may receive feed domain queries if system DNS fails or returns a non-public address. Review DNS policy first. Alternatives: system DNS or offline import.")}
            </p>
            <label>
              {tr("自动复扫间隔（分钟）", "Automatic interval (minutes)")}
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
              {tr("AI 复用设置页的模型与外发授权，只发送组件、版本、脱敏证据 ID 和检索文本。仅为补充公告研判时，默认至少间隔 30 分钟；没有进展会逐步退回常规扫描周期。模型不可用时不为该队列加速扫描。", "Uses existing model and outbound permissions. Sends components, versions, masked evidence IDs and retrieved text. Catch-up scans normally wait at least 30 minutes and back off without progress. Model outages do not accelerate the queue.")}
            </p>
            <button className="btn primary" disabled={busy} onClick={save}>
              {tr("保存扫描设置", "Save scan settings")}
            </button>
            <section className="vuln-import">
              <h3>
                <UploadSimpleIcon />
                {tr("离线导入发行版情报", "Import distribution data offline")}
              </h3>
              <p>
                {tr("Ubuntu 使用对应版本的 Canonical OVAL .xml.bz2；Debian 使用 Security Tracker JSON。导入后关闭联网并复扫。", "Use matching Canonical OVAL .xml.bz2 for Ubuntu or Security Tracker JSON for Debian. Disable network updates and rescan.")}
              </p>
              <label>
                {tr("选择情报文件", "Select file")}
                <input
                  type="file"
                  accept=".bz2,.json"
                  disabled={busy}
                  onChange={(e) => importFile(e.target.files?.[0])}
                />
              </label>
              <small>
                {tr("验证发行版与解析格式，最多 128 MiB；文件保留导入来源标记。", "Distribution and format checked. Max 128 MiB. Import origin retained.")}
              </small>
            </section>
          </>
        )}
        {(busy || notice) && (
          <p role="status">{busy ? tr("正在保存或验证情报文件…", "Saving or checking file…") : notice}</p>
        )}
      </div>
    </Modal>
  );
}
