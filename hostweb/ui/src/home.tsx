import { tr, labelsForUI, locale } from "./language";
import { recordText } from "./record-text";
import { useMemo, useState } from "react";
import { ArrowRightIcon } from "@phosphor-icons/react";
import type { API } from "./api";
import { useResource } from "./api";
import { ErrorBox, Modal, sourceName, time } from "./components";
import { HomeExecutionStatus } from "./execution_status";
import { programList } from "./audit_programs";
import type { Attention, AttentionItem, Block, Summary, TodayGroup } from "./types";
import "./simple.css";

// The first screen answers three questions and nothing else:
//   is it okay, what did it do for me, is there anything I should look at.
//
// Two rules govern every word here:
//   1. Missing data is never rendered as safety. If the state has not been
//      read yet, the screen says so instead of showing a green verdict.
//   2. An open alert is not completed work. The timeline says what was
//      blocked and what is still waiting for the user, separately.
//   3. Nothing on this screen is a made-up number. The coverage ring counts
//      the planes the host itself reports, and says so.

type Props = {
  data?: Summary;
  enable: () => void;
  api: API;
  revision: number;
  refresh: () => void;
  openAlert: (id: string) => void;
  now: number;
  go: (p: string) => void;
  live: boolean;
  snapshotPending?: boolean;
};

const plainKind: Record<string, string> = labelsForUI(() => ({
  ssh_bruteforce: tr("有人在猜你服务器的密码", "Possible SSH password guessing"),
  ssh_success_after_failures: tr("输了多次密码之后，有人登上来了", "Successful login after repeated failures"),
  ssh_spray: tr("有人拿很多账号在试密码", "Password attempts across multiple accounts"),
  web_probe: tr("有人在试探你的网站", "Possible web probing"),
  web_honeypot: tr("访问日志记录了诱饵路径请求", "A decoy path appeared in the access log"),
  web_recon: tr("网站路径访问异常，需结合证据核对", "Unusual web request path. Review the evidence."),
  web_login_failure: tr("有人在猜网站后台的密码", "Possible password guessing on a web admin page"),
  web_login_after_failures: tr("有人猜了很多次网站密码之后，被放行了", "A web login let someone in after repeated guesses"),
  web_error_burst: tr("你的网站突然出现大量出错", "Web errors spiked"),
  port_scan: tr("有人在扫你的服务器开放了哪些端口", "Possible port scan"),
  service_connect: tr("有人在反复连你的数据库或服务", "Repeated connections to a database or service"),
  service_auth_attack: tr("有人在猜你服务器上某个服务的密码", "Possible service password guessing"),
  service_login_after_failures: tr("密码错了很多次之后，有人登进去了", "Successful sign-in after repeated failures"),
  file_integrity: tr("有人动了一个重要的系统文件", "A critical system file changed"),
  persistence_new: tr("有人加了一个开机自动启动的东西", "New startup item"),
  persistence_changed: tr("开机自动启动的东西被改了", "Startup item changed"),
  persistence_removed: tr("一个开机自动启动的东西被删掉了", "Startup item removed"),
  web_shell: tr("网站服务启动了命令解释器，需核实用途", "A web service launched a shell. Verify its purpose."),
  web_script_write: tr("网站脚本或权限发生变化，需核对发布记录", "Web script or permission changed. Check deployment records."),
  web_script_rewrite: tr("网站程序在反复改写同一类脚本，多见于页面缓存", "A web application keeps rewriting similar scripts, as page caches do."),
  web_egress: tr("网站服务发起了外连，需核对业务依赖", "Outbound connection from a web service. Check expected dependencies."),
  exposure_widened: tr("有服务扩大了监听范围", "A service widened its listening scope"),
  exposure_new: tr("发现新的非回环监听，公网可达性待核对", "New non-loopback listener. Public reachability unverified."),
  ssh_forward: tr("发现 SSH 转发监听，请核对是否为授权会话", "SSH forwarding detected. Check session authorisation."),
  exposure_program_changed: tr("有个端口换成了别的程序在用", "A different program now owns this port"),
  suspicious_process: tr("有个运行中的程序要核对来源", "Check where a running program came from"),
  service_stopped: tr("AI 紧急停掉了一个服务", "AI stopped a service in an emergency"),
}));

function plain(item: AttentionItem) {
  return plainKind[item.kind] || recordText(item.title) || recordText(item.summary) || tr("发生了一件事", "Host activity");
}

// What happened to it, not what it is. A blocked source is finished work; an
// observed one is still the user's call.
function outcomeOf(item: AttentionItem) {
  switch (item.action) {
    case "blocked":
      return { text: tr("曾封禁来源", "Previously blocked"), tone: "done" };
    case "protected":
      return { text: tr("来源在白名单，没有封", "Allowlisted, not blocked"), tone: "warn" };
    case "observed_late":
      return { text: tr("看到得晚了，只留了记录", "Seen too late for action, recorded only"), tone: "warn" };
    case "failed":
      return { text: tr("处置没成功", "Action failed"), tone: "bad" };
    default:
      return { text: tr("已记录，等你确认", "Recorded, awaiting review"), tone: "open" };
  }
}

// A short clock, or nothing for a zero time. "12:31", never a year.
function clock(iso?: string) {
  if (!iso || iso.startsWith("0001")) return "";
  const at = new Date(iso);
  if (Number.isNaN(at.getTime())) return "";
  return at.toLocaleTimeString(locale(), {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

function remaining(iso: string, now: number) {
  const at = Date.parse(iso);
  if (!at) return "";
  const s = Math.round((at - now) / 1000);
  if (s <= 0) return tr("马上解除", "Release imminent");
  if (s < 90) return tr("不到 1 分钟", "Less than a minute");
  if (s < 3600) return tr("{0} 分钟", "{0} min", Math.ceil(s / 60));
  const h = Math.floor(s / 3600);
  const m = Math.round((s % 3600) / 60);
  return m ? tr("{0} 小时 {1} 分", "{0} h {1} min", h, m) : tr("{0} 小时", "{0} h", h);
}

// What the firewall is doing with this source right now, and what it did
// before. The tag on the row says what happened to the alert; this says
// whether the source is shut out, which is the question people ask next.
function BlockLine({
  block,
  now,
}: {
  block: NonNullable<AttentionItem["block"]>;
  now: number;
}) {
  const last = clock(block.last_blocked);
  const prev = clock(block.prev_blocked);
  if (block.active) {
    const left = block.permanent
      ? tr("永久封禁", "Permanent block")
      : tr("还剩 {0}，{1} 自动解除", "{0} remaining, expires at {1}", remaining(block.until || "", now), clock(block.until));
    return (
      <small className="fs-block is-on">
        <i />
        {tr("这个来源现在被封着 · ", "Currently blocked · ")}{left}
        {block.times > 0 ? tr(" · 记录中封过 {0} 次", " · Blocked {0} times on record", block.times) : ""}
      </small>
    );
  }
  if (block.times === 0) {
    return (
      <small className="fs-block">
        <i />
        {tr("这个来源现在没被封禁", "Currently unblocked")}
      </small>
    );
  }
  const span = prev && clock(block.prev_until) ? `${prev}–${clock(block.prev_until)}` : last;
  return (
    <small className="fs-block">
      <i />
      {tr("这个来源现在没被封禁 · 记录中封过 ", "Currently unblocked · Prior blocks: ")}{tr("{0} 次", "{0} times", block.times)}
      {span ? tr(" · 最近一次 {0}", " · Last at {0}", span) : ""}
    </small>
  );
}

function ago(iso: string, now: number) {
  const t = Date.parse(iso);
  if (!t) return "";
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 60) return tr("刚刚", "Just now");
  if (s < 3600) return tr("{0} 分钟前", "{0} min ago", Math.floor(s / 60));
  if (s < 86400) return tr("{0} 小时前", "{0} h ago", Math.floor(s / 3600));
  return tr("{0} 天前", "{0} days ago", Math.floor(s / 86400));
}

type Gap = { key: string; what: string; why: string; go?: string; action?: string };

type Plane = { key: string; label: string; state: "on" | "part" | "off" | "unknown"; detail?: string };

function planeState(raw: string | undefined): Plane["state"] {
  switch ((raw || "").toLowerCase()) {
    case "ok":
    case "on":
    case "watching":
    case "complete":
    case "done":
    case "ready":
    case "active":
    case "checked":
      return "on";
    case "partial":
    case "idle":
    case "running":
    case "stale":
      return "part";
    case "off":
    case "disabled":
    case "failed":
    case "error":
    case "unavailable":
      return "off";
    default:
      return "unknown";
  }
}

const planeTone: Record<Plane["state"], string> = {
  on: "good",
  part: "warn",
  off: "bad",
  unknown: "mute",
};
const planeText: Record<Plane["state"], string> = labelsForUI(() => ({
  on: tr("正常", "Healthy"),
  part: tr("覆盖不全", "Partial coverage"),
  off: tr("未运行", "Not running"),
  unknown: tr("待核实", "Unverified"),
}));

export function Home({
  data,
  api,
  revision,
  refresh,
  openAlert,
  go,
  live,
  enable,
  now,
  snapshotPending,
}: Props) {
  const attentionRead = useResource<Attention>(api, "/api/v1/attention", revision, 2000);
  const sensors = useResource<Record<string, any>>(api, "/api/v1/sensors", revision, 10000);

  const items = attentionRead.data?.items || [];
  const inbox = data?.inbox;
  const danger = inbox?.danger ?? 0;
  const needsYou = inbox?.needs_you ?? 0;
  const vuln = data?.vulnerabilities;
  const kev = vuln?.group_state === "current" ? vuln.kev_by_work : undefined;
  const posture = data?.posture;
  const currentSensors = sensors.error ? undefined : sensors.data;
  const serviceLogs = currentSensors?.service_logs as
    | { state?: string; files?: { service: string; state?: string; note?: string; path: string }[] }
    | undefined;
  const sites: { watched?: boolean; log_state?: string }[] = (currentSensors?.web_surfaces ?? []).filter((site: { log_state?: string }) => site.log_state !== "local");
  const reading = sites.filter(site => site.watched).length;
  const siteGaps = currentSensors?.web_surface_gaps?.length ?? 0;
  const webDisabled = currentSensors?.options?.web_logs === false;
  const webState: Plane["state"] = webDisabled ? "off" : !sites.length ? "unknown" : reading === sites.length && !siteGaps ? "on" : "part";
  const webDetail = webDisabled ? tr("采集已关", "Collection off") : sites.length ? tr("{0}/{1} 站点在读", "Reading {0}/{1} sites", reading, sites.length) : tr("未核实站点", "Sites unverified");
  const fileMonitor = currentSensors?.file_integrity;
  const serviceFiles = serviceLogs?.files || [];
  const activeFiles = serviceFiles.filter(file => file.state === "active").length;
  const missingRead = !!sensors.error || !!attentionRead.error || !currentSensors || !attentionRead.data || !live;

  const gaps = useMemo<Gap[]>(() => {
    const out: Gap[] = [];
    const s = currentSensors;
    if (s && webState !== "on") {
      out.push({ key: "web-sources", what: webDisabled ? tr("网站日志采集已关闭", "Web log collection disabled") : sites.length ? tr("访问日志：{0}", "Access log: {0}", webDetail) : tr("站点日志覆盖尚未确认", "Site log coverage unconfirmed"),
        why: [
          (webDisabled || !sites.length) && tr("没有访问日志，就看不到有人扫描网站或者猜密码。", "Without access logs, scans and password guessing against sites go unseen."),
          !webDisabled && reading < sites.length && tr("有网站没有开访问日志，或者没有找到它的日志。", "Some sites keep no access log, or theirs was not found."),
          !webDisabled && !!siteGaps && tr("有 {0} 处网站配置没有读到，可能还有没列出来的网站。", "{0} parts of the site configuration could not be read, so sites may be missing.", siteGaps),
        ].filter(Boolean).join(" "), go: "settings/sensors", action: tr("核对站点", "Review sites") });
    }
    if (s?.audit_health?.state === "active" && s.audit_delivery?.state === "missing") {
      out.push({key:"audit-delivery",what:tr("审计记录没有送到东皇钟", "Audit records are not reaching Donghuang"),why:tr("网站脚本写入等检测目前没有数据来源。在服务器运行 sudo donghuang enable-audit 可打开。", "Checks such as website script writes have no data. Run sudo donghuang enable-audit on the server to enable it."),go: "settings/sensors",action:tr("查看说明", "View details")});
    }
    const older = s?.audit_health?.state === "active" ? s.audit_health.unrecorded || [] : [];
    if (older.length) {
      out.push({key:"audit-older",what:tr("有程序的操作内核没有记录", "Some programs are not being recorded"),why:tr("{0} 在内核审计打开前就已运行。它们写文件、对外连接都不会留下记录，重新加载或重启后恢复。", "{0} started before kernel auditing was switched on. Files they write and connections they open leave no record until they are reloaded or restarted.", programList(older)),go: "settings/sensors",action:tr("查看说明", "View details")});
    }
    if (s && (s.audit_health?.state !== "active" || s.kernel_events?.state !== "active" || (s.journal_lag_seconds ?? 0) >= 30)) {
      out.push({key:"audit",what:tr("运行行为采集需要核对", "Review behaviour collection"),why:tr("审计、进程跟踪或日志延迟未达到正常状态，部分短时行为可能缺少证据。", "Audit, process tracking or log delay needs attention. Short-lived activity may lack evidence."),go: "settings/sensors",action:tr("看采集状态", "View sensors")});
    }
    if (s && (fileMonitor?.state !== "active" || !!fileMonitor?.uncovered?.length)) {
      out.push({key:"files",what:tr("关键文件监控尚未全部就绪", "Critical file monitoring partially available"),why:tr("核对未接入或不可读的路径。未记录变化不代表文件没有变更。", "Check disconnected or unreadable paths. A missing event cannot rule out a change."),go: "settings/sensors",action:tr("检查监控", "Check monitoring")});
    }
    if (data && (!data.status.storage_ok || data.status.collector !== "connected" || (data.status.mode === "enforce" && data.status.network !== "active"))) {
      out.push({key:"health",what:tr("采集、存储或防火墙未就绪", "Collection, storage or firewall not ready"),why:tr("不能只凭自动封禁开关判断处置有效，请先恢复主机服务。", "Restore host services first. An enabled switch alone cannot prove that blocks are effective."),go: "settings/sensors",action:tr("查看设置", "View settings")});
    }
    if (serviceLogs?.state === "disabled") {
      out.push({
        key: "svc-disabled",
        what: tr("服务日志采集被关掉了", "Service log collection disabled"),
        why: tr("数据库、FTP、邮件服务自己的登录失败记录，现在完全不会被读取", "Login failures recorded by databases, FTP and mail servers are not being read."),
        go: "settings/sensors",
        action: tr("去设置里打开", "Enable in settings"),
      });
    } else if (serviceLogs?.state === "idle") {
      out.push({
        key: "svc-idle",
        what: tr("有些服务的登录失败，它现在看不到", "Some service login failures are invisible"),
        why: tr("这些服务没有把登录失败写进能被读取的文件；这不代表它们没有被人试密码", "These services do not write failures to readable files. Password attempts may still occur."),
      });
    }
    // A service may write several logs. One that carries records answers for it.
    const quiet = new Map((serviceLogs?.files || []).map((file) => [file.service, file] as const));
    for (const file of serviceLogs?.files || []) if (!file.note) quiet.delete(file.service);
    for (const file of quiet.values()) {
      out.push({
        key: `svc-note-${file.service}`,
        what: tr("{0}那边，看不到谁在登录失败", "{0}: login failures unavailable", labelOf(file.service)),
        why: file.note || "",
        go: "settings/sensors",
        action: tr("去设置里看", "View settings"),
      });
    }
    if (s && (s.rotation_gaps || s.stale_web_records || s.stale_audit_records)) {
      out.push({
        key: "stale-web",
        what: tr("历史采集有缺口", "Gaps in historical collection"),
        why: tr("累计轮转缺口 {0}，超时 Web 记录 {1}、审计片段 {2}。不代表当前仍在积压。", "Rotation gaps: {0}. Late web events: {1}. Late audit fragments: {2}. These totals may include resolved backlogs.", s.rotation_gaps ?? tr("未知", "Unknown"), s.stale_web_records ?? tr("未知", "Unknown"), s.stale_audit_records ?? tr("未知", "Unknown")),
        go: "settings/sensors", action:tr("核对延迟", "Review delay"),
      });
    }
    if (vuln) {
      if (vuln.state !== "ready" || vuln.group_state !== "current" || !vuln.completed_at || vuln.completed_at.startsWith("0001")) {
        out.push({
          key: "vuln-unknown",
          what: tr("漏洞核验尚未完整", "Vulnerability verification incomplete"),
          why: tr("核对扫描进度、软件采集和来源状态；已有结果可能只覆盖部分组件。", "Check scan progress, inventory and data sources. Results may cover only some components."),
          go: "vulnerabilities",
          action: tr("去看查到哪一步", "Review scan progress"),
        });
      }
      const repair = vuln.work_counts?.repair ?? 0;
      if (vuln.group_state === "current" && repair > 0) {
        out.push({
          key: "vuln-affected",
          what: tr("{0} 个风险对象需要修复", "{0} targets need a fix", repair),
          why: tr("先核对已知在野利用项和运行版本。对象数不是独立软件数，也不代表已被利用。", "Check known exploitation and running versions first. Several targets may share software. Exposure alone does not prove exploitation."),
          go: "vulnerabilities?work=repair",
          action: tr("去看是哪几个", "Review targets"),
        });
      }
      const restart = vuln.restart_pending;
      if (restart) {
        out.push({
          key: "vuln-restart",
          what: tr("{0} 个软件包已升级，旧版本仍在运行", "{0} packages upgraded, old copies still running", restart.packages),
          why: restart.services?.length
            ? tr("仍在使用旧文件：{0}。重启后修复才会生效。", "Still using old files: {0}. The fix takes effect after a restart.", restart.services.join(tr("、", ", ")))
            : tr("有进程仍在使用旧文件，重启相关服务后修复才会生效。", "Processes still use old files. The fix takes effect after the related services restart."),
          go: "vulnerabilities",
          action: tr("查看软件包", "View packages"),
        });
      }
    }
    if (data && (!data.surface || planeState(data.surface.state) !== "on")) {
      out.push({ key: "inventory", what: tr("资产清点或画像尚未完整", "Inventory or profiling incomplete"), why: tr("核对未识别的服务、实际监听和运行版本。监听范围不代表公网可达。", "Check unidentified services, actual listeners and running versions. Binding does not establish Internet reachability."), go:"assets", action:tr("查看资产", "View assets") });
    }
    if (posture && posture.open > 0) {
      out.push({
        key: "posture-open",
        what: tr("基线有 {0} 条待核实发现", "{0} baseline findings to verify", posture.open),
        why: tr("其中 {0} 条高危。配置风险本身不能证明入侵。", "{0} high risk. A configuration issue alone does not establish compromise.", posture.high),
        go: "posture",
        action: tr("去看是哪几项", "Review findings"),
      });
    }
    if (posture && posture.unknown > 0) {
      out.push({
        key: "posture-unknown",
        what: tr("有 {0} 项检查没做成", "{0} checks incomplete", posture.unknown),
        why: tr("没做成的检查不能算通过", "An incomplete check cannot count as a pass."),
        go: "posture",
        action: tr("去看卡在哪", "Inspect checks"),
      });
    }
    return out;
  }, [currentSensors, serviceLogs, vuln, posture, webState, webDetail, webDisabled, siteGaps, sites.length, fileMonitor, data]);

  // Until the summary arrives the screen says it is reading, not that it is
  // fine. "No data" and "no problem" are different answers.
  const loading = !data;
  const status: "loading" | "safe" | "attention" | "risk" = loading
    ? "loading"
    : danger > 0
      ? "risk"
      : needsYou > 0 || gaps.length > 0 || missingRead || snapshotPending || !inbox
        ? "attention"
        : "safe";

  // One number in the sentence and the same number on the button. The old text
  // said "2" where the button said "7" because they counted different sets
  // (danger only vs all pending); the relationship is now spelled out.
  const headline =
    status === "loading" ? tr("正在读取状态…", "Loading status…")
    : status === "risk" ? tr("有 {0} 件事等你确认，其中 {1} 件要马上处理", "{0} items need a decision, {1} urgent", needsYou, danger)
    : missingRead || !inbox ? tr("部分状态暂未取得", "Some status data unavailable")
    : needsYou > 0 ? tr("有 {0} 件事需要确认", "{0} items need a decision", needsYou)
    : gaps.length ? tr("有 {0} 项风险与采集情况待核对", "{0} risks or coverage gaps to review", gaps.length)
    : snapshotPending ? tr("正在核对最新状态", "Checking current status")
    : tr("尚未发现入侵证据", "No evidence of intrusion detected yet");
  const sub =
    status === "loading" ? tr("还没有拿到主机的最新状态，现在不做任何判断", "No current host status. Assessment pending.")
    : missingRead || !inbox ? tr("采集状态或近期记录尚不完整，不能据此排除风险。", "Collection or recent records are incomplete. Risk remains possible.")
    : status === "safe" ? tr("结论基于当前可用的监测；未覆盖部分仍需核对", "Based on available monitoring. Review gaps separately.")
    : status === "attention" ? tr("暂未确认入侵；部分风险或监测缺口需要核对", "No confirmed intrusion. Review risks or monitoring gaps.")
    : tr("证据已记录；处置后仍需查看回执和复核结果", "Evidence recorded. Check the receipt and verify the result after responding.");

  const [panel, setPanel] = useState<"" | "blocks" | "today" | "files">("");
  const activeBlocks: Block[] = data?.active_blocks || [];
  const blockedEver = data?.protection?.blocked_sources ?? 0;
  const todayCount = data?.today?.count ?? 0;
  const todayGroups: TodayGroup[] = data?.today?.groups || [];
  const watched = fileMonitor?.watched as number | undefined;
  const fimTargets: { path: string; kind: string; why: string; state: string }[] =
    fileMonitor?.targets || [];
  const fimMissing = fimTargets.filter((f) => f.state === "missing").length;
  const fimUnwatched = fimTargets.filter((f) => f.state === "unwatched").length;
  const fimUncovered: string[] =
    fileMonitor?.uncovered || [];
  const observeMode = data?.status?.mode === "observe";
  const recent = items.slice(0, 5);
  // What came from outside this machine, kept apart from changes made here.
  const attacks = attentionRead.data?.attacks ?? [];
  const backlog = Math.max(0, (attentionRead.data?.counts?.open ?? 0) - recent.length);

  const planes: Plane[] = [
    { key: "web", label: tr("网站访问", "Web traffic"), state: webState, detail: webDetail },
    { key: "files", label: tr("关键文件", "Critical files"), state: fimUncovered.length || fimUnwatched ? "part" : planeState(fileMonitor?.state), detail: watched === undefined ? undefined : tr("监控 {0} 个目标", "Watching {0} targets", watched) },
    { key: "services", label: tr("服务登录", "Service logins"), state: serviceLogs?.state === "active" && (!activeFiles || activeFiles !== serviceFiles.length) ? "part" : planeState(serviceLogs?.state), detail: serviceFiles.length ? tr("{0}/{1} 日志在读", "Reading {0}/{1} logs", activeFiles, serviceFiles.length) : undefined },
    { key: "kernel", label: tr("进程跟踪", "Process tracking"), state: currentSensors?.kernel_events?.state === "active" && currentSensors.kernel_events.unseen ? "part" : planeState(currentSensors?.kernel_events?.state), detail: currentSensors?.kernel_events?.unseen ? tr("{0} 次来不及读取", "{0} ended too soon", currentSensors.kernel_events.unseen) : currentSensors?.kernel_events?.cpus ? `${currentSensors.kernel_events.rings}/${currentSensors.kernel_events.cpus} CPU` : undefined },
    { key: "audit", label: tr("内核审计", "Kernel audit"), state: (currentSensors?.journal_lag_seconds ?? 0) >= 30 ? "part" : currentSensors?.audit_health?.state !== "active" ? planeState(currentSensors?.audit_health?.state) : currentSensors.audit_delivery?.state === "received" ? (currentSensors.audit_health.unrecorded?.length ? "part" : "on") : currentSensors.audit_delivery?.state === "missing" ? "part" : "unknown",
      detail: currentSensors?.audit_health?.state !== "active" ? undefined : currentSensors.audit_delivery?.state === "missing" ? tr("未收到记录", "No records") : currentSensors.audit_delivery?.state === "waiting" ? tr("等待首条记录", "Awaiting first record") : currentSensors.audit_health.unrecorded?.length ? tr("{0} 类程序未记录", "{0} programs not recorded", currentSensors.audit_health.unrecorded.length) : undefined },
    {
      key: "vuln",
      label: tr("漏洞核对", "Vulnerability checks"),
      state: vuln?.group_state !== "current" || !vuln.completed_at || vuln.completed_at.startsWith("0001") ? "unknown" : planeState(vuln.state),
    },
    { key: "surface", label: tr("资产清点", "Inventory"), state: planeState(data?.surface?.state) },
  ];
  const fullPlanes = planes.filter((p) => p.state === "on").length;
  const countedBlocks = activeBlocks.filter(block => block.counted && block.dropped != null);
  const dropped = countedBlocks.reduce((sum, block) => sum + (block.dropped ?? 0), 0);

  return (
    <div className="first-screen">
      <ErrorBox message={attentionRead.error || sensors.error} />

      <div className="fs-grid">
        <div className="fs-main">
          <section className={`fs-card fs-hero is-${status}`}>
            <div className="fs-ring" aria-hidden="true">
              <svg viewBox="0 0 42 42" width="132" height="132">
                <circle cx="21" cy="21" r="19" className="fs-ring-dash" />
                <circle cx="21" cy="21" r="16.4" className="fs-ring-track" />
                {fullPlanes > 0 && (
                  <circle
                    cx="21"
                    cy="21"
                    r="16.4"
                    className="fs-ring-fill"
                    strokeDasharray={`${(fullPlanes / planes.length) * 103} 103`}
                  />
                )}
              </svg>
              <div className="fs-ring-mid">
                <b>
                  {fullPlanes}
                  <span>/{planes.length}</span>
                </b>
                <span>{tr("类状态正常", " healthy")}</span>
              </div>
            </div>

            <div className="fs-hero-text">
              <div className={`fs-verdict is-${status}`}>{headline}</div>
              <p className="fs-note">{sub}</p>
              {!live && (
                <div className="fs-offline">
                  {tr("与主机的连接断开了，正在重连；这期间的状态可能不是最新的", "Connection lost. Reconnecting. Status may be stale.")}
                </div>
              )}
              <div className="fs-actions">
                {needsYou > 0 ? (
                  <button className="btn primary" onClick={() => go("inbox")}>
                    {snapshotPending ? tr("查看最新待办", "Open inbox") : tr("查看 {0} 件待办", "View {0} items", needsYou)}
                    <ArrowRightIcon size={16} />
                  </button>
                ) : (!observeMode || missingRead || snapshotPending || data?.status.replay) && (
                  <button className="btn primary" onClick={refresh}>
                    {tr("刷新状态", "Refresh")}
                  </button>
                )}
                {observeMode && !data?.status.replay && !missingRead && !snapshotPending && (
                  <button className={needsYou ? "btn" : "btn primary"} onClick={enable}>
                    {tr("设置自动封禁", "Set up automatic blocking")}
                  </button>
                )}
                {!loading && gaps.length > 0 && (
                  <button className="btn" onClick={() => document.getElementById("coverage-gaps")?.focus()}>
                    {tr("查看 ", "View ")}{tr("{0} 项核对建议", "{0} checks to review", gaps.length)}
                  </button>
                )}
              </div>
            </div>

            <div className="fs-hero-meta">
              <span>{tr("总览生成于", "Overview generated ")}</span>
              <b>{data?.generated_at ? time(data.generated_at) : tr("还没读到", "Unavailable")}</b>
              {snapshotPending && <em>{tr("显示的是上次快照", "Showing the previous snapshot")}</em>}
            </div>
          </section>

          <HomeExecutionStatus api={api} go={go} summary={data} snapshotPending={snapshotPending} revision={revision} />
          {kev && kev.repair + kev.suspected + kev.awaiting + kev.undetermined > 0 && <section className="fs-card" aria-label={tr("在野利用风险", "Active exploitation risk")}>
            <header className="fs-head"><h3>{tr("优先核对：已知在野利用", "Priority · Known exploitation")}</h3><span className="fs-sub">{snapshotPending ? tr("上次快照", "Previous snapshot") : tr("最近扫描", "Last scan")} · {time(vuln?.completed_at)}</span></header>
            <p className="fs-note">{tr("这些风险已列入 CISA KEV。以下按本机适用性分组，同一漏洞可能涉及多个对象。列入目录不能证明本机已被入侵。", "These vulnerabilities appear in CISA KEV. Groups reflect local applicability. A catalog entry does not establish compromise.")}</p>
            <div className="fs-actions">
              {([['repair',tr("需要修复", "Fix needed")],['suspected',tr("疑似受影响", "Possibly affected")],['awaiting',tr("等待发行版修复", "Awaiting distribution fix")],['undetermined',tr("暂时无法判断", "Unknown")]] as const).map(([work,label]) => <button key={work} className={work === 'repair' && kev.repair ? 'btn primary' : 'btn'} disabled={!kev[work]} onClick={()=>go(`vulnerabilities?kev=true&work=${work}`)}>{label} {kev[work]}<ArrowRightIcon size={16}/></button>)}
            </div>
          </section>}
          <div className="fs-figures">
            <button type="button" className="fs-figure" disabled={!data} onClick={() => setPanel("blocks")}>
              <span className="fs-k">{tr("生效中的来源封禁", "Active source blocks")}</span>
              <b className="fs-v">
                {data ? activeBlocks.length : "—"}
                <small>{tr("个", " items")}</small>
              </b>
              <span className="fs-hint">
                {!data ? tr("正在读取防护状态", "Loading protection status") : activeBlocks.length > 0
                  ? countedBlocks.length ? tr("{0} 个来源可计数，封禁期间丢弃 {1} 个包", "Counters available for {0} sources. Dropped {1} packets during enforcement.", countedBlocks.length, dropped.toLocaleString()) : tr("已有封禁记录，实际丢包数不可读", "Block recorded. Drop counters unavailable.")
                  : blockedEver > 0
                    ? tr("本次快照无生效封禁；保留记录涉及 {0} 个来源", "No active blocks in this snapshot. History covers {0} sources.", blockedEver)
                    : tr("本次快照未见生效封禁", "No active blocks in this snapshot.")}
              </span>
              <span className="fs-open">{tr("看是哪些、为什么", "Review sources and reasons")}</span>
            </button>
            <button type="button" className="fs-figure" disabled={!data?.today} onClick={() => setPanel("today")}>
              <span className="fs-k">{tr("今日告警涉及的观察", "Observations behind today’s alerts")}</span>
              <b className="fs-v">
                {data?.today ? todayCount : "—"}
                <small>{tr("次", " times")}</small>
              </b>
              <span className="fs-hint">
                {!data?.today ? tr("尚未取得今日记录", "Today’s records unavailable") : todayCount > 0
                  ? tr("{0} 类事情，点开看分别是什么、各多少次", "{0} categories. Open to review counts and evidence.", todayGroups.length)
                  : tr("今天还没有记录到异常", "No unusual activity recorded today")}
              </span>
              <span className="fs-open">{tr("看是哪几类", "View categories")}</span>
            </button>
            <button type="button" className="fs-figure" disabled={watched === undefined} onClick={() => setPanel("files")}>
              <span className="fs-k">{tr("关键文件监控目标", "Critical file targets")}</span>
              <b className="fs-v">
                {watched ?? "—"}
                <small>{tr("个", " items")}</small>
              </b>
              <span className="fs-hint">
                {watched === undefined ? tr("文件监控状态待核实", "File monitoring unverified") : watched > 0
                  ? tr("包括账号、SSH 授权与开机自启等路径", "Includes account, SSH authorisation and startup files")
                  : tr("尚未监控到关键文件，请核对采集状态", "No critical files monitored yet. Check sensor status.")}
              </span>
              <span className="fs-open">{tr("看是哪些文件", "View files")}</span>
            </button>
          </div>

          <section className="fs-card">
            <header className="fs-head">
              <h3>{tr("最近发生的事", "Recent activity")}</h3>
              <span className="fs-sub">{tr("已发生的与还在等你的，分开标", "Past activity and pending decisions are labelled separately.")}</span>
              <button className="btn ghost sm" onClick={() => go("alerts")}>
                {tr("全部记录", "All records")}
              </button>
            </header>
            {attacks.length > 0 && (
              <ul className="fs-timeline fs-attacks">
                {attacks.map((item) => {
                  const outcome = outcomeOf(item);
                  const canOpen = !!item.id && item.id.length <= 160;
                  return (
                    <li key={"attack-" + (item.id || item.time)}>
                      <span className={`fs-dot tone-${outcome.tone}`} />
                      <div className="fs-body">
                        <p>{plain(item)}</p>
                        <small>
                          {ago(item.time, now)}
                          {item.source ? tr(" · 来自 {0}", " · From {0}", item.source) : ""}
                        </small>
                        {item.block && <BlockLine block={item.block} now={now} />}
                      </div>
                      <span className={`fs-tag tone-${outcome.tone}`}>{outcome.text}</span>
                      {canOpen ? (
                        <button className="btn ghost sm" onClick={() => openAlert(item.id)}>
                          {tr("看详情", "Details")}
                        </button>
                      ) : (
                        <span className="fs-off">{tr("去告警页核对", "Review alerts")}</span>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
            {attentionRead.error ? (
              <p className="fs-lead">{tr("最近的记录暂时读不到，不代表没有发生事情。", "Recent records unavailable. This does not rule out activity.")}</p>
            ) : recent.length === 0 ? (
              <p className="fs-lead">{!attentionRead.data ? tr("正在读取…", "Loading…") : tr("当前列表没有待展示的记录。", "No records to show.")}</p>
            ) : (
              <ul className="fs-timeline">
                {recent.map((item) => {
                  const outcome = outcomeOf(item);
                  const canOpen = !!item.id && item.id.length <= 160;
                  return (
                    <li key={item.id || `${item.kind}-${item.time}`}>
                      <span className={`fs-dot tone-${outcome.tone}`} />
                      <div className="fs-body">
                        <p>{plain(item)}</p>
                        <small>
                          {ago(item.time, now)}
                          {item.source === "local" ? tr(" · 本机", " · This host") : item.source ? tr(" · 来自 {0}", " · From {0}", item.source) : ""}
                        </small>
                        {item.block && <BlockLine block={item.block} now={now} />}
                      </div>
                      <span className={`fs-tag tone-${outcome.tone}`}>{outcome.text}</span>
                      {canOpen ? (
                        <button className="btn ghost sm" onClick={() => openAlert(item.id)}>
                          {tr("看详情", "Details")}
                        </button>
                      ) : (
                        <span className="fs-off">{tr("去告警页核对", "Review alerts")}</span>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
            {backlog > 0 && (
              <button className="btn ghost sm fs-more" onClick={() => go("alerts")}>
                {tr("还有 ", "Plus ")}{tr("{0} 条更早的记录", "{0} earlier records", backlog)}
              </button>
            )}
          </section>
        </div>

        <aside className="fs-side">
          <section className="fs-card" id="coverage-gaps" tabIndex={-1}>
            <header className="fs-head">
              <h3>{tr("风险与采集缺口", "Risks and coverage gaps")}</h3>
              <span className={`fs-count ${gaps.length ? "is-warn" : ""}`}>
                {gaps.length ? tr("{0} 项", "{0} items", gaps.length) : missingRead || loading ? tr("待核实", "Unverified") : tr("暂无", "None yet")}
              </span>
            </header>
            {gaps.length === 0 ? (
              <p className="fs-lead">
                {missingRead || loading ? tr("部分状态未取得，暂时无法确认覆盖情况。", "Some status data is missing. Coverage is unknown.") : tr("在已取得的检查结果中暂未发现新的缺口。", "No new gaps in available checks.")}
              </p>
            ) : (
              <ul className="fs-gaps">
                {gaps.map((gap) => (
                  <li key={gap.key}>
                    <span className="fs-gap-ico">!</span>
                    <div className="fs-body">
                      <p>{gap.what}</p>
                      <small>{recordText(gap.why)}</small>
                    </div>
                    {gap.go && (
                      <button className="btn ghost sm" onClick={() => go(gap.go!)}>
                        {gap.action}
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="fs-card">
            <header className="fs-head">
              <h3>{tr("采集状态", "Sensor status")}</h3>
              <span className="fs-sub">{fullPlanes}/{planes.length}{tr(" 类正常", " healthy")}</span>
            </header>
            <ul className="fs-planes">
              {planes.map((p) => (
                <li key={p.key}>
                  <span className="fs-plane-k">{p.label}</span>
                  <span className="fs-plane-detail">{recordText(p.detail)}</span>
                  <span className={`fs-plane-v tone-${planeTone[p.state]}`}>{planeText[p.state]}</span>
                </li>
              ))}
            </ul>
            <p className="fs-foot-note">
              {tr("这里统计采集通道的运行状态，不是安全评分。", "This counts working sensors. It is not a security score. ")}{data?.web_sensor === "active" ? tr("本机 HTTP 模块已启动，请确认入口实际接入。", "Local HTTP module active. Verify that traffic passes through it.") : tr("未确认本机 HTTP 模块已接入。读取日志不代表请求在进入应用前被拦截。", "HTTP integration unconfirmed. Reading logs does not establish inline blocking.")}
            </p>
          </section>

          <section className="fs-card">
            <header className="fs-head">
              <h3>{tr("这台服务器", "This host")}</h3>
            </header>
            <ul className="fs-facts">
              <li>
                <span>{tr("已发现资产", "Discovered assets")}</span>
                <b>{data?.surface?.assets ?? "—"}</b>
              </li>
              <li><span>{tr("所有网卡监听的资产", "Assets listening on all interfaces")}</span><b>{data?.surface?.all_interfaces ?? "—"}</b></li>
              <li>
                <span>{tr("需要确认", "Needs a decision")}</span>
                <b>{inbox?.needs_you ?? "—"}</b>
              </li>
              <li>
                <span>{tr("待处理", "Inbox")}</span>
                <b>{inbox?.groups ?? "—"}</b>
              </li>
            </ul>
          </section>
        </aside>
      </div>

      <footer className="fs-footer">
        {data?.generated_at ? tr("最近一次检查：{0}", "Last checked: {0}", time(data.generated_at)) : tr("正在读取状态", "Reading status")}
      </footer>

      <Modal
        open={panel === "blocks"}
        onOpenChange={(o) => !o && setPanel("")}
        title={tr("生效中的来源封禁", "Active source blocks")}
        description={tr("分别核对封禁来源、有效期限和内核实际丢包计数。", "Check the source, expiry and actual kernel drop counter for each block.")}
        drawer
      >
        <div className="drawer-body">
          <div className="explain">
            <strong>{tr("为什么会被挡", "Why was it blocked?")}</strong>
            <p>
              {tr("封禁可能来自确定性规则、管理员或已授权的 AI。临时限制到期后解除；重复触发规则可能延长限制。永久封禁需管理员解除。封禁不代表此前所有请求都已被拦截。", "Blocks can come from rules, administrators or authorised AI. Temporary rules expire and may be extended on repeat triggers. An administrator must lift permanent blocks. Previous requests may have reached the service.")}
            </p>
            <p>{tr("下面每一条都尽量写明是谁、为什么、什么时候解除；记录里找不到触发记录时，会直接说没找到，不会编一个理由。", "Entries show who acted, why and when the block expires. Missing trigger records are marked explicitly.")}</p>
            <p>{tr("如果这里的地址属于你使用的 CDN 或共享出口，限制它可能影响正常访客。请核对归属后解除限制或加入来源白名单；临时限制以每条显示的到期时间为准。", "Blocking a CDN or shared egress IP can affect legitimate users. Verify ownership before releasing or allowlisting it. Check each temporary block’s expiry.")}</p>
            <button className="btn subtle" onClick={() => { setPanel(""); go("actions"); }}>{tr("管理来源限制与白名单", "Manage restrictions and allowlist")}</button>
          </div>
          {activeBlocks.length === 0 ? (
            <p className="muted">{tr("此刻没有来源被挡住。", "No active source blocks.")}</p>
          ) : (
            <ul className="home-list">
              {activeBlocks.map((b) => (
                <li key={b.source}>
                  <div className="hl-head">
                    <code>{b.source}</code>
                    <span className="fs-tag">
                      {b.origin === "autonomous"
                        ? b.permanent ? tr("AI 自主永久封禁", "Permanent AI block") : tr("AI 自主封禁", "AI block")
                        : b.origin === "manual"
                          ? b.permanent ? tr("人工永久封禁", "Permanent manual block") : tr("人工封禁", "Manual block")
                          : b.permanent ? tr("规则永久封禁", "Permanent rule block") : tr("规则自动封禁", "Automatic rule block")}
                    </span>
                  </div>
                  <p>
                    {b.reason ? tr("原因：{0}", "Reason: {0}", b.reason) : tr("没有找到触发它被封的那条记录", "Trigger record unavailable")}
                    {b.times && b.times > 1 ? tr(" · 记录里被封过 {0} 次", " · Blocked {0} times on record", b.times) : ""}
                  </p>
                  <small>
                    {b.blocked_at ? tr("封于 {0} · ", "Blocked at {0} · ", time(b.blocked_at)) : ""}
                    {b.permanent ? tr("不会自动解除", "No automatic expiry") : tr("到 {0} 自动解除", "Expires at {0}", time(b.expires))}
                    {b.counted ? tr(" · 期间挡下 {0} 个数据包", " · Dropped {0} packets", b.dropped) : ""}
                  </small>
                  {b.alert_id && (
                    <button
                      className="btn subtle sm"
                      onClick={() => {
                        setPanel("");
                        openAlert(b.alert_id!);
                      }}
                    >
                      {tr("看触发它的记录", "View trigger")}
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
          <p className="fs-foot-note">
            {tr("记录里一共挡过 ", "Records cover ")}{tr("{0} 个来源。到期自动解除的已经不在上面；要逐个回看，可以打开原始告警。", "{0} blocked sources. Expired blocks are omitted above. See raw alerts for history.", blockedEver)}
          </p>
          {blockedEver > activeBlocks.length && (
            <button
              className="btn ghost sm"
              onClick={() => {
                setPanel("");
                go("alerts");
              }}
            >
              {tr("打开原始告警", "Open raw alerts")}
            </button>
          )}
        </div>
      </Modal>

      <Modal
        open={panel === "today"}
        onOpenChange={(o) => !o && setPanel("")}
        title={tr("今日告警涉及的观察", "Observations behind today’s alerts")}
        description={tr("按服务器本地日期统计，共 {0} 次观察。", "{0} observations by server-local date.", todayCount)}
        drawer
      >
        <div className="drawer-body">
          <div className="explain">
            <strong>{tr("怎么看这一页", "Reading this page")}</strong>
            <p>{tr("按最后出现时间为今天的告警汇总。跨日合并的记录可能包含昨天的观察，次数不代表独立攻击数。", "Grouped by alerts last seen today. Merged alerts may include earlier observations. Counts are not unique attacks.")}</p>
            <p>{tr("每一种都写了第一次和最后一次的时间，以及几条可以点开的原始记录。日常维护记录（例如系统更新）不计入这里。", "Each category lists first and last activity and links to raw records. Routine maintenance is excluded.")}</p>
          </div>
          {todayGroups.length === 0 ? (
            <p className="muted">{tr("今天还没有记录到异常。", "No unusual activity recorded today.")}</p>
          ) : (
            <ul className="home-list">
              {todayGroups.map((g) => (
                <li key={g.kind}>
                  <div className="hl-head">
                    <strong>{recordText(g.label)}</strong>
                    <span className="fs-tag">{tr("{0} 次", "{0} times", g.count)}</span>
                  </div>
                  <p>
                    {clock(g.first)}
                    {g.last !== g.first ? `–${clock(g.last)}` : ""}
                    {g.count > g.examples.length ? tr(" · 其余 {0} 次在记录里合并计数", " · {0} additional observations grouped", g.count - g.examples.length) : ""}
                  </p>
                  <details>
                    <summary>{tr("看这几条原始记录", "View raw records")}</summary>
                    <ul className="hl-sublist">
                      {g.examples.map((e) => (
                        <li key={e.id}>
                          <button
                            className="link-btn"
                            onClick={() => {
                              setPanel("");
                              openAlert(e.id);
                            }}
                          >
                            {clock(e.time)} · {sourceName(e.source)}
                          </button>
                        </li>
                      ))}
                    </ul>
                  </details>
                </li>
              ))}
            </ul>
          )}
        </div>
      </Modal>

      <Modal
        open={panel === "files"}
        onOpenChange={(o) => !o && setPanel("")}
        title={tr("关键文件监控目标", "Critical file targets")}
        description={tr("这里列出监控范围、未接入的路径和最近的采集结果。", "Review coverage, unavailable paths and recent results.")}
        drawer
      >
        <div className="drawer-body">
          <div className="explain">
            <strong>{tr("如何核对文件变化", "Review file changes")}</strong>
            <p>
              {tr("这些文件决定谁能登录、谁能拿到管理员权限、机器开机时自动运行什么。 收到变更事件后会记录监控路径和时间。", "These files control login access, administrative privileges and startup. Changes record the watched path and time.")}
            </p>
            <p>{tr("它只记录，不拦截。系统更新也会改这些文件，所以看到记录先对一下时间是不是刚升级过。", "Monitoring only records changes. Compare times against system updates and scheduled work.")}</p>
            <p>{tr("内核不告诉它是谁改的：记录里没写明的，就是没查到，不会猜一个名字。", "The kernel may not identify the writer. Missing attribution stays unknown.")}</p>
          </div>
          {fimTargets.length === 0 ? (
            <p className="muted">{watched === undefined ? tr("监控状态暂不可读。", "Monitoring status unavailable.") : watched > 0 ? tr("文件清单暂时读不到，数量来自主机自己的报告。", "File list unavailable. Counts come from the host report.") : tr("当前没有已监控目标。", "No monitored targets.")}</p>
          ) : (
            <>
              <p className="fs-lead">
                {tr("清单里一共 ", "Inventory: ")}{tr("{0} 个位置：", "{0} paths, ", fimTargets.length)}{watched}{tr(" 个正在看着", " monitored")}
                {fimMissing > 0 ? tr("，{0} 个这台机器上本来就没有（不算漏看）", ", {0} absent on this host (expected)", fimMissing) : ""}
                {fimUnwatched > 0 ? tr("，{0} 个没看上", ", {0} unmonitored", fimUnwatched) : ""}{tr("。", ".")}
              </p>
              <ul className="home-list">
                {fimTargets.map((f) => (
                  <li key={f.path} className={f.state === "watched" ? "" : "is-quiet"}>
                    <div className="hl-head">
                      <code>{f.path}</code>
                      <span className="fs-tag">{fimKindLabel(f.kind)}</span>
                      {f.state === "missing" && <span className="fs-tag tone-warn">{tr("这台机器上没有", "Absent on host")}</span>}
                      {f.state === "unwatched" && <span className="fs-tag tone-bad">{tr("没看上", "Not monitored")}</span>}
                    </div>
                    <small>{recordText(f.why)}</small>
                  </li>
                ))}
              </ul>
            </>
          )}
          {fimUncovered.length > 0 && (
            <p className="fs-foot-note">{tr("这些原本要看，但没看上：", "Expected but unmonitored: ")}{fimUncovered.join(tr("、", ", "))}</p>
          )}
        </div>
      </Modal>
    </div>
  );
}

function fimKindLabel(kind: string) {
  switch (kind) {
    case "credential":
      return tr("账号与密码", "Accounts and passwords");
    case "authorization":
      return tr("免密登录与提权", "SSH keys and privileges");
    case "scheduled":
      return tr("开机与定时任务", "Startup and scheduled tasks");
    default:
      return tr("关键文件", "Critical files");
  }
}

function labelOf(service: string) {
  switch (service) {
    case "mysql":
      return tr("数据库", "Database");
    case "postfix":
    case "dovecot":
      return tr("邮件服务", "Mail service");
    case "vsftpd":
      return tr("文件传输", "File transfer");
    default:
      return service;
  }
}
