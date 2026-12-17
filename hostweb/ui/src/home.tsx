import { useMemo, useState } from "react";
import { ArrowRightIcon } from "@phosphor-icons/react";
import type { API } from "./api";
import { useResource } from "./api";
import { ErrorBox, Modal, time } from "./components";
import { HomeExecutionStatus } from "./execution_status";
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

const plainKind: Record<string, string> = {
  ssh_bruteforce: "有人在猜你服务器的密码",
  ssh_success_after_failures: "输了多次密码之后，有人登上来了",
  ssh_spray: "有人拿很多账号在试密码",
  web_probe: "有人在试探你的网站",
  web_honeypot: "访问日志记录了诱饵路径请求",
  web_recon: "网站路径访问异常，需结合证据核对",
  web_login_failure: "有人在猜网站后台的密码",
  web_error_burst: "你的网站突然出现大量出错",
  port_scan: "有人在扫你的服务器开放了哪些端口",
  service_connect: "有人在反复连你的数据库或服务",
  service_auth_attack: "有人在猜你服务器上某个服务的密码",
  service_login_after_failures: "密码错了很多次之后，有人登进去了",
  file_integrity: "有人动了一个重要的系统文件",
  persistence_new: "有人加了一个开机自动启动的东西",
  persistence_changed: "开机自动启动的东西被改了",
  persistence_removed: "一个开机自动启动的东西被删掉了",
  web_shell: "网站服务启动了命令解释器，需核实用途",
  web_script_write: "网站脚本或权限发生变化，需核对发布记录",
  web_egress: "网站服务发起了外连，需核对业务依赖",
  exposure_widened: "有服务扩大了监听范围",
  exposure_new: "发现新的非回环监听，公网可达性待核对",
  ssh_forward: "发现 SSH 转发监听，请核对是否为授权会话",
  exposure_program_changed: "有个端口换成了别的程序在用",
  suspicious_process: "临时目录里有人运行了程序",
  service_stopped: "AI 紧急停掉了一个服务",
};

function plain(item: AttentionItem) {
  return plainKind[item.kind] || item.title || item.summary || "发生了一件事";
}

// What happened to it, not what it is. A blocked source is finished work; an
// observed one is still the user's call.
function outcomeOf(item: AttentionItem) {
  switch (item.action) {
    case "blocked":
      return { text: "曾封禁来源", tone: "done" };
    case "protected":
      return { text: "来源在白名单，没有封", tone: "warn" };
    case "observed_late":
      return { text: "看到得晚了，只留了记录", tone: "warn" };
    case "failed":
      return { text: "处置没成功", tone: "bad" };
    default:
      return { text: "已记录，等你确认", tone: "open" };
  }
}

// A short clock, or nothing for a zero time. "12:31", never a year.
function clock(iso?: string) {
  if (!iso || iso.startsWith("0001")) return "";
  const at = new Date(iso);
  if (Number.isNaN(at.getTime())) return "";
  return at.toLocaleTimeString("zh-CN", {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

function remaining(iso: string, now: number) {
  const at = Date.parse(iso);
  if (!at) return "";
  const s = Math.round((at - now) / 1000);
  if (s <= 0) return "马上解除";
  if (s < 90) return "不到 1 分钟";
  if (s < 3600) return `${Math.ceil(s / 60)} 分钟`;
  const h = Math.floor(s / 3600);
  const m = Math.round((s % 3600) / 60);
  return m ? `${h} 小时 ${m} 分` : `${h} 小时`;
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
      ? "永久封禁"
      : `还剩 ${remaining(block.until || "", now)}，${clock(block.until)} 自动解除`;
    return (
      <small className="fs-block is-on">
        <i />
        这个来源现在被封着 · {left}
        {block.times > 0 ? ` · 记录中封过 ${block.times} 次` : ""}
      </small>
    );
  }
  if (block.times === 0) {
    return (
      <small className="fs-block">
        <i />
        这个来源现在没被封禁
      </small>
    );
  }
  const span = prev && clock(block.prev_until) ? `${prev}–${clock(block.prev_until)}` : last;
  return (
    <small className="fs-block">
      <i />
      这个来源现在没被封禁 · 记录中封过 {block.times} 次
      {span ? ` · 最近一次 ${span}` : ""}
    </small>
  );
}

function ago(iso: string, now: number) {
  const t = Date.parse(iso);
  if (!t) return "";
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 60) return "刚刚";
  if (s < 3600) return `${Math.floor(s / 60)} 分钟前`;
  if (s < 86400) return `${Math.floor(s / 3600)} 小时前`;
  return `${Math.floor(s / 86400)} 天前`;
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
const planeText: Record<Plane["state"], string> = {
  on: "正常",
  part: "覆盖不全",
  off: "未运行",
  unknown: "待核实",
};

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
  const kev = vuln?.group_state === "current" ? vuln.kev_by_status : undefined;
  const posture = data?.posture;
  const currentSensors = sensors.error ? undefined : sensors.data;
  const serviceLogs = currentSensors?.service_logs as
    | { state?: string; files?: { service: string; state?: string; note?: string; path: string }[] }
    | undefined;
  const sites: { watched?: boolean; log_state?: string }[] = currentSensors?.web_surfaces ?? [];
  const reading = sites.filter(site => site.watched && site.log_state === "reading").length;
  const siteGaps = currentSensors?.web_surface_gaps?.length ?? 0;
  const webDisabled = currentSensors?.options?.web_logs === false;
  const webState: Plane["state"] = webDisabled ? "off" : !sites.length ? "unknown" : reading === sites.length && !siteGaps ? "on" : "part";
  const webDetail = webDisabled ? "采集已关" : sites.length ? `${reading}/${sites.length} 站点在读` : "未核实站点";
  const fileMonitor = currentSensors?.file_integrity;
  const serviceFiles = serviceLogs?.files || [];
  const activeFiles = serviceFiles.filter(file => file.state === "active").length;
  const missingRead = !!sensors.error || !!attentionRead.error || !currentSensors || !attentionRead.data || !live;

  const gaps = useMemo<Gap[]>(() => {
    const out: Gap[] = [];
    const s = currentSensors;
    if (s && webState !== "on") {
      out.push({ key: "web-sources", what: webDisabled ? "网站日志采集已关闭" : sites.length ? `访问日志：${webDetail}` : "站点日志覆盖尚未确认",
        why: `${siteGaps ? `另有 ${siteGaps} 项站点发现缺口。` : ""}请核对停用、共享或无法关联站点的日志。`, go: "settings/sensors", action: "核对站点" });
    }
    if (s && (s.audit_health?.state !== "active" || s.kernel_events?.state !== "active" || (s.journal_lag_seconds ?? 0) >= 30)) {
      out.push({key:"audit",what:"运行行为采集需要核对",why:"审计、进程跟踪或日志延迟未达到正常状态，部分短时行为可能缺少证据。",go: "settings/sensors",action:"看采集状态"});
    }
    if (s && (fileMonitor?.state !== "active" || !!fileMonitor?.uncovered?.length)) {
      out.push({key:"files",what:"关键文件监控尚未全部就绪",why:"核对未接入或不可读的路径。未记录变化不代表文件没有变更。",go: "settings/sensors",action:"检查监控"});
    }
    if (data && (!data.status.storage_ok || data.status.collector !== "connected" || (data.status.mode === "enforce" && data.status.network !== "active"))) {
      out.push({key:"health",what:"采集、存储或防火墙未就绪",why:"不能只凭自动封禁开关判断处置有效，请先恢复主机服务。",go: "settings/sensors",action:"查看设置"});
    }
    if (serviceLogs?.state === "disabled") {
      out.push({
        key: "svc-disabled",
        what: "服务日志采集被关掉了",
        why: "数据库、FTP、邮件服务自己的登录失败记录，现在完全不会被读取",
        go: "settings/sensors",
        action: "去设置里打开",
      });
    } else if (serviceLogs?.state === "idle") {
      out.push({
        key: "svc-idle",
        what: "有些服务的登录失败，它现在看不到",
        why: "这些服务没有把登录失败写进能被读取的文件；这不代表它们没有被人试密码",
      });
    }
    for (const [i, file] of (serviceLogs?.files || []).entries()) {
      if (!file.note) continue;
      out.push({
        key: `svc-note-${i}-${file.path}`,
        what: `${labelOf(file.service)}那边，看不到谁在登录失败`,
        why: file.note,
        go: "settings/sensors",
        action: "去设置里看",
      });
    }
    if (s && (s.rotation_gaps || s.stale_web_records || s.stale_audit_records)) {
      out.push({
        key: "stale-web",
        what: "历史采集有缺口",
        why: `累计轮转缺口 ${s.rotation_gaps ?? "未知"}，超时 Web 记录 ${s.stale_web_records ?? "未知"}、审计片段 ${s.stale_audit_records ?? "未知"}。不代表当前仍在积压。`,
        go: "settings/sensors", action:"核对延迟",
      });
    }
    if (vuln) {
      if (vuln.state !== "ready" || vuln.group_state !== "current" || !vuln.completed_at || vuln.completed_at.startsWith("0001")) {
        out.push({
          key: "vuln-unknown",
          what: "漏洞核验尚未完整",
          why: "核对扫描进度、软件采集和来源状态；已有结果可能只覆盖部分组件。",
          go: "vulnerabilities",
          action: "去看查到哪一步",
        });
      }
      if (vuln.group_state === "current" && (vuln.affected ?? 0) > 0) {
        out.push({
          key: "vuln-affected",
          what: `${vuln.affected} 个风险对象判定受影响`,
          why: "先核对已知在野利用项和运行版本。对象数不是独立软件数，也不代表已被利用。",
          go: "vulnerabilities",
          action: "去看是哪几个",
        });
      }
    }
    if (data && (!data.surface || planeState(data.surface.state) !== "on")) {
      out.push({ key: "inventory", what: "资产清点或画像尚未完整", why: "核对未识别的服务、实际监听和运行版本。监听范围不代表公网可达。", go:"assets", action:"查看资产" });
    }
    if (posture && posture.open > 0) {
      out.push({
        key: "posture-open",
        what: `基线有 ${posture.open} 条待核实发现`,
        why: `其中 ${posture.high} 条高危。配置风险本身不能证明入侵。`,
        go: "posture",
        action: "去看是哪几项",
      });
    }
    if (posture && posture.unknown > 0) {
      out.push({
        key: "posture-unknown",
        what: `有 ${posture.unknown} 项检查没做成`,
        why: "没做成的检查不能算通过",
        go: "posture",
        action: "去看卡在哪",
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
    status === "loading" ? "正在读取状态…"
    : status === "risk" ? `有 ${needsYou} 件事等你确认，其中 ${danger} 件要马上处理`
    : missingRead || !inbox ? "部分状态暂未取得"
    : needsYou > 0 ? `有 ${needsYou} 件事需要确认`
    : gaps.length ? `有 ${gaps.length} 项风险与采集情况待核对`
    : snapshotPending ? "正在核对最新状态"
    : "尚未发现入侵证据";
  const sub =
    status === "loading" ? "还没有拿到主机的最新状态，现在不做任何判断"
    : missingRead || !inbox ? "采集状态或近期记录尚不完整，不能据此排除风险。"
    : status === "safe" ? "结论基于当前可用的监测；未覆盖部分仍需核对"
    : status === "attention" ? "暂未确认入侵；部分风险或监测缺口需要核对"
    : "证据已记录；处置后仍需查看回执和复核结果";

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
  const backlog = Math.max(0, (attentionRead.data?.counts?.open ?? 0) - recent.length);

  const planes: Plane[] = [
    { key: "web", label: "网站访问", state: webState, detail: webDetail },
    { key: "files", label: "关键文件", state: fimUncovered.length || fimUnwatched ? "part" : planeState(fileMonitor?.state), detail: watched === undefined ? undefined : `监控 ${watched} 个目标` },
    { key: "services", label: "服务登录", state: serviceLogs?.state === "active" && (!activeFiles || activeFiles !== serviceFiles.length) ? "part" : planeState(serviceLogs?.state), detail: serviceFiles.length ? `${activeFiles}/${serviceFiles.length} 日志在读` : undefined },
    { key: "kernel", label: "进程跟踪", state: planeState(currentSensors?.kernel_events?.state), detail: currentSensors?.kernel_events?.cpus ? `${currentSensors.kernel_events.rings}/${currentSensors.kernel_events.cpus} CPU` : undefined },
    { key: "audit", label: "内核审计", state: (currentSensors?.journal_lag_seconds ?? 0) >= 30 ? "part" : planeState(currentSensors?.audit_health?.state) },
    {
      key: "vuln",
      label: "漏洞核对",
      state: vuln?.group_state !== "current" || !vuln.completed_at || vuln.completed_at.startsWith("0001") ? "unknown" : planeState(vuln.state),
    },
    { key: "surface", label: "资产清点", state: planeState(data?.surface?.state) },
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
                <span>类状态正常</span>
              </div>
            </div>

            <div className="fs-hero-text">
              <div className={`fs-verdict is-${status}`}>{headline}</div>
              <p className="fs-note">{sub}</p>
              {!live && (
                <div className="fs-offline">
                  与主机的连接断开了，正在重连；这期间的状态可能不是最新的
                </div>
              )}
              <div className="fs-actions">
                {needsYou > 0 ? (
                  <button className="btn primary" onClick={() => go("inbox")}>
                    {snapshotPending ? "查看最新待办" : `查看 ${needsYou} 件待办`}
                    <ArrowRightIcon size={16} />
                  </button>
                ) : (!observeMode || missingRead || snapshotPending || data?.status.replay) && (
                  <button className="btn primary" onClick={refresh}>
                    刷新状态
                  </button>
                )}
                {observeMode && !data?.status.replay && !missingRead && !snapshotPending && (
                  <button className={needsYou ? "btn" : "btn primary"} onClick={enable}>
                    设置自动封禁
                  </button>
                )}
                {!loading && gaps.length > 0 && (
                  <button className="btn" onClick={() => document.getElementById("coverage-gaps")?.focus()}>
                    查看 {gaps.length} 项核对建议
                  </button>
                )}
              </div>
            </div>

            <div className="fs-hero-meta">
              <span>总览生成于</span>
              <b>{data?.generated_at ? time(data.generated_at) : "还没读到"}</b>
              {snapshotPending && <em>显示的是上次快照</em>}
            </div>
          </section>

          <HomeExecutionStatus api={api} go={go} summary={data} snapshotPending={snapshotPending} revision={revision} />
          {kev && kev.affected + kev.suspected + kev.unknown > 0 && <section className="fs-card" aria-label="在野利用风险">
            <header className="fs-head"><h3>优先核对：已知在野利用</h3><span className="fs-sub">{snapshotPending ? "上次快照" : "最近扫描"} · {time(vuln?.completed_at)}</span></header>
            <p className="fs-note">这些风险已列入 CISA KEV。以下按本机适用性分组，同一漏洞可能涉及多个对象。列入目录不能证明本机已被入侵。</p>
            <div className="fs-actions">
              {([['affected','受影响'],['suspected','疑似受影响'],['unknown','待核实']] as const).map(([statusKey,label]) => <button key={statusKey} className={statusKey === 'affected' && kev.affected ? 'btn primary' : 'btn'} disabled={!kev[statusKey]} onClick={()=>go(`vulnerabilities?kev=true&status=${statusKey}`)}>{label} {kev[statusKey]}<ArrowRightIcon size={16}/></button>)}
            </div>
          </section>}
          <div className="fs-figures">
            <button type="button" className="fs-figure" disabled={!data} onClick={() => setPanel("blocks")}>
              <span className="fs-k">生效中的来源封禁</span>
              <b className="fs-v">
                {data ? activeBlocks.length : "—"}
                <small>个</small>
              </b>
              <span className="fs-hint">
                {!data ? "正在读取防护状态" : activeBlocks.length > 0
                  ? countedBlocks.length ? `${countedBlocks.length} 个来源可计数，封禁期间丢弃 ${dropped.toLocaleString()} 个包` : "已有封禁记录，实际丢包数不可读"
                  : blockedEver > 0
                    ? `本次快照无生效封禁；保留记录涉及 ${blockedEver} 个来源`
                    : "本次快照未见生效封禁"}
              </span>
              <span className="fs-open">看是哪些、为什么</span>
            </button>
            <button type="button" className="fs-figure" disabled={!data?.today} onClick={() => setPanel("today")}>
              <span className="fs-k">今日告警涉及的观察</span>
              <b className="fs-v">
                {data?.today ? todayCount : "—"}
                <small>次</small>
              </b>
              <span className="fs-hint">
                {!data?.today ? "尚未取得今日记录" : todayCount > 0
                  ? `${todayGroups.length} 类事情，点开看分别是什么、各多少次`
                  : "今天还没有记录到异常"}
              </span>
              <span className="fs-open">看是哪几类</span>
            </button>
            <button type="button" className="fs-figure" disabled={watched === undefined} onClick={() => setPanel("files")}>
              <span className="fs-k">关键文件监控目标</span>
              <b className="fs-v">
                {watched ?? "—"}
                <small>个</small>
              </b>
              <span className="fs-hint">
                {watched === undefined ? "文件监控状态待核实" : watched > 0
                  ? "包括账号、SSH 授权与开机自启等路径"
                  : "尚未监控到关键文件，请核对采集状态"}
              </span>
              <span className="fs-open">看是哪些文件</span>
            </button>
          </div>

          <section className="fs-card">
            <header className="fs-head">
              <h3>最近发生的事</h3>
              <span className="fs-sub">已发生的与还在等你的，分开标</span>
              <button className="btn ghost sm" onClick={() => go("alerts")}>
                全部记录
              </button>
            </header>
            {attentionRead.error ? (
              <p className="fs-lead">最近的记录暂时读不到，不代表没有发生事情。</p>
            ) : recent.length === 0 ? (
              <p className="fs-lead">{!attentionRead.data ? "正在读取…" : "当前列表没有待展示的记录。"}</p>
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
                          {item.source ? ` · 来自 ${item.source}` : ""}
                        </small>
                        {item.block && <BlockLine block={item.block} now={now} />}
                      </div>
                      <span className={`fs-tag tone-${outcome.tone}`}>{outcome.text}</span>
                      {canOpen ? (
                        <button className="btn ghost sm" onClick={() => openAlert(item.id)}>
                          看详情
                        </button>
                      ) : (
                        <span className="fs-off">去告警页核对</span>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
            {backlog > 0 && (
              <button className="btn ghost sm fs-more" onClick={() => go("alerts")}>
                还有 {backlog} 条更早的记录
              </button>
            )}
          </section>
        </div>

        <aside className="fs-side">
          <section className="fs-card" id="coverage-gaps" tabIndex={-1}>
            <header className="fs-head">
              <h3>风险与采集缺口</h3>
              <span className={`fs-count ${gaps.length ? "is-warn" : ""}`}>
                {gaps.length ? `${gaps.length} 项` : missingRead || loading ? "待核实" : "暂无"}
              </span>
            </header>
            {gaps.length === 0 ? (
              <p className="fs-lead">
                {missingRead || loading ? "部分状态未取得，暂时无法确认覆盖情况。" : "在已取得的检查结果中暂未发现新的缺口。"}
              </p>
            ) : (
              <ul className="fs-gaps">
                {gaps.map((gap) => (
                  <li key={gap.key}>
                    <span className="fs-gap-ico">!</span>
                    <div className="fs-body">
                      <p>{gap.what}</p>
                      <small>{gap.why}</small>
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
              <h3>采集状态</h3>
              <span className="fs-sub">{fullPlanes}/{planes.length} 类正常</span>
            </header>
            <ul className="fs-planes">
              {planes.map((p) => (
                <li key={p.key}>
                  <span className="fs-plane-k">{p.label}</span>
                  <span className="fs-plane-detail">{p.detail}</span>
                  <span className={`fs-plane-v tone-${planeTone[p.state]}`}>{planeText[p.state]}</span>
                </li>
              ))}
            </ul>
            <p className="fs-foot-note">
              这里统计采集通道的运行状态，不是安全评分。{data?.web_sensor === "active" ? "本机 HTTP 模块已启动，请确认入口实际接入。" : "未确认本机 HTTP 模块已接入。读取日志不代表请求在进入应用前被拦截。"}
            </p>
          </section>

          <section className="fs-card">
            <header className="fs-head">
              <h3>这台服务器</h3>
            </header>
            <ul className="fs-facts">
              <li>
                <span>已发现资产</span>
                <b>{data?.surface?.assets ?? "—"}</b>
              </li>
              <li><span>所有网卡监听的资产</span><b>{data?.surface?.all_interfaces ?? "—"}</b></li>
              <li>
                <span>需要确认</span>
                <b>{inbox?.needs_you ?? "—"}</b>
              </li>
              <li>
                <span>待处理</span>
                <b>{inbox?.groups ?? "—"}</b>
              </li>
            </ul>
          </section>
        </aside>
      </div>

      <footer className="fs-footer">
        {data?.generated_at ? `最近一次检查：${time(data.generated_at)}` : "正在读取状态"}
      </footer>

      <Modal
        open={panel === "blocks"}
        onOpenChange={(o) => !o && setPanel("")}
        title="生效中的来源封禁"
        description="分别核对封禁来源、有效期限和内核实际丢包计数。"
        drawer
      >
        <div className="drawer-body">
          <div className="explain">
            <strong>为什么会被挡</strong>
            <p>
              封禁可能来自确定性规则、管理员或已授权的 AI。临时限制到期后解除；重复触发规则可能延长限制。永久封禁需管理员解除。封禁不代表此前所有请求都已被拦截。
            </p>
            <p>下面每一条都尽量写明是谁、为什么、什么时候解除；记录里找不到触发记录时，会直接说没找到，不会编一个理由。</p>
            <p>如果这里的地址属于你使用的 CDN 或共享出口，限制它可能影响正常访客。请核对归属后解除限制或加入来源白名单；临时限制以每条显示的到期时间为准。</p>
            <button className="btn subtle" onClick={() => { setPanel(""); go("actions"); }}>管理来源限制与白名单</button>
          </div>
          {activeBlocks.length === 0 ? (
            <p className="muted">此刻没有来源被挡住。</p>
          ) : (
            <ul className="home-list">
              {activeBlocks.map((b) => (
                <li key={b.source}>
                  <div className="hl-head">
                    <code>{b.source}</code>
                    <span className="fs-tag">
                      {b.origin === "autonomous"
                        ? b.permanent ? "AI 自主永久封禁" : "AI 自主封禁"
                        : b.origin === "manual"
                          ? b.permanent ? "人工永久封禁" : "人工封禁"
                          : b.permanent ? "规则永久封禁" : "规则自动封禁"}
                    </span>
                  </div>
                  <p>
                    {b.reason ? `原因：${b.reason}` : "没有找到触发它被封的那条记录"}
                    {b.times && b.times > 1 ? ` · 记录里被封过 ${b.times} 次` : ""}
                  </p>
                  <small>
                    {b.blocked_at ? `封于 ${time(b.blocked_at)} · ` : ""}
                    {b.permanent ? "不会自动解除" : `到 ${time(b.expires)} 自动解除`}
                    {b.counted ? ` · 期间挡下 ${b.dropped} 个数据包` : ""}
                  </small>
                  {b.alert_id && (
                    <button
                      className="btn subtle sm"
                      onClick={() => {
                        setPanel("");
                        openAlert(b.alert_id!);
                      }}
                    >
                      看触发它的记录
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
          <p className="fs-foot-note">
            记录里一共挡过 {blockedEver} 个来源。到期自动解除的已经不在上面；要逐个回看，可以打开原始告警。
          </p>
          {blockedEver > activeBlocks.length && (
            <button
              className="btn ghost sm"
              onClick={() => {
                setPanel("");
                go("alerts");
              }}
            >
              打开原始告警
            </button>
          )}
        </div>
      </Modal>

      <Modal
        open={panel === "today"}
        onOpenChange={(o) => !o && setPanel("")}
        title="今日告警涉及的观察"
        description={`按服务器本地日期统计，共 ${todayCount} 次观察。`}
        drawer
      >
        <div className="drawer-body">
          <div className="explain">
            <strong>怎么看这一页</strong>
            <p>按最后出现时间为今天的告警汇总。跨日合并的记录可能包含昨天的观察，次数不代表独立攻击数。</p>
            <p>每一种都写了第一次和最后一次的时间，以及几条可以点开的原始记录。日常维护记录（例如系统更新）不计入这里。</p>
          </div>
          {todayGroups.length === 0 ? (
            <p className="muted">今天还没有记录到异常。</p>
          ) : (
            <ul className="home-list">
              {todayGroups.map((g) => (
                <li key={g.kind}>
                  <div className="hl-head">
                    <strong>{g.label}</strong>
                    <span className="fs-tag">{g.count} 次</span>
                  </div>
                  <p>
                    {clock(g.first)}
                    {g.last !== g.first ? `–${clock(g.last)}` : ""}
                    {g.count > g.examples.length ? ` · 其余 ${g.count - g.examples.length} 次在记录里合并计数` : ""}
                  </p>
                  <details>
                    <summary>看这几条原始记录</summary>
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
                            {clock(e.time)} · {e.source || "本机行为"}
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
        title="关键文件监控目标"
        description="这里列出监控范围、未接入的路径和最近的采集结果。"
        drawer
      >
        <div className="drawer-body">
          <div className="explain">
            <strong>如何核对文件变化</strong>
            <p>
              这些文件决定谁能登录、谁能拿到管理员权限、机器开机时自动运行什么。
              收到变更事件后会记录监控路径和时间。
            </p>
            <p>它只记录，不拦截。系统更新也会改这些文件，所以看到记录先对一下时间是不是刚升级过。</p>
            <p>内核不告诉它是谁改的：记录里没写明的，就是没查到，不会猜一个名字。</p>
          </div>
          {fimTargets.length === 0 ? (
            <p className="muted">{watched === undefined ? "监控状态暂不可读。" : watched > 0 ? "文件清单暂时读不到，数量来自主机自己的报告。" : "当前没有已监控目标。"}</p>
          ) : (
            <>
              <p className="fs-lead">
                清单里一共 {fimTargets.length} 个位置：{watched} 个正在看着
                {fimMissing > 0 ? `，${fimMissing} 个这台机器上本来就没有（不算漏看）` : ""}
                {fimUnwatched > 0 ? `，${fimUnwatched} 个没看上` : ""}。
              </p>
              <ul className="home-list">
                {fimTargets.map((f) => (
                  <li key={f.path} className={f.state === "watched" ? "" : "is-quiet"}>
                    <div className="hl-head">
                      <code>{f.path}</code>
                      <span className="fs-tag">{fimKindLabel(f.kind)}</span>
                      {f.state === "missing" && <span className="fs-tag tone-warn">这台机器上没有</span>}
                      {f.state === "unwatched" && <span className="fs-tag tone-bad">没看上</span>}
                    </div>
                    <small>{f.why}</small>
                  </li>
                ))}
              </ul>
            </>
          )}
          {fimUncovered.length > 0 && (
            <p className="fs-foot-note">这些原本要看，但没看上：{fimUncovered.join("、")}</p>
          )}
        </div>
      </Modal>
    </div>
  );
}

function fimKindLabel(kind: string) {
  switch (kind) {
    case "credential":
      return "账号与密码";
    case "authorization":
      return "免密登录与提权";
    case "scheduled":
      return "开机与定时任务";
    default:
      return "关键文件";
  }
}

function labelOf(service: string) {
  switch (service) {
    case "mysql":
      return "数据库";
    case "postfix":
    case "dovecot":
      return "邮件服务";
    case "vsftpd":
      return "文件传输";
    default:
      return service;
  }
}
