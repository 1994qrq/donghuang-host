import { tr, labelsForUI } from "./language";
import { recordText } from "./record-text";
import { useEffect, useRef, useState } from "react";
import {
  ArrowClockwiseIcon,
  ChatsCircleIcon,
  CheckIcon,
  PaperPlaneRightIcon,
  PencilSimpleIcon,
  SparkleIcon,
  TrashSimpleIcon,
} from "@phosphor-icons/react";
import type { API } from "./api";
import { useResource } from "./api";
import { Empty, ErrorBox, Modal, PageTitle, time } from "./components";
import { ActionDialog } from "./incidents";
import { SourceProtectionCard, useProtectionRefresh } from "./source_protection";
import { RepairDialog } from "./repairs";
import { SuggestedCommands as Commands } from "./suggested_commands";
import { AssetDetail } from "./assets";
import { VulnerabilityDrawer } from "./vulnerabilities";
import type {
  ActionRequest,
  ChatAction,
  ChatMessage,
  ChatRef,
  ChatCheck,
  ChatSuggestion,
  Conversation,
  ConversationItem,
} from "./types";

export type ChatSubject = {
  read_only?: boolean;
  kind: "alert" | "inbox" | "vulnerability" | "asset" | "host";
  id?: string;
  ids?: string[];
  label?: string;
  question?: string;
};

type Preview = {
  subject: ChatRef;
  refs: ChatRef[];
  payload: unknown;
  model: string;
  ready: boolean;
  problem: string;
  existing: { id: string; title: string; updated: string }[];
};

const refKinds: Record<string, string> = labelsForUI(() => ({
  alert: tr("告警", "Alert"),
  asset: tr("资产", "Assets"),
  vulnerability: tr("漏洞", "Vulnerabilities"),
  inbox: tr("待处理事项", "Inbox item"),
  host: tr("整台服务器", "Entire host"),
}));
const openQuestions = labelsForUI(() => ([
  tr("这台服务器现在安全吗？", "Is this server safe right now?"),
  tr("最需要我做的三件事是什么？", "What three things need my attention first?"),
  tr("最近有人攻击我吗？", "Has anyone attacked this server recently?"),
  tr("哪些漏洞要先修，怎么修？", "Which vulnerabilities should I fix first, and how?"),
]));

const actionWords: Record<string, string> = labelsForUI(() => ({
  block: tr("封禁来源", "Block source"),
  release: tr("解除封禁", "Unblock"),
  resolve: tr("标记已处理", "Mark resolved"),
  false_positive: tr("标记误报", "Mark false positive"),
  restrict_port: tr("限制端口访问", "Restrict port access"),
  release_port: tr("解除端口限制", "Remove port restrictions"),
  limit_rate: tr("限制新连接速率", "Limit new connection rate"),
  stop_service: tr("停止服务", "Stop service"),
  start_service: tr("恢复服务", "Restore service"),
  quarantine_file: tr("隔离文件", "Quarantine file"),
  restore_file: tr("恢复隔离文件", "Restore quarantined file"),
  kill_process: tr("结束进程", "Terminate process"),
  disable_unit: tr("禁用自启项", "Disable startup item"),
  enable_unit: tr("恢复自启项", "Restore startup item"),
}));

function openChat(id: string) {
  location.hash = "chat/" + id;
}

// The start dialog shows exactly what leaves the host before anything does;
// pressing start is the operator's consent for this conversation.
function StartDialog({
  api,
  subject,
  close,
  onStarted,
}: {
  api: API;
  subject: ChatSubject;
  close: () => void;
  onStarted?: () => void;
}) {
  const [preview, setPreview] = useState<Preview>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [question, setQuestion] = useState(subject.question || "");
  const open = subject.kind === "host";
  // Callers build the subject inline, so compare it by value: the console
  // re-renders every second and must not ask for the preview each time.
  const key = JSON.stringify(subject);
  const go = (id: string) => {
    onStarted?.();
    close();
    openChat(id);
  };
  // One matter has one conversation: when this one was analysed before, go
  // back to that conversation instead of offering to start another.
  const [returning, setReturning] = useState(false);
  useEffect(() => {
    let gone = false;
    api<Preview>("/api/v1/conversations/preview", {
      method: "POST",
      body: key,
    })
      .then(async (p) => {
        if (gone) return;
        if (!subject.read_only && !subject.question && !open && p.ready && p.existing.length > 0) {
          setReturning(true);
          const c = await api<Conversation>("/api/v1/conversations", {
            method: "POST",
            body: key,
          });
          if (!gone) go(c.id);
          return;
        }
        setPreview(p);
      })
      .catch((e) => {
        if (!gone) {
          setReturning(false);
          setError((e as Error).message);
        }
      });
    return () => {
      gone = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api, key]);
  return (
    <Modal
      open
      onOpenChange={(v) => {
        if (!v) close();
      }}
      title={subject.read_only ? tr("重新核查当前对象", "Reassess this target") : open ? tr("问问 AI", "Ask AI") : tr("AI 解析", "AI analysis")}
      description={
        subject.read_only ? tr("开始后会新建只读对话，重新读取当前证据。原自主调查及核查记录保留，不继承执行授权。", "Start a new read-only chat with fresh evidence. Keep the original investigation and checks without inheriting execution privileges.") : open
          ? tr("关于这台服务器的安全问题都可以直接问。AI 会先看一遍服务器此刻的情况，需要时自己去查文件、进程和记录，再回答。", "Ask about this server’s security. AI reviews current state and may check files, processes and logs before responding.")
          : tr("把这件事交给 AI：它会自己去查相关的文件、进程和记录（只读），查清楚再告诉你是什么、要不要紧、怎么办。", "AI can read related files, processes and logs to assess what happened, its significance and next steps.")
      }
    >
      <div className="dialog-body form-stack chat-start">
        {open && (
          <div className="chat-ask">
            <textarea
              value={question}
              maxLength={2000}
              autoFocus
              rows={3}
              aria-label={tr("你的问题", "Your question")}
              placeholder={tr("想问什么？例如：我的网站最近被人扫描了吗？", "For example, has my website been scanned recently?")}
              onChange={(e) => setQuestion(e.target.value)}
            />
            <div className="chat-quick">
              {openQuestions.map((q) => (
                <button key={q} type="button" onClick={() => setQuestion(q)}>
                  {q}
                </button>
              ))}
            </div>
          </div>
        )}
        <ErrorBox message={error} />
        {!preview && !error && (
          <p className="muted">
            {returning
              ? tr("这件事之前解析过，正在回到那次对话…", "Opening the existing analysis…")
              : tr("正在整理要发送的内容…", "Preparing outgoing content…")}
          </p>
        )}
        {preview && (
          <>
            {preview.existing.length > 0 && (
              <div className="chat-existing">
                <strong>{tr("之前已经解析过这件事", "Already analysed")}</strong>
                {preview.existing.slice(0, 3).map((c) => (
                  <button
                    key={c.id}
                    className="link-btn"
                    onClick={() => go(c.id)}
                  >
                    {tr("继续「", "Continue “")}{recordText(c.title)}{tr("」", "”")} · {time(c.updated)}
                  </button>
                ))}
              </div>
            )}
            <div>
              <strong className="chat-start-label">{tr("AI 会一起参考", "Also referencing ")}</strong>
              <ul className="chat-start-refs">
                {preview.refs.map((r) => (
                  <li key={r.kind + r.id}>
                    <span>{handleText(r.handle)}</span>
                    {recordText(r.label)}
                  </li>
                ))}
              </ul>
            </div>
            <p className="chat-privacy">
              {tr("IP 地址和账号名会先替换成代号（如「外部地址A」「账号A」）再发送，界面上会还原成真实值；告警摘要、文件路径和程序名会原样发送。每次提问都会附上服务器当时的封禁、端口限制和待处理情况。", "Addresses and usernames use aliases in transit and are restored in the console. Alert summaries, paths and program names are sent as shown. Every question includes current blocks, port restrictions and pending items.")}
            </p>
            <details className="chat-payload">
              <summary>{tr("查看将要发送的完整内容", "Review everything to be sent")}</summary>
              <pre>{JSON.stringify(preview.payload, null, 2)}</pre>
            </details>
            {!preview.ready && (
              <p className="chat-problem">
                {recordText(preview.problem)}
                <a href="#ai" onClick={close}>
                  {tr("去「AI 模型」页", "Open AI models")}
                </a>
              </p>
            )}
          </>
        )}
        <div className="dialog-actions">
          <button className="btn subtle" type="button" onClick={close}>
            {tr("取消", "Cancel")}
          </button>
          <button
            className="btn primary"
            disabled={!preview?.ready || busy}
            onClick={async () => {
              setBusy(true);
              setError("");
              try {
                const c = await api<Conversation>("/api/v1/conversations", {
                  method: "POST",
                  body: JSON.stringify(
                    open ? { ...subject, question: question.trim() } : subject,
                  ),
                });
                go(c.id);
              } catch (e) {
                setError((e as Error).message);
              } finally {
                setBusy(false);
              }
            }}
          >
            <SparkleIcon />
            {busy
              ? tr("正在发起…", "Starting…")
              : open
                ? question.trim()
                  ? tr("发送", "Send")
                  : tr("让 AI 做一次整体检查", "Review the whole host")
                : preview?.model
                  ? tr("开始解析（{0}）", "Start analysis ({0})", preview.model)
                  : tr("开始解析", "Start analysis")}
          </button>
        </div>
      </div>
    </Modal>
  );
}

// The name the model uses for a record it was given, such as 告警1. In English
// text it writes "alert 1", so the list says the same.
const handleText = (handle = "") =>
  handle.replace(/^(告警|资产|漏洞)(?=\d)/, (kind) =>
    kind === "告警" ? tr("告警", "Alert ") : kind === "资产" ? tr("资产", "Asset ") : tr("漏洞", "Vulnerability "));

export function AnalyzeButton({
  api,
  subject,
  onStarted,
  className = "btn subtle",
  label = tr("AI 解析", "AI analysis"),
}: {
  api: API;
  subject: ChatSubject;
  onStarted?: () => void;
  className?: string;
  label?: string;
}) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button
        className={`${className} ai-analyze`}
        onClick={() => setOpen(true)}
      >
        <SparkleIcon weight="fill" /> {label}
      </button>
      {open && (
        <StartDialog
          api={api}
          subject={subject}
          close={() => setOpen(false)}
          onStarted={onStarted}
        />
      )}
    </>
  );
}

function actionRequest(
  a: ChatAction,
  s: ChatSuggestion,
  alert?: string,
): Partial<ActionRequest> | undefined {
  const reason = tr("采纳 AI 解析建议：{0}", "Accept AI suggestion: {0}", s.title).slice(0, 200);
  const common = { kind: a.kind, alert_id: a.alert_id || alert || "", reason };
  switch (a.kind) {
    case "block":
      return { ...common, source: a.source, permanent: a.permanent, ...(a.permanent ? { ttl_seconds: 0 } : a.ttl_seconds !== undefined ? { ttl_seconds: a.ttl_seconds } : {}) };
    case "release":
      return { ...common, source: a.source };
    case "resolve":
    case "false_positive":
      return { kind: a.kind, alert_id: a.alert_id, reason };
    case "stop_service":
    case "start_service":
      return { ...common, asset_id: a.asset_id, unit: a.unit };
    case "quarantine_file":
      return {
        kind: "quarantine_file",
        path: a.path,
        alert_id: alert || "",
        reason,
      };
    case "kill_process":
      return {
        kind: "kill_process",
        pid: a.pid,
        alert_id: alert || "",
        reason,
      };
    case "disable_unit":
    case "enable_unit":
      return { ...common, unit: a.unit };
    case "restore_file":
      return { ...common, path: a.path, quarantine_id: a.quarantine_id };
    case "release_port":
      return { ...common, asset_id: a.asset_id, restriction_id: a.restriction_id, port: a.port, protocol: a.protocol };
    case "restrict_port":
    case "limit_rate":
      return {
        ...common,
        asset_id: a.asset_id,
        port: a.port,
        protocol: a.protocol,
        allowed_sources: a.allowed_sources?.slice(),
        ...(a.kind === "restrict_port" && a.permanent ? { ttl_seconds: 0 } : a.ttl_seconds !== undefined ? { ttl_seconds: a.ttl_seconds } : {}),
        ...(a.kind === "restrict_port" ? { permanent: a.permanent } : a.rate_per_second !== undefined ? { rate_per_second: a.rate_per_second } : {}),
      };
    default:
      return undefined;
  }
}

export const checkNames: Record<string, string> = labelsForUI(() => ({
  read_file: tr("查看文件", "Read file"),
  file_info: tr("文件属性", "File metadata"),
  list_dir: tr("列出目录", "List directory"),
  process: tr("查看进程", "Inspect process"),
  service: tr("查看服务", "Inspect service"),
  scheduled_tasks: tr("定时任务", "Scheduled jobs"),
  logins: tr("登录记录", "Login record"),
  events: tr("相关记录", "Related records"),
  listeners: tr("监听端口", "Listening ports"),
  account: tr("账号信息", "Account details"),
  package: tr("软件包", "Package"),
  find_files: tr("查找文件", "Find files"),
  search_text: tr("搜索内容", "Search contents"),
  http_get: tr("请求本机网站", "Request local website"),
  port_probe: tr("探测本机端口", "Check local port"),
  firewall_rules: tr("防火墙规则", "Firewall rules"),
}));

// What the assistant looked at on the server for a reply, so the owner can
// see what the answer rests on.
function Checks({ items, live }: { items: ChatCheck[]; live?: boolean }) {
  return (
    <details className="chat-checks" open={live || items.length <= 4}>
      <summary>
        {live ? tr("正在收集调查证据", "Gathering evidence") : tr("本轮调查证据", "Evidence this round")} {tr("{0} 项", "{0} entries", items.length)}
        <small>{tr("只读，没有改动服务器", "Read only. No host changes.")}</small>
      </summary>
      <ul>
        {items.map((c, i) => (
          <li key={i} className={c.failed ? "failed" : ""}>
            <b>{c.origin==="inventory_prefetch"?tr("系统预先读取 · ", "Preloaded · "):tr("AI 请求 · ", "Requested by AI · ")}{checkNames[c.tool] || c.tool}</b>
            {c.target && <code>{recordText(c.target)}</code>}
            <span>{recordText(c.result)}</span>
          </li>
        ))}
      </ul>
    </details>
  );
}

function Suggestion({
  conversationID,
  changed,
  api,
  s,
  decide,
  run,
  recover,
  stale,
  refreshing,
  pending,
  requestPlan,
}: {
  conversationID: string;
  changed: () => void;
  api: API;
  s: ChatSuggestion;
  decide: (status: string, note?: string) => void;
  run: () => void;
  recover: (request: Partial<ActionRequest>) => void;
  stale: boolean;
  refreshing: boolean;
  pending: boolean;
  requestPlan?: () => Promise<void>;
}) {
  const [repair, setRepair] = useState(false);
  const [planning, setPlanning] = useState(false);
  const execution = s.execution;
  const plainAdvice = !s.action && !s.repair_plan;
  const actionSupported = !s.action || actionRequest(s.action, s) !== undefined;
  const executable = actionSupported && (plainAdvice || execution?.state === "ready" || execution?.state === "failed");
  const protection = execution?.source_protection;
  return (
    <li className={`chat-suggestion ${s.status}`}>
      <div>
        <strong>{recordText(s.title)}</strong>
        {s.detail && s.detail.split("\n").map((line, i) => <p key={i}>{recordText(line)}</p>)}
        {!!s.commands?.length && <Commands lines={s.commands} />}
        {plainAdvice && <p className="muted" role="status">{tr("这是文字建议，尚无可执行方案；记录建议不会更改服务器。", "Text suggestion only. Recording it does not change the host.")}</p>}
        {!actionSupported && <p className="muted" role="status">{tr("该动作类型尚未接入执行入口，未转换或执行其他动作。请让 AI 重新生成受支持的方案。", "Unsupported action. No substitute was executed. Ask AI for a supported plan.")}</p>}
        {s.action && (
          <small className="chat-action-tag">
            {tr("建议动作：", "Suggested action: ")}{actionWords[s.action.kind] || s.action.kind} ·{" "}
            {s.action.target}
          </small>
        )}
        {s.action?.network_scope === "private" && <small className="muted">{tr("来源范围：私有/共享及链路本地来源。预览中会列出具体 IP/CIDR，确认前可以调整。", "Sources: private, shared and link-local. Adjust the IPs and CIDRs in the preview before confirming.")}</small>}
        {s.note && s.status !== "open" && (
          <small className="muted">{recordText(s.note)}</small>
        )}
        {execution && <p role="status">{recordText(execution.detail)}</p>}
        {execution?.receipt && <details><summary>{tr("查看执行回执", "View receipt")}</summary><p>{recordText(execution.receipt.detail)}</p><small>{execution.receipt.time} · {execution.receipt.id}</small>{!!execution.receipt.related_alert_ids?.length && <p>{tr("已关联处理 ", "Related records resolved: ")}{tr("{0} 条记录", "{0} records", execution.receipt.related_alert_ids.length)}</p>}</details>}
        {protection && <SourceProtectionCard value={protection} stale={stale} refreshing={refreshing} retry={changed} choose={(req) => {
          if (req.kind === s.action?.kind && executable) recover({...req, conversation_id: conversationID, suggestion_id: s.id});
          else recover(req);
        }} />}
        {s.repair_plan && <small>{tr("修复计划须单独预检并确认。软件升级、命令和重启没有通用撤销；结果请查看修复回执。", "Repairs need separate preflight and confirmation. There is no universal undo for upgrades, commands or restarts. Review the repair receipt.")}</small>}
      </div>
      <div className="chat-suggestion-actions">
        {protection ? null : (s.action || s.repair_plan) && !executable ? (
          <>
            {execution?.repair_job_id && <button className="btn subtle" onClick={() => setRepair(true)}>{tr("查看修复回执", "View repair receipt")}</button>}
            {execution?.settle && <button className="btn primary" onClick={() => recover(execution.settle!)}>{tr("关联处理已覆盖记录…", "Resolve covered records…")}</button>}
            {execution?.recovery && <button className="btn subtle" onClick={() => recover(execution.recovery!)}>{recordText(execution.recovery_label)}</button>}
            {!execution && actionSupported && <span>{tr("正在核对真实执行状态…", "Checking actual execution…")}</span>}
          </>
        ) : s.status === "open" || !!s.action ? (
          <>
            {s.repair_plan ? (
              <button className="btn primary" onClick={() => setRepair(true)}>
                {tr("预览备份与修复…", "Preview backup and repair…")}
              </button>
            ) : s.action ? (
              <button className="btn primary" onClick={run} disabled={pending}>
                {tr("预览并确认执行…", "Preview and confirm…")}
              </button>
            ) : (
              <button
                className="btn primary"
                disabled={pending}
                onClick={() => decide("adopted", tr("仅记录建议，未执行系统操作", "Recommendation recorded without execution"))}
              >
                <CheckIcon />{tr(" 记录建议（不执行）", " Record only")}
              </button>
            )}
            <button
              className="btn subtle"
              onClick={() => decide("dismissed", tr("管理员未采纳", "Declined by administrator"))}
            >
              {tr("不采纳", "Decline")}
            </button>
          </>
        ) : (
          <>
            <span className={`chat-decision ${s.status}`}>
              {s.status === "adopted" ? plainAdvice ? tr("已记录建议（未执行）", "Suggestion recorded without execution") : tr("已采纳", "Accepted") : tr("未采纳", "Declined")}
            </span>
            {!s.repair_plan && <button className="link-btn" onClick={() => decide("open")}>
              {tr("重新考虑建议（不改变系统）", "Reconsider without changing the host")}
            </button>}
          </>
        )}
        {(plainAdvice || !actionSupported) && requestPlan && <button className="btn primary" disabled={pending || planning} onClick={async () => {
          setPlanning(true);
          try { await requestPlan(); } finally { setPlanning(false); }
        }}>{planning ? tr("正在请求执行方案…", "Requesting a plan…") : tr("让 AI 生成执行方案", "Ask AI for an action plan")}</button>}
      </div>
      {repair && s.repair_plan && (
        <RepairDialog
          api={api}
          plan={{...s.repair_plan, conversation_id: conversationID, suggestion_id: s.id}}
          jobID={execution?.repair_job_id}
          onExecuted={changed}
          close={() => { setRepair(false); changed(); }}
        />
      )}
    </li>
  );
}

const quickPrompts = labelsForUI(() => ([
  tr("这个危险吗？", "Is this dangerous?"),
  tr("我现在第一步该做什么？", "What should I do first?"),
  tr("如果不处理会怎样？", "What happens if I leave it alone?"),
  tr("你再仔细查一遍", "Please check again carefully."),
]));
const hostPrompts = labelsForUI(() => ([
  tr("最需要先做哪件事？", "What is most urgent?"),
  tr("哪些漏洞要先修？", "Which vulnerabilities need fixing first?"),
  tr("最近有人攻击我吗？", "Has anyone attacked this server recently?"),
  tr("还有哪些防护没开？", "Which protections are still off?"),
]));

const outcomeNames:Record<string,string>=labelsForUI(() => ({investigating:tr("正在调查", "Investigating"),submitting:tr("正在提交", "Submitting"),submitted:tr("已提交，等待回执", "Submitted, awaiting receipt"),succeeded:tr("执行器已完成", "Executor finished"),failed:tr("本次未成功", "Unsuccessful"),incomplete:tr("缺少证据", "Missing evidence"),no_action:tr("没有提交处置", "No action submitted"),sampled:tr("已抽查，未提交处置", "Sampled, no action submitted"),needs_review:tr("需要复核", "Review required"),unsupported:tr("缺少执行能力", "Executor unavailable"),uncertain:tr("实际结果待核对", "Verify actual result"),blocked:tr("执行受阻", "Action blocked"),superseded:tr("证据已变化，原建议失效", "Evidence changed. Suggestion expired."),stopped:tr("已停止", "Stopped"),not_submitted:tr("未提交执行", "Not submitted"),closed_unknown:tr("已按未知结案", "Closed as unknown"),unavailable:tr("暂无匹配回执", "No matching receipt"),loading:tr("正在读取案件", "Reading case")}));

// Opens a conversation about the whole server from anywhere.
export function AskButton({
  api,
  className = "btn primary",
  label = tr("问问 AI", "Ask AI"),
  startOpen = false,
  question,
  onClose,
}: {
  api: API;
  className?: string;
  label?: string;
  startOpen?: boolean;
  // A question to start from; the owner can still change it.
  question?: string;
  onClose?: () => void;
}) {
  const [open, setOpen] = useState(startOpen);
  return (
    <>
      <button
        className={`${className} ai-analyze`}
        onClick={() => setOpen(true)}
      >
        <SparkleIcon weight="fill" /> {label}
      </button>
      {open && (
        <StartDialog
          api={api}
          subject={{ kind: "host", question }}
          close={() => {
            setOpen(false);
            onClose?.();
          }}
        />
      )}
    </>
  );
}

function ReplyFailure({ message, autonomous }: { message: ChatMessage; autonomous: boolean }) {
  const attempts = message.model_attempts || [];
  const last = attempts.at(-1);
  const correction = attempts.find(a => a.recovery);
  const legacy = autonomous && message.failure_code === "model_output" && !message.model && !attempts.length;
  return <>
    <p>{legacy ? tr("旧版记录未包含模型调用，无法确认这次失败的具体原因。", "This older record has no model history. The cause of failure is unknown.") : autonomous ? recordText(message.error?.replace(/，?请(?:点「重试」|重试).*$/, "。")) : recordText(message.error)}</p>
    {!!message.checks?.length && <p>{tr("已保留 ", "Retained ")}{message.checks.filter(c => !c.failed).length}{tr(" 项核查结果，", " checks, ")}{message.checks.filter(c => c.failed).length}{tr(" 项核查失败。本条没有生成处置结论。", " checks failed. No action conclusion was produced.")}</p>}
    {last && <details><summary>{tr("第 ", "Round ")}{last.round}{tr(" 轮 · ", " · ")}{tr("{0} 次调用", "{0} calls ", attempts.length)}{correction ? tr(" · 第 {0} 轮已自动纠正{1}", " · Round {0} corrected automatically{1}", correction.round, correction.failure_code ? tr("（失败）", " (failed)") : tr("（成功）", " (succeeded)")) : ""}</summary>
      <ol>{attempts.map((a, i) => <li key={i}>{tr("第 ", "Round ")}{a.round}{tr(" 轮 · ", " · ")}{a.model} · {a.recovery ? tr("自动纠正", "Automatic correction") : tr("回答", "Response")}{tr("：", ": ")}{a.failure_code || tr("通过校验", "Validated")}</li>)}</ol>
    </details>}
  </>;
}

function Thread({
  api,
  id,
  tick,
  bump,
  openAlert,
  refresh,
}: {
  api: API;
  id: string;
  tick: number;
  bump: () => void;
  openAlert: (id: string) => void;
  refresh: () => void;
}) {
  const { data, error, loading, retry } = useResource<Conversation>(
    api,
    `/api/v1/conversations/${id}`,
    tick,
    2000,
  );
  useProtectionRefresh(data?.messages.flatMap((m) => m.suggestions?.map((s) => s.execution?.source_protection) || []) || [], retry);
  const [text, setText] = useState("");
	const [sending,setSending]=useState(false);
	const posting=useRef(false), delivery=useRef({text:"",id:""});
  const [problem, setProblem] = useState("");
  const [renaming, setRenaming] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [running, setRunning] = useState<{
    s: ChatSuggestion;
    req: Partial<ActionRequest>;
  } | null>(null);
  const [asset, setAsset] = useState("");
  const [finding, setFinding] = useState("");
  const end = useRef<HTMLDivElement>(null);
  const count = data?.messages.length || 0;
  useEffect(() => {
    end.current?.scrollIntoView({ block: "end" });
  }, [count, data?.pending, data?.working?.length]);
  // Poll from the thread itself while a reply is on its way: a conversation
  // started from this page is not in the list the page loaded earlier.
  const pending = !!data?.pending;
  const outcomeBusy=!!data?.outcome && ["loading","investigating","submitting","submitted"].includes(data.outcome.state);
  useEffect(()=>{if(!outcomeBusy || pending)return;const t=setTimeout(retry,3000);return ()=>clearTimeout(t);},[outcomeBusy,pending,retry,data]);
  useEffect(() => {
    if (!pending) return;
    const t = setInterval(bump, 1500);
    return () => clearInterval(t);
  }, [pending]);
  if (!data)
    return (
      <div className="chat-thread">
        <ErrorBox message={error} />
      </div>
    );
  const call = async (path: string, init: RequestInit) => {
    setProblem("");
    try {
      await api(path, init);
      bump();
    } catch (e) {
      setProblem((e as Error).message);
    }
  };
  const send = async (q: string) => {
    const value=q.trim(); if (!value || (!autonomous && data.pending) || posting.current) return;
    posting.current=true;setSending(true);setProblem("");
    try {
      if (autonomous) {
        if(delivery.current.text!==value) delivery.current={text:value,id:typeof crypto.randomUUID==='function'?crypto.randomUUID():Array.from(crypto.getRandomValues(new Uint32Array(4))).join('-')};
        const child=await api<{id:string}>(`/api/v1/conversations/${id}/followup`,{method:"POST",body:JSON.stringify({text:value,request_id:delivery.current.id})});
        openChat(child.id);delivery.current={text:"",id:""};
      } else {await api(`/api/v1/conversations/${id}/messages`,{method:"POST",body:JSON.stringify({text:value})});}
      setText("");bump();
    } catch(e){setProblem((e as Error).message);} finally {posting.current=false;setSending(false);}
  };
  const decide =
    (s: ChatSuggestion) =>
    (status: string, note = "") =>
      call(`/api/v1/conversations/${id}/suggestions/${s.id}`, {
        method: "POST",
        body: JSON.stringify({ status, note }),
      });
  const lastFailed = data.messages[count - 1]?.error;
  const autonomous = !!(data.autonomy_task || data.autonomy_mode || data.autonomy_scope);
  const freshSubject: ChatSubject = {kind: data.subject.kind, id: data.subject.id, label: data.subject.label,question:tr("按这个对象的当前证据核查是否需要处置。如有可行方案，请准备供我预览；不要依据旧调查宣称已执行。", "Use current evidence to assess whether this target needs action. Prepare any viable plan for review. Do not infer execution from earlier investigations."),
    ...(data.subject.kind === "inbox" ? {ids: (data.refs || []).filter(r => r.kind === "alert").map(r => r.id)} : {})};
  const firstAlert = (data.refs || []).find((r) => r.kind === "alert")?.id;
  const groups = ["alert", "asset", "vulnerability"].map((k) => ({
    k,
    refs: (data.refs || []).filter((r) => r.kind === k),
  }));
  return (
    <>
      <section className="chat-thread">
        <header className="chat-head">
          {renaming === null ? (
            <>
              <div>
                <h2>{recordText(data.title)}</h2>
                <small>
                  {refKinds[data.subject.kind]}
                  {data.subject.kind === "host"
                    ? ""
                    : ` · ${recordText(data.subject.label)}`}{" "}
                  {data.autonomy_task && data.subject.kind === "alert"
                    ? <>{tr(" · 原事件 ", " · Original event ")}{data.observed_at ? time(data.observed_at) : tr("时间未保留", "Time not retained")}{tr(" · 调查开始 ", " · Investigation started ")}{time(data.created)}</>
                    : <>{tr(" · 开始于 ", " · Started ")}{time(data.created)}</>}
                </small>
              </div>
              <button
                className="icon-btn"
                title={tr("重命名", "Rename")}
                aria-label={tr("重命名对话", "Rename chat")}
                onClick={() => setRenaming(data.title)}
              >
                <PencilSimpleIcon size={18} />
              </button>
              <button
                className="icon-btn"
                title={tr("删除对话", "Delete chat")}
                aria-label={tr("删除对话", "Delete chat")}
                onClick={() => setDeleting(true)}
              >
                <TrashSimpleIcon size={18} />
              </button>
            </>
          ) : (
            <form
              className="chat-rename"
              onSubmit={async (e) => {
                e.preventDefault();
                await call(`/api/v1/conversations/${id}`, {
                  method: "PUT",
                  body: JSON.stringify({ title: renaming }),
                });
                setRenaming(null);
              }}
            >
              <input
                value={renaming}
                maxLength={24}
                autoFocus
                onChange={(e) => setRenaming(e.target.value)}
                aria-label={tr("对话名", "Chat title")}
              />
              <button className="btn primary">{tr("保存", "Save")}</button>
              <button
                type="button"
                className="btn subtle"
                onClick={() => setRenaming(null)}
              >
                {tr("取消", "Cancel")}
              </button>
            </form>
          )}
        </header>
        {data.outcome && <div className="investigation-outcome" role="status"><strong>{tr("调查结果 · ", "Findings · ")}{outcomeNames[data.outcome.state] || data.outcome.state}</strong>
          {data.outcome.component_scope && <small>{tr("共 ", "Total ")}{tr("{0} 条漏洞记录，本轮选取 ", "{0} vulnerability records. Selected this round: ", data.outcome.component_scope.total)}{data.outcome.component_scope.selected}{tr(" 条；选取不等于已核实。", ". Selection does not imply verification. ")}{data.outcome.component_scope.source_gaps ? tr(" {0} 条的公告来源不完整。", " {0} records lack complete advisory sources.", data.outcome.component_scope.source_gaps) : ""}</small>}
          <p>{recordText(data.outcome.next)}</p><details><summary>{tr("案件记录与依据", "Case records and evidence")}</summary><p>{recordText(data.outcome.detail)}</p>{data.outcome.verified && <small>{tr("已有执行器核验回执；漏洞是否修复以复测为准。", "Executor receipt verified. Retest to confirm remediation.")}</small>}</details>
          {data.outcome.job_id && <div><small>{tr("作业 ", "Job ")}{data.outcome.job_id}</small> · <a href={data.outcome.operation_kind==="action"?"#changes":`#repairs/${encodeURIComponent(data.outcome.job_id)}`}>{tr("查看执行回执", "View receipt")}</a></div>}
        </div>}
        {data.parent_investigation && <p className="investigation-origin">{tr("这条追问只读取证据，不能发起处置。 ", "This follow-up is read only. It cannot initiate actions. ")}<a href={`#chat/${data.parent_investigation}`}>{tr("返回原调查与回执", "Back to original investigation and receipts")}</a></p>}
        <div className="chat-messages" aria-live="polite">
          {data.messages.map((m) =>
            m.role === "user" ? (
              <div key={m.id} className="chat-bubble user">
                <p>{recordText(m.text)}</p>
                <small>{time(m.time)}</small>
              </div>
            ) : m.error ? (
              <div key={m.id} className="chat-bubble failed">
                {!!m.checks?.length && <Checks items={m.checks} />}
                <ReplyFailure message={m} autonomous={autonomous} />
                <small>{time(m.time)}</small>
              </div>
            ) : (
              <div key={m.id} className="chat-bubble ai">
                <div className="chat-ai-head">
                  <SparkleIcon weight="fill" />
                  <span>{tr("AI 解析", "AI analysis")}</span>
                  {m.model && <code>{m.model}</code>}
                  <small>{time(m.time)}</small>
                </div>
                {!!m.checks?.length && <Checks items={m.checks} />}
                {m.text.split(/\n+/).map((line, i) => (
                  <p key={i}>{line}</p>
                ))}
                {!!m.suggestions?.length && (
                  <>
                    <h4>{tr("建议", "Suggestions")}</h4>
                    <ol className="chat-suggestions">
                      {m.suggestions.map((s) => autonomous ? (
                        <li key={s.id}><strong>{recordText(s.title)}</strong><p>{recordText(s.detail)}</p><small>{tr("调查时的建议，执行情况见上方案件记录。", "Suggestions from this investigation. Check execution in the case above.")}</small></li>
                      ) : (
                        <Suggestion
                          conversationID={id}
                          changed={bump}
                          stale={!!error}
                          refreshing={loading}
                          api={api}
                          key={s.id}
                          s={s}
                          pending={!!data.pending}
                          requestPlan={data.read_only ? undefined : () => send(tr("请针对这条建议继续核查并生成可在控制台预览和确认的执行方案：{0}\n{1}\n请使用工具确认真实资产、当前来源策略和业务影响，提供受支持的 action 或 repair_plan；保留所需允许来源。此次请求是生成方案，不是宣称操作已执行；如确实无法执行，请列出具体缺口。", "Investigate this suggestion and prepare a plan for console preview and confirmation: {0} {1} Use tools to verify assets, current source rules and business impact. Keep required sources allowed. Provide a supported action or repair_plan, or state specific gaps. Do not claim execution.", s.title, s.detail.slice(0, 1200)))}
                          decide={decide(s)}
                          recover={(req) => setRunning({s, req})}
                          run={() => {
                            const request = s.action && actionRequest(s.action, s, firstAlert);
                            if (!request) { setProblem(tr("该建议尚无受支持的执行动作，请先生成执行方案。", "No supported action yet. Generate a plan first.")); return; }
                            setRunning({ s, req: { ...request, conversation_id: id, suggestion_id: s.id } });
                          }}
                        />
                      ))}
                    </ol>
                  </>
                )}
              </div>
            ),
          )}
          {data.pending && (
            <div className="chat-bubble ai working">
              {!!data.working?.length && <Checks items={data.working} live />}
              <div className="thinking">
                <span className="dots">
                  <i />
                  <i />
                  <i />
                </span>
                {data.working?.some((c) => c.running)
                  ? tr("正在核查文件，进度见上方…", "Checking files. See progress above…")
                  : data.working?.length
                  ? tr("AI 正在根据查到的内容分析…", "Analysing findings…")
                  : tr("AI 正在查看服务器上的情况…", "Inspecting server state…")}
              </div>
              <button className="btn subtle" onClick={() => call(`/api/v1/conversations/${id}/cancel`, { method: "POST" })}>{tr("停止本次分析", "Stop analysis")}</button>
            </div>
          )}
          {lastFailed && !data.pending && !autonomous && (
            <button
              className="btn subtle chat-retry"
              onClick={() =>
                call(`/api/v1/conversations/${id}/retry`, { method: "POST" })
              }
            >
              <ArrowClockwiseIcon />{tr(" 重试", " Retry")}
            </button>
          )}
          <div ref={end} />
        </div>
        <ErrorBox message={problem} />
        {autonomous && <div className="investigation-origin">{tr("在下方追问会保留本次调查上下文。 ", "Follow-ups below keep the investigation context. ")}{data.followup_id && <a href={`#chat/${data.followup_id}`}>{tr("查看已有追问", "View follow-ups")}</a>}
          {data.subject.kind!=="host" && <AnalyzeButton api={api} subject={freshSubject} label={tr("按当前证据准备处置…", "Prepare action from current evidence…")} onStarted={bump}/>}</div>}
        {data.read_only && !data.parent_investigation && <p className="muted">{tr("独立只读调查 · 不执行处置或修复", "Separate read-only investigation · No actions or repairs")}</p>}
        <div className="chat-quick">
          {(autonomous ? [tr("这次实际做了什么？", "What actually happened?"),tr("还差什么证据，下一步怎么办？", "What evidence is missing? What should I do next?")] : data.subject.kind === "host" ? hostPrompts : quickPrompts).map(
            (q) => (
              <button key={q} disabled={sending || (!autonomous && data.pending)} onClick={() => send(q)}>
                {q}
              </button>
            ),
          )}
        </div>
        <form
          className="chat-compose"
          onSubmit={(e) => {
            e.preventDefault();
            send(text);
          }}
        >
          <textarea
            value={text}
            maxLength={2000}
            placeholder={
              autonomous ? tr("追问这次调查（Enter 发送，Shift+Enter 换行）", "Ask a follow-up (Enter to send, Shift+Enter for a new line)") : data.pending
                ? tr("AI 回复后可以继续提问…", "You can follow up after the reply…")
                : tr("继续追问，例如：这个地址还会再来吗？（Enter 发送，Shift+Enter 换行）", "Ask a follow-up, e.g. will this address return? Enter sends, Shift+Enter adds a line.")
            }
            aria-label={autonomous ? tr("追问这次调查", "Follow up") : tr("继续对话", "Continue chat")}
            onChange={(e) => setText(e.target.value)}
            onKeyDown={(e) => {
              if (
                e.key === "Enter" &&
                !e.shiftKey &&
                !e.nativeEvent.isComposing
              ) {
                e.preventDefault();
                send(text);
              }
            }}
          />
          <button
            className="btn primary"
            disabled={sending || (!autonomous && data.pending) || !text.trim()}
            aria-label={tr("发送", "Send")}
          >
            <PaperPlaneRightIcon />
          </button>
        </form>
      </section>
      <aside className="chat-context">
        <h3>{tr("本对话涉及", "Related to this chat")}</h3>
        <p className="muted">
          {tr("点开查看最新状态。AI 每次回答都会重新读取这些内容。", "Expand for current status. AI reads this again before replying.")}
        </p>
        {groups.map(
          ({ k, refs }) =>
            refs.length > 0 && (
              <div key={k} className="chat-ref-group">
                <span>{refKinds[k]}</span>
                {refs.map((r) => (
                  <button
                    key={r.id}
                    className="chat-ref"
                    onClick={() =>
                      k === "alert"
                        ? openAlert(r.id)
                        : k === "asset"
                          ? setAsset(r.id)
                          : setFinding(r.id)
                    }
                  >
                    <b>{handleText(r.handle)}</b>
                    <span>{recordText(r.label)}</span>
                  </button>
                ))}
              </div>
            ),
        )}
      </aside>
      <Modal
        open={deleting}
        onOpenChange={setDeleting}
        title={tr("删除这个对话？", "Delete this chat?")}
        description={tr("对话内容会从服务器上删除，无法恢复。告警、漏洞等记录不受影响。", "This permanently removes the conversation from the server. Alert and vulnerability records are unaffected.")}
      >
        <div className="dialog-body">
          <div className="dialog-actions">
            <button className="btn subtle" onClick={() => setDeleting(false)}>
              {tr("取消", "Cancel")}
            </button>
            <button
              className="btn primary"
              onClick={async () => {
                await call(`/api/v1/conversations/${id}`, { method: "DELETE" });
                setDeleting(false);
                location.hash = "chat";
              }}
            >
              {tr("删除", "Delete")}
            </button>
          </div>
        </div>
      </Modal>
      <ActionDialog
        request={running?.req || null}
        close={() => setRunning(null)}
        api={api}
        onDone={() => {
          bump();
          refresh();
        }}
      />
      <Modal
        open={!!asset}
        onOpenChange={(v) => !v && setAsset("")}
        title={tr("资产证据", "Asset evidence")}
        description={tr("采集事实与 AI 解释分别展示。", "Collected facts and AI explanations are shown separately.")}
        drawer
      >
        {asset && <AssetDetail id={asset} api={api} revision={tick} />}
      </Modal>
      {finding && (
        <VulnerabilityDrawer
          id={finding}
          close={() => setFinding("")}
          api={api}
          revision={tick}
        />
      )}
    </>
  );
}

export function ChatPage({
  api,
  revision,
  openAlert,
  refresh,
  sub,
}: {
  api: API;
  revision: number;
  openAlert: (id: string) => void;
  refresh: () => void;
  sub?: string;
}) {
  const [tick, setTick] = useState(0);
  const bump = () => setTick((t) => t + 1);
  const { data, error } = useResource<{
    items: ConversationItem[];
    duplicates?: number;
  }>(api, "/api/v1/conversations", revision + tick);
  const items = data?.items || [];
  const [expanded,setExpanded]=useState<Record<string,boolean>>({});
  const byGroup=new Map<string,ConversationItem[]>();
  for(const c of items){if(c.investigation_group){const group=byGroup.get(c.investigation_group)||[]; group.push(c);byGroup.set(c.investigation_group,group);}}
  const [tidying, setTidying] = useState(false);
  const [tidyError, setTidyError] = useState("");
  const asking = sub === "new";
  const selected = asking
    ? items[0]?.id
    : sub && items.some((c) => c.id === sub)
      ? sub
      : sub || items[0]?.id;
  const waiting = items.some((c) => c.pending);
  useEffect(() => {
    if (!waiting) return;
    const t = setInterval(bump, 1500);
    return () => clearInterval(t);
  }, [waiting]);
  // A new or deleted conversation changes the address before the list knows.
  useEffect(bump, [sub]);
  return (
    <>
      <PageTitle
        title={tr("AI 对话", "AI conversations")}
        subtitle={tr("直接提问，或在任何一件事上点「AI 解析」。对话都保存在这里，服务重启后也不会丢失。", "Ask directly or choose AI analysis on an item. Conversations persist across service restarts.")}
      >
        <AskButton
          key={asking ? "asking" : "idle"}
          api={api}
          startOpen={asking}
          onClose={() => {
            if (location.hash === "#chat/new") location.hash = "chat";
          }}
        />
      </PageTitle>
      <ErrorBox message={error || tidyError} />
      {!!data?.duplicates && (
        <p className="chat-tidy">
          {tr("同一件事有重复的对话，一共多出 ", "Duplicate conversations: ")}{data.duplicates}{tr(" 个。", " total.")}
          {tidying ? (
            <>
              {tr("每件事保留最近的一个，其余删除，不能恢复。", "Only the newest chat per item will remain. Deletion is permanent.")}
              <button
                className="link-btn"
                onClick={async () => {
                  try {
                    await api("/api/v1/conversations/tidy", {
                      method: "POST",
                      body: "{}",
                    });
                    setTidyError("");
                    if (sub && sub !== "new") location.hash = "chat";
                  } catch (e) {
                    setTidyError((e as Error).message);
                  }
                  setTidying(false);
                  bump();
                }}
              >
                {tr("确认删除 ", "Confirm deletion ")}{tr("{0} 个", "{0} items", data.duplicates)}
              </button>
              <button className="link-btn" onClick={() => setTidying(false)}>
                {tr("取消", "Cancel")}
              </button>
            </>
          ) : (
            <button className="link-btn" onClick={() => setTidying(true)}>
              {tr("清理重复对话", "Remove duplicates")}
            </button>
          )}
        </p>
      )}
      {data && !items.length ? (
        <Empty
          title={tr("还没有 AI 对话", "No conversations yet")}
          detail={tr("点右上角的「问问 AI」直接提问；也可以在「待处理」、告警、漏洞或资产详情里点「AI 解析」。", "Choose Ask AI, or start AI analysis from Inbox, alerts, vulnerabilities or assets.")}
        >
          <a className="btn subtle" href="#inbox">
            {tr("去待处理", "Go to inbox")}
          </a>
        </Empty>
      ) : (
        <div className="chat-layout">
          <nav className="chat-list" aria-label={tr("对话列表", "Conversations")}>
            {items.map((c) => {
              const key=c.investigation_group, group=key?byGroup.get(key):undefined;
              const first=group?.[0].id===c.id;
              if (key && !first && !expanded[key] && c.id!==selected && !c.pending) return null;
              return <div className="investigation-list-entry" key={c.id}>
              <a
                key={c.id}
                href={`#chat/${c.id}`}
                className={c.id === selected ? "active" : ""}
              >
                <span className="chat-list-title">
                  {c.pending && (
                    <i className="chat-live" aria-label={tr("AI 回复中", "AI is responding")} />
                  )}
                  {recordText(c.title)}
                </span>
                <small>
                  {refKinds[c.subject.kind]} · {c.autonomous ? tr("调查更新 ", "Investigation updates ") : ""}{time(c.updated)}
                  {c.autonomous && <b>{key && !first ? tr("历史调查", "Past investigations") : tr("自主调查", "Autonomous investigations")}</b>}
                  {c.open_suggestions > 0 && (
                    <b>{tr("{0} 条建议待定", "{0} suggestions pending", c.open_suggestions)}</b>
                  )}
                </small>
                {c.autonomous && c.subject.kind === "alert" && <small>{tr("原事件 ", "Original event ")}{c.observed_at ? time(c.observed_at) : tr("时间未保留", "Time not retained")}{tr(" · 调查开始 ", " · Investigation started ")}{time(c.created)}</small>}
                {c.last && <em>{c.last}</em>}
              </a>
              {first && key && group && group.length>1 && <button className="link-btn investigation-history" aria-expanded={!!expanded[key]} onClick={()=>setExpanded(v=>({...v,[key]:!v[key]}))}>{expanded[key]?tr("收起历史调查", "Collapse history"):tr("展开同组件历史（{0} 条）", "Expand component history ({0})", group.length-1)}</button>}
              </div>;
            })}
          </nav>
          {selected ? (
            <Thread
              key={selected}
              api={api}
              id={selected}
              tick={tick + revision}
              bump={bump}
              openAlert={openAlert}
              refresh={refresh}
            />
          ) : (
            <section className="chat-thread">
              <p className="muted">
                <ChatsCircleIcon />{tr(" 选择左侧的对话", " Select a conversation")}
              </p>
            </section>
          )}
        </div>
      )}
    </>
  );
}
