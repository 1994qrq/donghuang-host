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

const refKinds: Record<string, string> = {
  alert: "告警",
  asset: "资产",
  vulnerability: "漏洞",
  inbox: "待处理事项",
  host: "整台服务器",
};
const openQuestions = [
  "这台服务器现在安全吗？",
  "最需要我做的三件事是什么？",
  "最近有人攻击我吗？",
  "哪些漏洞要先修，怎么修？",
];

const actionWords: Record<string, string> = {
  block: "封禁来源",
  release: "解除封禁",
  resolve: "标记已处理",
  false_positive: "标记误报",
  restrict_port: "限制端口访问",
  release_port: "解除端口限制",
  limit_rate: "限制新连接速率",
  stop_service: "停止服务",
  start_service: "恢复服务",
  quarantine_file: "隔离文件",
  restore_file: "恢复隔离文件",
  kill_process: "结束进程",
  disable_unit: "禁用自启项",
  enable_unit: "恢复自启项",
};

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
      title={subject.read_only ? "重新核查当前对象" : open ? "问问 AI" : "AI 解析"}
      description={
        subject.read_only ? "开始后会新建只读对话，重新读取当前证据。原自主调查及核查记录保留，不继承执行授权。" : open
          ? "关于这台服务器的安全问题都可以直接问。AI 会先看一遍服务器此刻的情况，需要时自己去查文件、进程和记录，再回答。"
          : "把这件事交给 AI：它会自己去查相关的文件、进程和记录（只读），查清楚再告诉你是什么、要不要紧、怎么办。"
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
              aria-label="你的问题"
              placeholder="想问什么？例如：我的网站最近被人扫描了吗？"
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
              ? "这件事之前解析过，正在回到那次对话…"
              : "正在整理要发送的内容…"}
          </p>
        )}
        {preview && (
          <>
            {preview.existing.length > 0 && (
              <div className="chat-existing">
                <strong>之前已经解析过这件事</strong>
                {preview.existing.slice(0, 3).map((c) => (
                  <button
                    key={c.id}
                    className="link-btn"
                    onClick={() => go(c.id)}
                  >
                    继续「{c.title}」 · {time(c.updated)}
                  </button>
                ))}
              </div>
            )}
            <div>
              <strong className="chat-start-label">AI 会一起参考</strong>
              <ul className="chat-start-refs">
                {preview.refs.map((r) => (
                  <li key={r.kind + r.id}>
                    <span>{r.handle}</span>
                    {r.label}
                  </li>
                ))}
              </ul>
            </div>
            <p className="chat-privacy">
              IP
              地址和账号名会先替换成代号（如「外部地址A」「账号A」）再发送，界面上会还原成真实值；告警摘要、文件路径和程序名会原样发送。每次提问都会附上服务器当时的封禁、端口限制和待处理情况。
            </p>
            <details className="chat-payload">
              <summary>查看将要发送的完整内容</summary>
              <pre>{JSON.stringify(preview.payload, null, 2)}</pre>
            </details>
            {!preview.ready && (
              <p className="chat-problem">
                {preview.problem}
                <a href="#ai" onClick={close}>
                  去「AI 模型」页
                </a>
              </p>
            )}
          </>
        )}
        <div className="dialog-actions">
          <button className="btn subtle" type="button" onClick={close}>
            取消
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
              ? "正在发起…"
              : open
                ? question.trim()
                  ? "发送"
                  : "让 AI 做一次整体检查"
                : preview?.model
                  ? `开始解析（${preview.model}）`
                  : "开始解析"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

export function AnalyzeButton({
  api,
  subject,
  onStarted,
  className = "btn subtle",
  label = "AI 解析",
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
  const reason = `采纳 AI 解析建议：${s.title}`.slice(0, 200);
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

export const checkNames: Record<string, string> = {
  read_file: "查看文件",
  file_info: "文件属性",
  list_dir: "列出目录",
  process: "查看进程",
  service: "查看服务",
  scheduled_tasks: "定时任务",
  logins: "登录记录",
  events: "相关记录",
  listeners: "监听端口",
  account: "账号信息",
  package: "软件包",
  find_files: "查找文件",
  search_text: "搜索内容",
  http_get: "请求本机网站",
  port_probe: "探测本机端口",
  firewall_rules: "防火墙规则",
};

// What the assistant looked at on the server for a reply, so the owner can
// see what the answer rests on.
function Checks({ items, live }: { items: ChatCheck[]; live?: boolean }) {
  return (
    <details className="chat-checks" open={live || items.length <= 4}>
      <summary>
        {live ? "正在收集调查证据" : "本轮调查证据"} {items.length} 项
        <small>只读，没有改动服务器</small>
      </summary>
      <ul>
        {items.map((c, i) => (
          <li key={i} className={c.failed ? "failed" : ""}>
            <b>{c.origin==="inventory_prefetch"?"系统预先读取 · ":"AI 请求 · "}{checkNames[c.tool] || c.tool}</b>
            {c.target && <code>{c.target}</code>}
            <span>{c.result}</span>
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
        <strong>{s.title}</strong>
        {s.detail && <p>{s.detail}</p>}
        {!!s.commands?.length && <Commands lines={s.commands} />}
        {plainAdvice && <p className="muted" role="status">这是文字建议，尚无可执行方案；记录建议不会更改服务器。</p>}
        {!actionSupported && <p className="muted" role="status">该动作类型尚未接入执行入口，未转换或执行其他动作。请让 AI 重新生成受支持的方案。</p>}
        {s.action && (
          <small className="chat-action-tag">
            建议动作：{actionWords[s.action.kind] || s.action.kind} ·{" "}
            {s.action.target}
          </small>
        )}
        {s.action?.network_scope === "private" && <small className="muted">来源范围：私有/共享及链路本地来源。预览中会列出具体 IP/CIDR，确认前可以调整。</small>}
        {s.note && s.status !== "open" && (
          <small className="muted">{s.note}</small>
        )}
        {execution && <p role="status">{execution.detail}</p>}
        {execution?.receipt && <details><summary>查看执行回执</summary><p>{execution.receipt.detail}</p><small>{execution.receipt.time} · {execution.receipt.id}</small>{!!execution.receipt.related_alert_ids?.length && <p>已关联处理 {execution.receipt.related_alert_ids.length} 条记录</p>}</details>}
        {protection && <SourceProtectionCard value={protection} stale={stale} refreshing={refreshing} retry={changed} choose={(req) => {
          if (req.kind === s.action?.kind && executable) recover({...req, conversation_id: conversationID, suggestion_id: s.id});
          else recover(req);
        }} />}
        {s.repair_plan && <small>修复计划须单独预检并确认。软件升级、命令和重启没有通用撤销；结果请查看修复回执。</small>}
      </div>
      <div className="chat-suggestion-actions">
        {protection ? null : (s.action || s.repair_plan) && !executable ? (
          <>
            {execution?.repair_job_id && <button className="btn subtle" onClick={() => setRepair(true)}>查看修复回执</button>}
            {execution?.settle && <button className="btn primary" onClick={() => recover(execution.settle!)}>关联处理已覆盖记录…</button>}
            {execution?.recovery && <button className="btn subtle" onClick={() => recover(execution.recovery!)}>{execution.recovery_label}</button>}
            {!execution && actionSupported && <span>正在核对真实执行状态…</span>}
          </>
        ) : s.status === "open" || !!s.action ? (
          <>
            {s.repair_plan ? (
              <button className="btn primary" onClick={() => setRepair(true)}>
                预览备份与修复…
              </button>
            ) : s.action ? (
              <button className="btn primary" onClick={run} disabled={pending}>
                预览并确认执行…
              </button>
            ) : (
              <button
                className="btn primary"
                disabled={pending}
                onClick={() => decide("adopted", "仅记录建议，未执行系统操作")}
              >
                <CheckIcon /> 记录建议（不执行）
              </button>
            )}
            <button
              className="btn subtle"
              onClick={() => decide("dismissed", "管理员未采纳")}
            >
              不采纳
            </button>
          </>
        ) : (
          <>
            <span className={`chat-decision ${s.status}`}>
              {s.status === "adopted" ? plainAdvice ? "已记录建议（未执行）" : "已采纳" : "未采纳"}
            </span>
            {!s.repair_plan && <button className="link-btn" onClick={() => decide("open")}>
              重新考虑建议（不改变系统）
            </button>}
          </>
        )}
        {(plainAdvice || !actionSupported) && requestPlan && <button className="btn primary" disabled={pending || planning} onClick={async () => {
          setPlanning(true);
          try { await requestPlan(); } finally { setPlanning(false); }
        }}>{planning ? "正在请求执行方案…" : "让 AI 生成执行方案"}</button>}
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

const quickPrompts = [
  "这个危险吗？",
  "我现在第一步该做什么？",
  "如果不处理会怎样？",
  "你再仔细查一遍",
];
const hostPrompts = [
  "最需要先做哪件事？",
  "哪些漏洞要先修？",
  "最近有人攻击我吗？",
  "还有哪些防护没开？",
];

const outcomeNames:Record<string,string>={investigating:"正在调查",submitting:"正在提交",submitted:"已提交，等待回执",succeeded:"执行器已完成",failed:"本次未成功",incomplete:"缺少证据",no_action:"没有提交处置",sampled:"已抽查，未提交处置",needs_review:"需要复核",unsupported:"缺少执行能力",uncertain:"实际结果待核对",blocked:"执行受阻",superseded:"证据已变化，原建议失效",stopped:"已停止",not_submitted:"未提交执行",closed_unknown:"已按未知结案",unavailable:"暂无匹配回执",loading:"正在读取案件"};

// Opens a conversation about the whole server from anywhere.
export function AskButton({
  api,
  className = "btn primary",
  label = "问问 AI",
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
    <p>{legacy ? "旧版记录未包含模型调用，无法确认这次失败的具体原因。" : autonomous ? message.error?.replace(/，?请(?:点「重试」|重试).*$/, "。") : message.error}</p>
    {!!message.checks?.length && <p>已保留 {message.checks.filter(c => !c.failed).length} 项核查结果，{message.checks.filter(c => c.failed).length} 项核查失败。本条没有生成处置结论。</p>}
    {last && <details><summary>第 {last.round} 轮 · {attempts.length} 次调用{correction ? ` · 第 ${correction.round} 轮已自动纠正${correction.failure_code ? "（失败）" : "（成功）"}` : ""}</summary>
      <ol>{attempts.map((a, i) => <li key={i}>第 {a.round} 轮 · {a.model} · {a.recovery ? "自动纠正" : "回答"}：{a.failure_code || "通过校验"}</li>)}</ol>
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
  const freshSubject: ChatSubject = {kind: data.subject.kind, id: data.subject.id, label: data.subject.label,question:"按这个对象的当前证据核查是否需要处置。如有可行方案，请准备供我预览；不要依据旧调查宣称已执行。",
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
                <h2>{data.title}</h2>
                <small>
                  {refKinds[data.subject.kind]}
                  {data.subject.kind === "host"
                    ? ""
                    : ` · ${data.subject.label}`}{" "}
                  {data.autonomy_task && data.subject.kind === "alert"
                    ? <> · 原事件 {data.observed_at ? time(data.observed_at) : "时间未保留"} · 调查开始 {time(data.created)}</>
                    : <> · 开始于 {time(data.created)}</>}
                </small>
              </div>
              <button
                className="icon-btn"
                title="重命名"
                aria-label="重命名对话"
                onClick={() => setRenaming(data.title)}
              >
                <PencilSimpleIcon size={18} />
              </button>
              <button
                className="icon-btn"
                title="删除对话"
                aria-label="删除对话"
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
                aria-label="对话名"
              />
              <button className="btn primary">保存</button>
              <button
                type="button"
                className="btn subtle"
                onClick={() => setRenaming(null)}
              >
                取消
              </button>
            </form>
          )}
        </header>
        {data.outcome && <div className="investigation-outcome" role="status"><strong>调查结果 · {outcomeNames[data.outcome.state] || data.outcome.state}</strong>
          {data.outcome.component_scope && <small>共 {data.outcome.component_scope.total} 条漏洞记录，本轮选取 {data.outcome.component_scope.selected} 条；选取不等于已核实。{data.outcome.component_scope.source_gaps ? ` ${data.outcome.component_scope.source_gaps} 条的公告来源不完整。` : ""}</small>}
          <p>{data.outcome.next}</p><details><summary>案件记录与依据</summary><p>{data.outcome.detail}</p>{data.outcome.verified && <small>已有执行器核验回执；漏洞是否修复以复测为准。</small>}</details>
          {data.outcome.job_id && <div><small>作业 {data.outcome.job_id}</small> · <a href={data.outcome.operation_kind==="action"?"#changes":`#repairs/${encodeURIComponent(data.outcome.job_id)}`}>查看执行回执</a></div>}
        </div>}
        {data.parent_investigation && <p className="investigation-origin">这条追问只读取证据，不能发起处置。 <a href={`#chat/${data.parent_investigation}`}>返回原调查与回执</a></p>}
        <div className="chat-messages" aria-live="polite">
          {data.messages.map((m) =>
            m.role === "user" ? (
              <div key={m.id} className="chat-bubble user">
                <p>{m.text}</p>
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
                  <span>AI 解析</span>
                  {m.model && <code>{m.model}</code>}
                  <small>{time(m.time)}</small>
                </div>
                {!!m.checks?.length && <Checks items={m.checks} />}
                {m.text.split(/\n+/).map((line, i) => (
                  <p key={i}>{line}</p>
                ))}
                {!!m.suggestions?.length && (
                  <>
                    <h4>建议</h4>
                    <ol className="chat-suggestions">
                      {m.suggestions.map((s) => autonomous ? (
                        <li key={s.id}><strong>{s.title}</strong><p>{s.detail}</p><small>调查时的建议，执行情况见上方案件记录。</small></li>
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
                          requestPlan={data.read_only ? undefined : () => send(`请针对这条建议继续核查并生成可在控制台预览和确认的执行方案：${s.title}\n${s.detail.slice(0, 1200)}\n请使用工具确认真实资产、当前来源策略和业务影响，提供受支持的 action 或 repair_plan；保留所需允许来源。此次请求是生成方案，不是宣称操作已执行；如确实无法执行，请列出具体缺口。`)}
                          decide={decide(s)}
                          recover={(req) => setRunning({s, req})}
                          run={() => {
                            const request = s.action && actionRequest(s.action, s, firstAlert);
                            if (!request) { setProblem("该建议尚无受支持的执行动作，请先生成执行方案。"); return; }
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
                  ? "正在核查文件，进度见上方…"
                  : data.working?.length
                  ? "AI 正在根据查到的内容分析…"
                  : "AI 正在查看服务器上的情况…"}
              </div>
              <button className="btn subtle" onClick={() => call(`/api/v1/conversations/${id}/cancel`, { method: "POST" })}>停止本次分析</button>
            </div>
          )}
          {lastFailed && !data.pending && !autonomous && (
            <button
              className="btn subtle chat-retry"
              onClick={() =>
                call(`/api/v1/conversations/${id}/retry`, { method: "POST" })
              }
            >
              <ArrowClockwiseIcon /> 重试
            </button>
          )}
          <div ref={end} />
        </div>
        <ErrorBox message={problem} />
        {autonomous && <div className="investigation-origin">在下方追问会保留本次调查上下文。 {data.followup_id && <a href={`#chat/${data.followup_id}`}>查看已有追问</a>}
          {data.subject.kind!=="host" && <AnalyzeButton api={api} subject={freshSubject} label="按当前证据准备处置…" onStarted={bump}/>}</div>}
        {data.read_only && !data.parent_investigation && <p className="muted">独立只读调查 · 不执行处置或修复</p>}
        <div className="chat-quick">
          {(autonomous ? ["这次实际做了什么？","还差什么证据，下一步怎么办？"] : data.subject.kind === "host" ? hostPrompts : quickPrompts).map(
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
              autonomous ? "追问这次调查（Enter 发送，Shift+Enter 换行）" : data.pending
                ? "AI 回复后可以继续提问…"
                : "继续追问，例如：这个地址还会再来吗？（Enter 发送，Shift+Enter 换行）"
            }
            aria-label={autonomous ? "追问这次调查" : "继续对话"}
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
            aria-label="发送"
          >
            <PaperPlaneRightIcon />
          </button>
        </form>
      </section>
      <aside className="chat-context">
        <h3>本对话涉及</h3>
        <p className="muted">
          点开查看最新状态。AI 每次回答都会重新读取这些内容。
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
                    <b>{r.handle}</b>
                    <span>{r.label}</span>
                  </button>
                ))}
              </div>
            ),
        )}
      </aside>
      <Modal
        open={deleting}
        onOpenChange={setDeleting}
        title="删除这个对话？"
        description="对话内容会从服务器上删除，无法恢复。告警、漏洞等记录不受影响。"
      >
        <div className="dialog-body">
          <div className="dialog-actions">
            <button className="btn subtle" onClick={() => setDeleting(false)}>
              取消
            </button>
            <button
              className="btn primary"
              onClick={async () => {
                await call(`/api/v1/conversations/${id}`, { method: "DELETE" });
                setDeleting(false);
                location.hash = "chat";
              }}
            >
              删除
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
        title="资产证据"
        description="采集事实与 AI 解释分别展示。"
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
        title="AI 对话"
        subtitle="直接提问，或在任何一件事上点「AI 解析」。对话都保存在这里，服务重启后也不会丢失。"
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
          同一件事有重复的对话，一共多出 {data.duplicates} 个。
          {tidying ? (
            <>
              每件事保留最近的一个，其余删除，不能恢复。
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
                确认删除 {data.duplicates} 个
              </button>
              <button className="link-btn" onClick={() => setTidying(false)}>
                取消
              </button>
            </>
          ) : (
            <button className="link-btn" onClick={() => setTidying(true)}>
              清理重复对话
            </button>
          )}
        </p>
      )}
      {data && !items.length ? (
        <Empty
          title="还没有 AI 对话"
          detail="点右上角的「问问 AI」直接提问；也可以在「待处理」、告警、漏洞或资产详情里点「AI 解析」。"
        >
          <a className="btn subtle" href="#inbox">
            去待处理
          </a>
        </Empty>
      ) : (
        <div className="chat-layout">
          <nav className="chat-list" aria-label="对话列表">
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
                    <i className="chat-live" aria-label="AI 回复中" />
                  )}
                  {c.title}
                </span>
                <small>
                  {refKinds[c.subject.kind]} · {c.autonomous ? "调查更新 " : ""}{time(c.updated)}
                  {c.autonomous && <b>{key && !first ? "历史调查" : "自主调查"}</b>}
                  {c.open_suggestions > 0 && (
                    <b>{c.open_suggestions} 条建议待定</b>
                  )}
                </small>
                {c.autonomous && c.subject.kind === "alert" && <small>原事件 {c.observed_at ? time(c.observed_at) : "时间未保留"} · 调查开始 {time(c.created)}</small>}
                {c.last && <em>{c.last}</em>}
              </a>
              {first && key && group && group.length>1 && <button className="link-btn investigation-history" aria-expanded={!!expanded[key]} onClick={()=>setExpanded(v=>({...v,[key]:!v[key]}))}>{expanded[key]?"收起历史调查":`展开同组件历史（${group.length-1} 条）`}</button>}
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
                <ChatsCircleIcon /> 选择左侧的对话
              </p>
            </section>
          )}
        </div>
      )}
    </>
  );
}
