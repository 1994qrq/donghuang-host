import { tr, labelsForUI } from "./language";
import { useEffect, useRef, useState } from "react";
import {
  ArrowsClockwiseIcon,
  CaretDownIcon,
  CheckCircleIcon,
  CopyIcon,
  QuestionIcon,
  ShieldCheckIcon,
  SparkleIcon,
  WarningIcon,
} from "@phosphor-icons/react";
import type { API } from "./api";
import { useResource } from "./api";
import { AskButton, checkNames } from "./chat";
import { recordText } from "./record-text";
import { SuggestedCommands } from "./suggested_commands";
import { ErrorBox, Modal, PageTitle, Pill, time } from "./components";
import type {
  ActionRequest,
  Assessment,
  ChatCheck,
  PostureCheck,
  PostureFinding,
} from "./types";

type Posture = {
  checks: PostureCheck[];
  revision: number;
  services_at: string;
  checked_at: string;
};
type Props = {
  api: API;
  revision: number;
  refresh: () => void;
  act: (a: Partial<ActionRequest>) => void;
};

const stateWord: Record<PostureCheck["state"], string> = labelsForUI(() => ({
  pass: tr("通过", "Pass"),
  fail: tr("要处理", "Action required"),
  covered: tr("临时挡住", "Temporarily restricted"),
  accepted: tr("有意的设置", "Intentional"),
  unknown: tr("无法判断", "Unknown"),
}));

function Commands({ lines }: { lines: string[] }) {
  const [copied, setCopied] = useState(false);
  const [failed, setFailed] = useState(false);
  return (
    <div className="posture-cmd">
      <pre>{lines.join("\n")}</pre>
      <button
        className="btn subtle"
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(lines.join("\n"));
            setCopied(true);
          } catch {
            setFailed(true);
          }
        }}
      >
        <CopyIcon />
        {copied ? tr("已复制", "Copied") : tr("复制命令", "Copy command")}
      </button>
      <small>
        {failed
          ? tr("复制失败，请手动选择命令文本。", "Copy failed. Select the command manually.")
          : tr("命令需要你自己在服务器上运行。东皇钟只检查，不会替你改设置。", "Run this command yourself on the server. Donghuang only checks the settings.")}
      </small>
    </div>
  );
}

function Finding({
  f,
  api,
  act,
  accept,
  reopen,
}: {
  f: PostureFinding;
  api: API;
  act: Props["act"];
  accept: (decision?: string) => void;
  reopen: () => void;
}) {
  // What the AI wrote stays in its own words.
  const read = f.check === "ai_assessment" ? (text: string) => text : recordText;
  if (f.accepted)
    return (
      <div className="posture-finding settled">
        <h4>{read(f.title)}</h4>
        <p>
          {time(f.accepted)}{" "}
          {f.review_decision === "resolved"
            ? tr("管理员人工核验已修复（未经系统独立验证）", "Fix verified by an administrator only")
            : f.review_decision === "false_positive"
              ? tr("管理员确认误报", "Confirmed false positive by administrator")
              : tr("记为有意的设置", "Mark intentional")}
          {tr("：", ": ")}{f.accept_reason}
        </p>
        <button className="link-btn" onClick={reopen}>
          {tr("撤回，恢复提醒", "Undo and resume alerts")}
        </button>
      </div>
    );
  return (
    <div className="posture-finding">
      <h4>
        {f.evidence_level === "inferred" && <small>{tr("AI 推断 · 待验证", "AI inference · Unverified")}</small>}
        {f.lifecycle === "unreviewed" && <small>{tr("本轮未复核", "Not rechecked this round")}</small>}
        {read(f.title)}
        <Pill level={f.severity} />
      </h4>
      <p>{read(f.explain)}</p>
      {f.covered && (
        <p className="posture-covered">
          <ShieldCheckIcon size={17} />
          {tr("现在有一条临时的端口限制挡着，外面连不上。限制会到期，请在那之前把设置改掉。", "A temporary port restriction blocks external access. Correct the settings before it expires.")}
        </p>
      )}
      <dl>
        <dt>{tr("依据", "Evidence")}</dt>
        <dd className="mono">
          {read(f.evidence)}
          {!!f.items?.length && (
            <ul className="posture-items">
              {f.items.map((item) => (
                <li key={item}>{read(item)}</li>
              ))}
            </ul>
          )}
        </dd>
        <dt>{tr("发现于", "Detected ")}</dt>
        <dd>{time(f.first_seen)}</dd>
      </dl>
      <h5>{tr("怎么改", "How to fix")}</h5>
      <ol>
        {f.steps.map((s) => (
          <li key={s}>{read(s)}</li>
        ))}
      </ol>
      {!!f.commands?.length && (f.check === "ai_assessment" || f.evidence_level === "inferred" ? <SuggestedCommands lines={f.commands}/> : <Commands lines={f.commands.map(read)} />)}
      <div className="posture-acts">
        {f.restrictable && !f.covered && (
          <button
            className="btn primary"
            onClick={() =>
              act({
                kind: "restrict_port",
                asset_id: f.asset_id,
                port: f.port,
                protocol: f.protocol,
              })
            }
          >
            {tr("临时只允许指定地址", "Limit to chosen addresses for now")}
          </button>
        )}
        <AskButton
          api={api}
          className="btn subtle"
          label={tr("让 AI 带我改", "Guide me with AI")}
          question={tr("体检发现「{0}」。请一步一步带我改掉，并告诉我每一步怎么确认做对了。", "Security check found “{0}”. Walk me through fixing it and verifying each step.", read(f.title))}
        />
        {f.check === "ai_assessment" && (
          <>
            <button className="btn subtle" onClick={() => accept("resolved")}>
              {tr("我已核验修复", "I verified the fix")}
            </button>
            <button
              className="btn subtle"
              onClick={() => accept("false_positive")}
            >
              {tr("确认误报", "Confirm false positive")}
            </button>
          </>
        )}
        <button className="btn subtle" onClick={() => accept("intentional")}>
          {tr("这是有意的", "Intentional")}
        </button>
      </div>
    </div>
  );
}

function Check({
  c,
  api,
  act,
  accept,
  reopen,
}: {
  c: PostureCheck;
  api: API;
  act: Props["act"];
  accept: (f: PostureFinding, decision?: string) => void;
  reopen: (f: PostureFinding) => void;
}) {
  const [open, setOpen] = useState(c.state === "fail" || c.state === "covered");
  const tone =
    c.state === "fail" ? "danger" : c.state === "covered" ? "attention" : "";
  const Icon =
    c.state === "pass"
      ? CheckCircleIcon
      : c.state === "unknown"
        ? QuestionIcon
        : c.state === "fail"
          ? WarningIcon
          : ShieldCheckIcon;
  return (
    <section className={`inbox-group ${tone}`}>
      <div
        className={`inbox-card posture-card ${c.state} ${open ? "open" : ""}`}
      >
        <div className="matter-main">
          <span className="matter-icon">
            <Icon size={24} weight={c.state === "pass" ? "fill" : "regular"} />
          </span>
          <div className="matter-text">
            <h3>
              {recordText(c.title)}
              <small>
                {c.id === "ai_assessment" && c.state === "accepted"
                  ? tr("已人工审核", "Manually reviewed")
                  : stateWord[c.state]}
              </small>
            </h3>
            <p>{recordText(c.detail)}</p>
          </div>
          {!!c.findings.length && (
            <button
              className="inbox-more"
              aria-expanded={open}
              onClick={() => setOpen(!open)}
            >
              {open ? tr("收起", "Collapse") : tr("展开 {0} 项", "Expand {0} items", c.findings.length)}
              <CaretDownIcon size={13} />
            </button>
          )}
        </div>
        {open && !!c.findings.length && (
          <div className="matter-more">
            {c.findings.map((f) => (
              <Finding
                key={f.key}
                f={f}
                api={api}
                act={act}
                accept={(decision) => accept(f, decision)}
                reopen={() => reopen(f)}
              />
            ))}
          </div>
        )}
      </div>
    </section>
  );
}

function Looked({ items }: { items: ChatCheck[] }) {
  return (
    <ul className="assess-log">
      {items.map((c, i) => (
        <li key={i} className={c.failed ? "failed" : ""}>
          <b>{checkNames[c.tool] || c.tool}</b>
          {c.target && <code>{recordText(c.target)}</code>}
          <span>{recordText(c.result)}</span>
        </li>
      ))}
    </ul>
  );
}

// AI 巡检: the assistant goes over the server by itself. The fixed checks
// below find what was thought of in advance; this finds the rest.
function AssessCard({ api, onDone }: { api: API; onDone: () => void }) {
  const [tick, setTick] = useState(0);
  const [error, setError] = useState("");
  const { data } = useResource<Assessment>(api, "/api/v1/assessment", tick);
  const running = data?.running;
  const was = useRef(false);
  const active = !!running;
  useEffect(() => {
    if (!active) {
      if (was.current) {
        was.current = false;
        onDone();
      }
      return;
    }
    was.current = true;
    const t = setInterval(() => setTick((x) => x + 1), 2000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active]);
  const call = async (method: "POST" | "DELETE") => {
    setError("");
    try {
      await api("/api/v1/assessment", {
        method,
        body: method === "POST" ? "{}" : undefined,
      });
    } catch (e) {
      setError((e as Error).message);
    }
    setTick((x) => x + 1);
  };
  const last = data?.last;
  const attempt = data?.attempt;
  return (
    <section className="inbox-group attention">
      <div className="inbox-card posture-card assess open">
        <div className="matter-main">
          <span className="matter-icon">
            <SparkleIcon size={24} weight={running ? "fill" : "regular"} />
          </span>
          <div className="matter-text">
            <h3>
              {tr("AI 巡检", "AI inspection")}
              <small>
                {running
                  ? tr("正在进行", "In progress")
                  : last
                    ? tr("上次 {0}", "Last: {0}", time(last.finished))
                    : tr("还没有做过", "Never run")}
              </small>
            </h3>
            <p>
              {tr("下面的固定检查只认得事先想到的几类问题。让 AI 自己查看配置、进程和端口，并主动请求本机网站，寻找清单之外的问题。网络请求可能触发业务行为；发现中的 AI 推断与系统验证分别标注，一般需要几分钟。", "AI can look beyond fixed checks at configuration, processes, ports and local websites. Requests can trigger application behaviour. AI inferences and system verification are labelled separately. Allow several minutes.")}
            </p>
          </div>
          {running ? (
            <button className="btn subtle" onClick={() => call("DELETE")}>
              {tr("停止", "Stop")}
            </button>
          ) : (
            <button
              className="btn primary"
              disabled={!data?.ready}
              onClick={() => call("POST")}
            >
              <SparkleIcon />
              {last ? tr("再巡检一遍", "Inspect again") : tr("让 AI 巡检一遍", "Start AI inspection")}
            </button>
          )}
        </div>
        {(running || last || attempt || error || (data && !data.ready)) && (
          <div className="matter-more">
            <ErrorBox message={error} />
            {data && !data.ready && (
              <p className="chat-problem">
                {recordText(data.problem)}
                <a href="#ai">{tr("去「AI 模型」页", "Open AI models")}</a>
              </p>
            )}
            {running && (
              <>
                <p className="assess-state" role="status">
                  <i className="chat-live" />{tr("第 ", "Round ")}{Math.max(running.rounds, 1)}{tr(" 轮 · 已查看 ", " · Reviewed ")}{tr("{0} 处", "{0} targets", running.lookups)}
                  {running.findings.length > 0 &&
                    tr(" · 已发现 {0} 个问题", " · {0} findings", running.findings.length)}
                  {running.model && <small>{running.model}</small>}
                </p>
                <Looked items={running.log.slice(-6)} />
              </>
            )}
            {!running && attempt && (
              <p className="assess-state warn">
                {tr("上一次巡检没有完成：", "Last inspection incomplete: ")}{recordText(attempt.error)}
              </p>
            )}
            {!running && last && (
              <>
                <p className="assess-state">
                  {last.model}{tr(" 用 ", " In ")}{tr("{0} 轮查看了 ", "{0} rounds, inspected ", last.rounds)}{tr("{0} 处，", "{0} targets, ", last.lookups)}
                  {last.findings.length
                    ? tr("保留 {0} 条 AI 风险线索，证据等级与未复核状态列在下面", "{0} AI signals retained. Evidence quality and review status below", last.findings.length)
                    : last.state === "done" && !last.error
                      ? tr("本次查看范围内没有新增发现", "No new findings in inspected scope")
                      : tr("巡检未完成，尚不能排除风险", "Inspection incomplete. Risk remains unknown")}
                  {(last.state !== "done" || last.error) &&
                    tr("（{0}，结果可能不全；旧发现未复核时继续保留）", " ({0}, possibly incomplete. Unreviewed prior findings remain)", recordText(last.error) || tr("中途中断", "Interrupted"))}
                  {tr("。", ".")}
                </p>
                {last.summary && (
                  <p className="assess-summary">
                    <small>{tr("模型总结（未独立验证）", "Model summary (not independently verified)")}</small>
                    <br />
                    {last.summary}
                  </p>
                )}
                {!!last.unverified_runtime?.length && (
                  <p className="assess-summary">
                    {tr("待逐项核对：", "Review individually: ")}{last.unverified_runtime.map((t) => recordText(t)).join(tr("；", "; "))}
                  </p>
                )}
                {!!last.dropped && (
                  <p className="assess-summary">
                    {tr("另有 ", "Plus ")}{tr("{0} 条说法没有对应的查看记录，没有采用。", "{0} claims omitted for lack of supporting observations.", last.dropped)}
                  </p>
                )}
                {last.log.length > 0 && (
                  <details className="assess-all">
                    <summary>{tr("AI 看过的 ", "Reviewed by AI ")}{tr("{0} 处", "{0} targets", last.log.length)}</summary>
                    <Looked items={last.log} />
                  </details>
                )}
                {!!last.coverage?.length && (
                  <AssessmentCoverage items={last.coverage} />
                )}
              </>
            )}
          </div>
        )}
      </div>
    </section>
  );
}

function AssessmentCoverage({
  items,
}: {
  items: NonNullable<NonNullable<Assessment["last"]>["coverage"]>;
}) {
  const words: Record<string, string> = {
    uninspected: tr("尚未针对核查", "No targeted review"),
    inventoried: tr("仅列出清单", "Inventory only"),
    inspected: tr("已查看，未等同排除风险", "Reviewed, risk still possible"),
    blocked: tr("核查受阻", "Review blocked"),
  };
  const [limit, setLimit] = useState(20);
  return (
    <details className="assess-all">
      <summary>
        {tr("目标覆盖 · ", "Target coverage · ")}{tr("{0} 项 ·", "{0} items ·", items.length)}{" "}
        {
          items.filter(
            (x) => x.state === "uninspected" || x.state === "inventoried",
          ).length
        }{" "}
        {tr("项尚未深入核查", " not examined in depth")}
      </summary>
      <ul>
        {items.slice(0, limit).map((x) => (
          <li key={x.id}>
            <strong>
              {x.label} · {words[x.state] || x.state}
            </strong>
            <p>{recordText(x.detail)}</p>
          </li>
        ))}
      </ul>
      {limit < items.length && (
        <button className="btn subtle" onClick={() => setLimit((x) => x + 20)}>
          {tr("再显示 20 项", "Show 20 more")}
        </button>
      )}
    </details>
  );
}

export function PosturePage({ api, revision, refresh, act }: Props) {
  const { data, error } = useResource<Posture>(
    api,
    "/api/v1/posture",
    revision,
  );
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState("");
  const [accepting, setAccepting] = useState<PostureFinding>();
  const [reason, setReason] = useState("");
  const [decision, setDecision] = useState("intentional");

  const run = async (call: () => Promise<unknown>) => {
    setBusy(true);
    setFailure("");
    try {
      await call();
      refresh();
      return true;
    } catch (e) {
      setFailure((e as Error).message);
      return false;
    } finally {
      setBusy(false);
    }
  };
  const decide = (f: PostureFinding, method: "POST" | "DELETE", why = "") =>
    run(() =>
      api("/api/v1/posture/accept", {
        method,
        headers: { "If-Match": String(data?.revision) },
        body: JSON.stringify({
          key: f.key,
          reason: why,
          decision,
          evidence_digest: f.review_digest,
        }),
      }),
    );

  const checks = data?.checks || [];
  // What needs the owner comes first; what could not be judged comes last.
  const order = { fail: 0, covered: 1, accepted: 2, pass: 3, unknown: 4 };
  // The assistant's own round has its card above; its check is listed only
  // when it found something.
  const sorted = [...checks]
    .filter((c) => c.id !== "ai_assessment" || c.findings.length > 0)
    .sort((x, y) => order[x.state] - order[y.state]);
  const failing = checks.filter((c) => c.state === "fail").length;
  const passed = checks.filter((c) => c.state === "pass").length;
  const unknown = checks.filter((c) => c.state === "unknown").length;

  return (
    <>
      <PageTitle
        title={tr("安全体检", "Security checks")}
        subtitle={tr("固定检查看最常被人钻空子的几项设置，AI 巡检去找清单之外的问题。只检查、不改动；每一项都写明看到了什么、怎么改。", "Fixed checks cover common configuration risks. AI can investigate further. Findings include observations and remediation advice without editing settings.")}
      >
        <div className="posture-tools">
          <button
            className="btn subtle"
            disabled={busy}
            onClick={() =>
              run(() =>
                api("/api/v1/posture/check", { method: "POST", body: "{}" }),
              )
            }
          >
            <ArrowsClockwiseIcon />
            {busy ? tr("正在检查…", "Checking…") : tr("重新检查", "Check again")}
          </button>
          <AskButton api={api} />
        </div>
      </PageTitle>
      <ErrorBox message={error || (accepting ? "" : failure)} />
      {data && (
        <p className={`posture-sum ${failing ? "open" : ""}`}>
          <strong>
            {failing ? (
              <>
                <em>{failing}</em>{tr(" 项要处理", " need action")}
              </>
            ) : (
              tr("没有需要处理的设置", "No settings need action")
            )}
          </strong>
          <span>
            {tr("共 ", "Total ")}{tr("{0} 项检查，", "{0} checks, ", checks.length)}{passed}{tr(" 项通过", " passed")}
            {unknown ? tr("，{0} 项无法判断", ", {0} unknown", unknown) : ""}
            {data.checked_at && !data.checked_at.startsWith("0001")
              ? tr(" · {0} 检查", " · Checked {0}", time(data.checked_at))
              : ""}
          </span>
        </p>
      )}
      {!data && !error && <div className="loading">{tr("正在读取体检结果…", "Loading results…")}</div>}
      {data && <AssessCard api={api} onDone={refresh} />}
      <div className="posture-list">
        {sorted.map((c) => (
          <Check
            key={c.id}
            c={c}
            api={api}
            act={act}
            accept={(f, choice = "intentional") => {
              setDecision(choice);
              setReason("");
              setAccepting(f);
            }}
            reopen={(f) => decide(f, "DELETE")}
          />
        ))}
      </div>
      <p className="posture-foot">
        {tr("体检每分钟自动进行一次。它看的是设置，不代表服务器已经被入侵；被攻击的迹象在「待处理」，软件的已知漏洞在「漏洞」。", "Settings are checked every minute. A finding does not establish compromise. See Inbox for intrusion signals and Vulnerabilities for known software issues.")}
      </p>
      <Modal
        open={!!accepting}
        onOpenChange={(v) => !v && setAccepting(undefined)}
        title={
          decision === "resolved"
            ? tr("记录人工核验结果", "Record manual verification")
            : decision === "false_positive"
              ? tr("确认这条线索是误报", "Confirm false positive")
              : tr("这是有意的设置", "Intentional setting")
        }
        description={
          decision === "intentional"
            ? tr("确认后这一项不再提醒，检查照常进行。之后可以随时撤回。", "Alerts stop after confirmation while checks continue. Undo at any time.")
            : tr("只记录你的人工核验结论，保留原始证据，不计作系统独立验证。当前证据改变后会重新提醒。", "Manual review only. Original evidence is retained. Alerts resume when evidence changes.")
        }
      >
        <div className="dialog-body form-stack">
          <p>
            <strong>{recordText(accepting?.title)}</strong>
          </p>
          <label>
            {decision === "intentional"
              ? tr("为什么这样设置（写给以后的自己和同事）", "Why this setting is intentional")
              : tr("怎样核验、看到了什么结果（至少10个字）", "Verification steps and results (at least 10 characters)")}
            <textarea
              value={reason}
              maxLength={100}
              rows={3}
              autoFocus
              placeholder={
                decision === "intentional"
                  ? tr("例如：只给内网的报表服务器用，安全组已经限制了来源", "e.g. Internal reporting server with restricted security group")
                  : tr("填写实际复核步骤、结果和相关记录位置", "Record steps, outcome and location of evidence")
              }
              onChange={(e) => setReason(e.target.value)}
            />
          </label>
          <ErrorBox message={failure} />
          <div className="dialog-actions">
            <button
              className="btn subtle"
              onClick={() => setAccepting(undefined)}
            >
              {tr("取消", "Cancel")}
            </button>
            <button
              className="btn primary"
              disabled={
                busy ||
                !reason.trim() ||
                (decision !== "intentional" && [...reason.trim()].length < 10)
              }
              onClick={async () => {
                if (
                  accepting &&
                  (await decide(accepting, "POST", reason.trim()))
                )
                  setAccepting(undefined);
              }}
            >
              {decision === "intentional"
                ? tr("确认，不再提醒", "Confirm and mute")
                : tr("确认记录我的核验结论", "Save my assessment")}
            </button>
          </div>
        </div>
      </Modal>
    </>
  );
}
