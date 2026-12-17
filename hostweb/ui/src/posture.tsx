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

const stateWord: Record<PostureCheck["state"], string> = {
  pass: "通过",
  fail: "要处理",
  covered: "临时挡住",
  accepted: "有意的设置",
  unknown: "无法判断",
};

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
        {copied ? "已复制" : "复制命令"}
      </button>
      <small>
        {failed
          ? "复制失败，请手动选择命令文本。"
          : "命令需要你自己在服务器上运行。东皇钟只检查，不会替你改设置。"}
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
  if (f.accepted)
    return (
      <div className="posture-finding settled">
        <h4>{f.title}</h4>
        <p>
          {time(f.accepted)}{" "}
          {f.review_decision === "resolved"
            ? "管理员人工核验已修复（未经系统独立验证）"
            : f.review_decision === "false_positive"
              ? "管理员确认误报"
              : "记为有意的设置"}
          ：{f.accept_reason}
        </p>
        <button className="link-btn" onClick={reopen}>
          撤回，恢复提醒
        </button>
      </div>
    );
  return (
    <div className="posture-finding">
      <h4>
        {f.evidence_level === "inferred" && <small>AI 推断 · 待验证</small>}
        {f.lifecycle === "unreviewed" && <small>本轮未复核</small>}
        {f.title}
        <Pill level={f.severity} />
      </h4>
      <p>{f.explain}</p>
      {f.covered && (
        <p className="posture-covered">
          <ShieldCheckIcon size={17} />
          现在有一条临时的端口限制挡着，外面连不上。限制会到期，请在那之前把设置改掉。
        </p>
      )}
      <dl>
        <dt>依据</dt>
        <dd className="mono">
          {f.evidence}
          {!!f.items?.length && (
            <ul className="posture-items">
              {f.items.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          )}
        </dd>
        <dt>发现于</dt>
        <dd>{time(f.first_seen)}</dd>
      </dl>
      <h5>怎么改</h5>
      <ol>
        {f.steps.map((s) => (
          <li key={s}>{s}</li>
        ))}
      </ol>
      {!!f.commands?.length && (f.check === "ai_assessment" || f.evidence_level === "inferred" ? <SuggestedCommands lines={f.commands}/> : <Commands lines={f.commands} />)}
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
            临时只允许指定地址
          </button>
        )}
        <AskButton
          api={api}
          className="btn subtle"
          label="让 AI 带我改"
          question={`体检发现「${f.title}」。请一步一步带我改掉，并告诉我每一步怎么确认做对了。`}
        />
        {f.check === "ai_assessment" && (
          <>
            <button className="btn subtle" onClick={() => accept("resolved")}>
              我已核验修复
            </button>
            <button
              className="btn subtle"
              onClick={() => accept("false_positive")}
            >
              确认误报
            </button>
          </>
        )}
        <button className="btn subtle" onClick={() => accept("intentional")}>
          这是有意的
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
              {c.title}
              <small>
                {c.id === "ai_assessment" && c.state === "accepted"
                  ? "已人工审核"
                  : stateWord[c.state]}
              </small>
            </h3>
            <p>{c.detail}</p>
          </div>
          {!!c.findings.length && (
            <button
              className="inbox-more"
              aria-expanded={open}
              onClick={() => setOpen(!open)}
            >
              {open ? "收起" : `展开 ${c.findings.length} 项`}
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
          {c.target && <code>{c.target}</code>}
          <span>{c.result}</span>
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
              AI 巡检
              <small>
                {running
                  ? "正在进行"
                  : last
                    ? `上次 ${time(last.finished)}`
                    : "还没有做过"}
              </small>
            </h3>
            <p>
              下面的固定检查只认得事先想到的几类问题。让 AI
              自己查看配置、进程和端口，并主动请求本机网站，寻找清单之外的问题。网络请求可能触发业务行为；发现中的
              AI 推断与系统验证分别标注，一般需要几分钟。
            </p>
          </div>
          {running ? (
            <button className="btn subtle" onClick={() => call("DELETE")}>
              停止
            </button>
          ) : (
            <button
              className="btn primary"
              disabled={!data?.ready}
              onClick={() => call("POST")}
            >
              <SparkleIcon />
              {last ? "再巡检一遍" : "让 AI 巡检一遍"}
            </button>
          )}
        </div>
        {(running || last || attempt || error || (data && !data.ready)) && (
          <div className="matter-more">
            <ErrorBox message={error} />
            {data && !data.ready && (
              <p className="chat-problem">
                {data.problem}
                <a href="#ai">去「AI 模型」页</a>
              </p>
            )}
            {running && (
              <>
                <p className="assess-state" role="status">
                  <i className="chat-live" />第 {Math.max(running.rounds, 1)} 轮
                  · 已查看 {running.lookups} 处
                  {running.findings.length > 0 &&
                    ` · 已发现 ${running.findings.length} 个问题`}
                  {running.model && <small>{running.model}</small>}
                </p>
                <Looked items={running.log.slice(-6)} />
              </>
            )}
            {!running && attempt && (
              <p className="assess-state warn">
                上一次巡检没有完成：{attempt.error}
              </p>
            )}
            {!running && last && (
              <>
                <p className="assess-state">
                  {last.model} 用 {last.rounds} 轮查看了 {last.lookups} 处，
                  {last.findings.length
                    ? `保留 ${last.findings.length} 条 AI 风险线索，证据等级与未复核状态列在下面`
                    : last.state === "done" && !last.error
                      ? "本次查看范围内没有新增发现"
                      : "巡检未完成，尚不能排除风险"}
                  {(last.state !== "done" || last.error) &&
                    `（${last.error || "中途中断"}，结果可能不全；旧发现未复核时继续保留）`}
                  。
                </p>
                {last.summary && (
                  <p className="assess-summary">
                    <small>模型总结（未独立验证）</small>
                    <br />
                    {last.summary}
                  </p>
                )}
                {!!last.unverified_runtime?.length && (
                  <p className="assess-summary">
                    待逐项核对：{last.unverified_runtime.join("；")}
                  </p>
                )}
                {!!last.dropped && (
                  <p className="assess-summary">
                    另有 {last.dropped} 条说法没有对应的查看记录，没有采用。
                  </p>
                )}
                {last.log.length > 0 && (
                  <details className="assess-all">
                    <summary>AI 看过的 {last.log.length} 处</summary>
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
    uninspected: "尚未针对核查",
    inventoried: "仅列出清单",
    inspected: "已查看，未等同排除风险",
    blocked: "核查受阻",
  };
  const [limit, setLimit] = useState(20);
  return (
    <details className="assess-all">
      <summary>
        目标覆盖 · {items.length} 项 ·{" "}
        {
          items.filter(
            (x) => x.state === "uninspected" || x.state === "inventoried",
          ).length
        }{" "}
        项尚未深入核查
      </summary>
      <ul>
        {items.slice(0, limit).map((x) => (
          <li key={x.id}>
            <strong>
              {x.label} · {words[x.state] || x.state}
            </strong>
            <p>{x.detail}</p>
          </li>
        ))}
      </ul>
      {limit < items.length && (
        <button className="btn subtle" onClick={() => setLimit((x) => x + 20)}>
          再显示 20 项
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
        title="安全体检"
        subtitle="固定检查看最常被人钻空子的几项设置，AI 巡检去找清单之外的问题。只检查、不改动；每一项都写明看到了什么、怎么改。"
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
            {busy ? "正在检查…" : "重新检查"}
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
                <em>{failing}</em> 项要处理
              </>
            ) : (
              "没有需要处理的设置"
            )}
          </strong>
          <span>
            共 {checks.length} 项检查，{passed} 项通过
            {unknown ? `，${unknown} 项无法判断` : ""}
            {data.checked_at && !data.checked_at.startsWith("0001")
              ? ` · ${time(data.checked_at)} 检查`
              : ""}
          </span>
        </p>
      )}
      {!data && !error && <div className="loading">正在读取体检结果…</div>}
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
        体检每分钟自动进行一次。它看的是设置，不代表服务器已经被入侵；被攻击的迹象在「待处理」，软件的已知漏洞在「漏洞」。
      </p>
      <Modal
        open={!!accepting}
        onOpenChange={(v) => !v && setAccepting(undefined)}
        title={
          decision === "resolved"
            ? "记录人工核验结果"
            : decision === "false_positive"
              ? "确认这条线索是误报"
              : "这是有意的设置"
        }
        description={
          decision === "intentional"
            ? "确认后这一项不再提醒，检查照常进行。之后可以随时撤回。"
            : "只记录你的人工核验结论，保留原始证据，不计作系统独立验证。当前证据改变后会重新提醒。"
        }
      >
        <div className="dialog-body form-stack">
          <p>
            <strong>{accepting?.title}</strong>
          </p>
          <label>
            {decision === "intentional"
              ? "为什么这样设置（写给以后的自己和同事）"
              : "怎样核验、看到了什么结果（至少10个字）"}
            <textarea
              value={reason}
              maxLength={100}
              rows={3}
              autoFocus
              placeholder={
                decision === "intentional"
                  ? "例如：只给内网的报表服务器用，安全组已经限制了来源"
                  : "填写实际复核步骤、结果和相关记录位置"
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
              取消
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
                ? "确认，不再提醒"
                : "确认记录我的核验结论"}
            </button>
          </div>
        </div>
      </Modal>
    </>
  );
}
