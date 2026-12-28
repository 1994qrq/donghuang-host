import { tr, labelsForUI } from "./language";
import { useEffect, useMemo, useState } from "react";
import {
  ArrowRightIcon,
  BellRingingIcon,
  CheckCircleIcon,
  CircleDashedIcon,
  ShieldCheckIcon,
  SparkleIcon,
} from "@phosphor-icons/react";
import type { API } from "./api";
import { useResource } from "./api";
import { ErrorBox, Modal, shortTime } from "./components";
import type { Config, Summary } from "./types";
import { asCIDR } from "./config-change";
import { recordText } from "./record-text";

type Protection = {
  revision: number;
  management_allowlist: string[];
  login_sources: {
    source: string;
    cidr: string;
    user?: string;
    last: string;
    count: number;
    protected: boolean;
  }[];
  candidates: {
    source: string;
    labels: string[];
    count: number;
    last: string;
    spared?: string;
  }[];
  candidates_blocked: number;
  web_threshold: number;
  ssh_threshold: number;
  window_seconds: number;
  block_seconds: number;
  problems: string[];
};

const durations: [number, string][] = labelsForUI(() => ([
  [600, tr("10 分钟", "10 minutes")],
  [1800, tr("30 分钟", "30 minutes")],
  [3600, tr("1 小时", "1 hour")],
]));

// The ladder's first rung is whatever the owner picked here; the rest are
// fixed. Say the pick in the same words the select uses.
const secondsLabel = (seconds: number) =>
  durations.find(([v]) => v === seconds)?.[1] || (seconds % 3600 === 0 ? tr("{0} 小时", "{0} hours", seconds / 3600) : tr("{0} 秒", "{0}s", seconds));

// The rungs after the first are the fixed steps that are actually longer, which
// is what the kernel will use: picking a one-hour first block must not read as
// "1 小时 → 1 小时 → 6 小时".
const ladderAfter = (seconds: number) =>
  [3600, 6 * 3600, 24 * 3600].filter((v) => v > seconds).map((v) => secondsLabel(v));

// Turning automatic blocking on in one step: what gets blocked, who never
// does, and what the retained record says would have happened.
export function EnableProtection({
  api,
  open,
  close,
  onDone,
}: {
  api: API;
  open: boolean;
  close: () => void;
  onDone: () => void;
}) {
  const [picked, setPicked] = useState<string[] | null>(null);
  const [extra, setExtra] = useState("");
  const [web, setWeb] = useState(true);
  const [seconds, setSeconds] = useState(600);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const extras = useMemo(
    () =>
      extra
        .split(/[\s,，]+/)
        .map(asCIDR)
        .filter(Boolean),
    [extra],
  );
  const allow = [...(picked || []), ...extras];
  const { data, error: loadError } = useResource<Protection>(
    api,
    open ? `/api/v1/protection?web=${web ? 1 : 0}&allow=${encodeURIComponent(allow.join(","))}` : "",
  );
  // Keep the last answer on screen while a changed choice is being replayed.
  const [shown, setShown] = useState<Protection>();
  useEffect(() => {
    if (data) setShown(data);
  }, [data]);
  useEffect(() => {
    if (!open) {
      setPicked(null);
      setExtra("");
      setError("");
      setShown(undefined);
    }
  }, [open]);
  useEffect(() => {
    if (data && picked === null) {
      // The addresses used most recently are the ones the owner is at now.
      setPicked(
        data.login_sources
          .filter((s) => !s.protected)
          .slice(0, 3)
          .map((s) => s.cidr),
      );
      if (durations.some(([v]) => v === data.block_seconds)) setSeconds(data.block_seconds);
    }
  }, [data, picked]);

  const view = shown;
  const kept = view?.management_allowlist || [];
  const would = view?.candidates.filter((c) => !c.spared) || [];
  const spared = view?.candidates.filter((c) => c.spared) || [];
  const guarded = kept.length + allow.length > 0;
  const toggle = (cidr: string) =>
    setPicked((cur) => (cur?.includes(cidr) ? cur.filter((c) => c !== cidr) : [...(cur || []), cidr]));

  async function enable() {
    setBusy(true);
    setError("");
    try {
      const current = await api<{ config: Config; revision: number }>("/api/config");
      const next: Config = {
        ...current.config,
        mode: "enforce",
        auto_block_web: web,
        block_seconds: seconds,
        management_allowlist: [...new Set([...current.config.management_allowlist, ...allow])],
      };
      await api("/api/v1/config/preview", { method: "POST", body: JSON.stringify(next) });
      await api("/api/config", {
        method: "PUT",
        headers: { "If-Match": String(current.revision) },
        body: JSON.stringify(next),
      });
      onDone();
      close();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open={open}
      onOpenChange={(v) => {
        if (!v) close();
      }}
      title={tr("开启自动拦截", "Enable blocking")}
      description={tr("有地址正在攻击这台服务器时，东皇钟直接把它临时封禁，不用等你来处理。", "Automatically block attacking addresses for a limited time.")}
      wide
    >
      <div className="dialog-body protect">
        {!view && !loadError && <p className="quiet">{tr("正在读取登录记录…", "Reading login records…")}</p>}
        <ErrorBox message={loadError} />
        {view && (
          <>
            <section>
              <h3>
                <b>{tr("一", "1")}</b>{tr("会封禁谁", "Who gets blocked")}
              </h3>
              <label className="check">
                <input type="checkbox" checked disabled />
                <span>
                  {tr("猜 SSH 密码的地址", "SSH password guessing")}
                  <small>
                    {Math.round(view.window_seconds / 60)}{tr(" 分钟内连续输错 ", " min, consecutive failures: ")}{tr("{0} 次", "{0} times", view.ssh_threshold)}
                  </small>
                </span>
              </label>
              <label className="check">
                <input type="checkbox" checked={web} onChange={(e) => setWeb(e.target.checked)} />
                <span>
                  {tr("反复试探网站漏洞、扫描端口、长时间踩点的公网地址", "Public sources repeatedly probing sites, scanning ports or conducting prolonged reconnaissance")}
                  <small>
                    {tr("一分钟内 ", "Within a minute, ")}{tr("{0} 次以上带攻击特征的请求；或短时间探测几十个端口；或长时间盯着一批敏感路径、上传接口。内网地址多半是反向代理，只提醒不封禁", "{0} suspicious requests, dozens of ports probed quickly or persistent probing of sensitive paths or uploads. Private web sources may be proxies and only generate alerts.", view.web_threshold)}
                  </small>
                </span>
              </label>
              <label className="protect-inline">
                {tr("第一次封禁", "First block")}
                <select value={seconds} onChange={(e) => setSeconds(Number(e.target.value))}>
                  {durations.map(([v, label]) => (
                    <option key={v} value={v}>
                      {label}
                    </option>
                  ))}
                </select>
                <small>
                  {tr("到期自动解除。一周内再犯会越封越久：", "Expires automatically. Repeat offences within a week last longer: ")}{[secondsLabel(seconds), ...ladderAfter(seconds)].join(" → ")}
                  {tr("。一周内第 5 次封禁起不再到期，要你到「防护 → 处置」里手动解除。被封期间发来的请求不算再犯。", ". From the fifth block within a week it no longer expires, until you lift it under Protection → Actions. Requests sent while blocked do not count.")}
                </small>
              </label>
            </section>

            <section>
              <h3>
                <b>{tr("二", "2")}</b>{tr("永远不封禁谁", "Who stays exempt")}
              </h3>
              <p className="protect-lead">
                {tr("这一步最重要：把你自己的地址放进来，哪怕你连续输错密码，也不会被关在门外。", "Add your own address to prevent accidental lockout after failed logins.")}
              </p>
              {kept.length > 0 && (
                <p className="protect-kept">
                  {tr("已在名单里：", "Already listed: ")}
                  {kept.map((c) => (
                    <code key={c}>{c}</code>
                  ))}
                </p>
              )}
              {view.login_sources.filter((s) => !s.protected).length > 0 ? (
                <ul className="protect-sources">
                  {view.login_sources
                    .filter((s) => !s.protected)
                    .map((s) => (
                      <li key={s.cidr}>
                        <label className="check">
                          <input
                            type="checkbox"
                            checked={!!picked?.includes(s.cidr)}
                            onChange={() => toggle(s.cidr)}
                          />
                          <span>
                            <code>{s.source}</code>
                            <small>
                              {s.user ? tr("账号 {0} · ", "Account {0} · ", s.user) : ""}
                              {tr("最近登录 ", "Last login ")}{shortTime(s.last)}
                              {s.count > 1 ? tr(" · 共 {0} 次", " · {0} total", s.count) : ""}
                            </small>
                          </span>
                        </label>
                      </li>
                    ))}
                </ul>
              ) : (
                !kept.length && (
                  <p className="protect-warn">
                    {tr("还没有看到成功登录的记录。请在下面填上你自己电脑的公网 IP（用那台电脑打开 ip.sb 就能看到）。", "No successful logins observed. Enter your computer’s public IP below.")}
                  </p>
                )
              )}
              <label>
                {tr("其他要保护的地址（选填）", "Other addresses to protect (optional)")}
                <input
                  className="mono"
                  value={extra}
                  placeholder={tr("例如 203.0.113.8，多个用逗号或空格分开", "e.g. 203.0.113.8, separated by spaces or commas")}
                  onChange={(e) => setExtra(e.target.value)}
                />
              </label>
            </section>

            <section>
              <h3>
                <b>{tr("三", "3")}</b>{tr("以前有谁攻击过", "Past attacks on record")}
              </h3>
              {would.length ? (
                <>
                  <p className="protect-lead">
                    {tr("记录里有 {0} 个地址做过会被自动封禁的事。", "{0} addresses on record did something that automatic blocking acts on.", view.candidates_blocked)}
                    {view.candidates_blocked > would.length && tr("下面是最近的 {0} 个。", " These are the latest {0}.", would.length)}
                  </p>
                  <ul className="protect-replay">
                    {would.map((c) => (
                      <li key={c.source}>
                        <code>{c.source}</code>
                        <span>
                          {c.labels.map(recordText).join(tr("、", ", "))}
                          {c.count > 1 ? tr(" · {0} 次", " · {0} times", c.count) : ""}
                        </span>
                        <time>{shortTime(c.last)}</time>
                      </li>
                    ))}
                  </ul>
                  <p className="help">{tr("这是历史记录，按当时的设置统计。开启后只处理新的攻击，不会回头封这些地址。", "This is history, counted under the settings of that time. Once enabled, only new attacks are handled. These addresses are not blocked retroactively.")}</p>
                </>
              ) : (
                <p className="protect-lead">
                  {tr("记录里没有会被自动封禁的地址。开启后，新的攻击来了会自动处理。", "No address on record did anything that automatic blocking acts on. New attacks will be handled once it is enabled.")}
                </p>
              )}
              {spared.length > 0 && (
                <ul className="protect-replay spared">
                  {spared.map((c) => (
                    <li key={c.source}>
                      <code>{c.source}</code>
                      <span>
                        {c.labels.map(recordText).join(tr("、", ", "))}
                        {c.count > 1 ? tr(" · {0} 次", " · {0} times", c.count) : ""}
                      </span>
                      <em>{tr("不封禁：", "Exempt: ")}{recordText(c.spared)}</em>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            {view.problems.map((p) => (
              <ErrorBox key={p} message={p} />
            ))}
            {!guarded && (
              <p className="protect-warn">{tr("至少要有一个不封禁的地址，才能开启自动拦截。", "Add at least one exempt address before enabling blocking.")}</p>
            )}
            <ErrorBox message={error} />
            <div className="dialog-actions">
              <button className="btn subtle" type="button" onClick={close}>
                {tr("暂不开启", "Skip for now")}
              </button>
              <button
                className="btn primary"
                type="button"
                disabled={busy || !guarded || view.problems.length > 0}
                onClick={enable}
              >
                <ShieldCheckIcon />
                {busy ? tr("正在开启…", "Enabling…") : tr("开启自动拦截", "Enable blocking")}
              </button>
            </div>
            <p className="help">
              {tr("随时可以在「设置」里关闭。人工封禁、端口限制不受这个开关影响。", "Turn it off in Settings at any time. Manual blocks and port policies remain independent.")}
            </p>
          </>
        )}
      </div>
    </Modal>
  );
}

type AIState = {
  allow_evidence_export: boolean;
  purposes: { id: string; state: string }[];
};
type Notify = { channels: { enabled: boolean }[] };

// What is still missing before the host looks after itself. Shown on the home
// page until every step is done, then it disappears.
export function SetupSteps({
  api,
  ai,
  data,
  revision,
  enable,
  go,
  protectionSnapshotAt,
}: {
  api: API;
  ai?: AIState;
  data: Summary;
  revision: number;
  enable: () => void;
  go: (p: string) => void;
  protectionSnapshotAt?: string;
}) {
  const notify = useResource<Notify>(api, "/api/v1/notify", revision, 60000).data;
  if (data.status.replay || !notify || !data.protection) return null;
  if (!ai) return <p className="quiet" role="status">{tr("AI 状态暂时无法读取，设置进度不会被当作已完成。", "AI status unavailable. Setup remains unconfirmed.")}<button className="link-btn" onClick={() => go("ai")}>{tr("检查 AI 设置", "Check AI settings")}</button></p>;
  const analysis = ai.purposes.find((p) => p.id === "analysis");
  const protection = data.protection;
  const steps = [
    {
      id: "block",
      icon: ShieldCheckIcon,
      title: protectionSnapshotAt ? tr("自动拦截（快照）", "Automatic blocking (snapshot)") : tr("自动拦截", "Automatic blocking"),
      done: protection.automatic,
      todo: protectionSnapshotAt ? tr("上次总览记录为只提醒模式；请读取当前配置后决定是否开启。", "Last snapshot: alert only. Read current settings before enabling.") : tr("现在只提醒不拦截：有人猜密码、扫描网站时，要等你手动封禁。", "Alert only. You must manually block sources guessing passwords or probing websites."),
      ok: protectionSnapshotAt ? tr("上次总览记录为已开启，当前状态仍需核对。", "Enabled in last snapshot. Check current state.") : tr("已开启：{0}的地址会被自动临时封禁。", "Enabled: sources {0} will be temporarily blocked.", protection.web ? tr("猜 SSH 密码和反复试探网站", "guessing SSH passwords or repeatedly probing websites") : tr("猜 SSH 密码", "guessing SSH passwords")),
      label: protectionSnapshotAt ? tr("检查设置", "Review settings") : tr("开启", "On"),
      act: enable,
    },
    {
      id: "notify",
      icon: BellRingingIcon,
      title: tr("消息通知", "Notifications"),
      done: notify.channels.some((c) => c.enabled),
      todo: tr("出事时你不在控制台就不会知道。添加一个企业微信、钉钉或飞书群机器人。", "Add a WeCom, DingTalk or Feishu bot to receive alerts away from the console."),
      ok: tr("已开启：出现需要你处理的事，会发消息到群里。", "Enabled: items needing attention will be sent to the group."),
      label: tr("去添加", "Add channel"),
      act: () => go("settings"),
    },
    {
      id: "ai",
      icon: SparkleIcon,
      title: tr("AI 助手", "AI assistant"),
      done: analysis?.state === "ready" && ai.allow_evidence_export,
      todo: tr("接上一个大模型后，每件事都可以让 AI 用大白话解释，并给出修复步骤。", "Connect a model for explanations and remediation steps."),
      ok: tr("已就绪：每件事都可以让 AI 解释并给出修复步骤。", "Ready for explanations and remediation guidance."),
      label: tr("去配置", "Configure"),
      act: () => go("ai"),
    },
  ];
  const left = steps.filter((s) => !s.done).length;
  if (!left) return null;
  return (
    <section className="setup" aria-label={tr("防护设置进度", "Protection setup")}>
      <header>
        <h2>
          {tr("有", "There are ")}<em>{left}</em>{tr("项设置可检查", " settings to review")}
        </h2>
        <span className="muted">{protectionSnapshotAt ? tr("自动拦截状态来自总览快照，其余设置独立读取", "Blocking from overview snapshot. Other settings read separately.") : tr("做完后这一栏会自动消失", "This section closes when complete")}</span>
      </header>
      <ol>
        {steps.map((s) => (
          <li key={s.id} className={s.done ? "done" : ""}>
            {s.done ? <CheckCircleIcon size={22} weight="fill" /> : <CircleDashedIcon size={22} />}
            <div>
              <strong>{s.title}</strong>
              <span>{s.done ? s.ok : s.todo}</span>
            </div>
            {!s.done && (
              <button className="btn subtle" onClick={s.act}>
                {s.label}
                <ArrowRightIcon />
              </button>
            )}
          </li>
        ))}
      </ol>
      {protectionSnapshotAt && <button className="link-btn" onClick={() => go("settings")}>{tr("检查防护设置", "Check protection")}</button>}
    </section>
  );
}
