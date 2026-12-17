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
import { ErrorBox, Modal, time } from "./components";
import type { Config, Summary } from "./types";
import { asCIDR } from "./config-change";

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
    kind: string;
    label: string;
    count: number;
    last: string;
    spared?: string;
  }[];
  web_threshold: number;
  ssh_threshold: number;
  window_seconds: number;
  block_seconds: number;
  problems: string[];
};

const durations: [number, string][] = [
  [600, "10 分钟"],
  [1800, "30 分钟"],
  [3600, "1 小时"],
];

// The ladder's first rung is whatever the owner picked here; the rest are
// fixed. Say the pick in the same words the select uses.
const secondsLabel = (seconds: number) =>
  durations.find(([v]) => v === seconds)?.[1] || `${seconds} 秒`;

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
      title="开启自动拦截"
      description="有地址正在攻击这台服务器时，东皇钟直接把它临时封禁，不用等你来处理。"
      wide
    >
      <div className="dialog-body protect">
        {!view && !loadError && <p className="quiet">正在读取登录记录…</p>}
        <ErrorBox message={loadError} />
        {view && (
          <>
            <section>
              <h3>
                <b>一</b>会封禁谁
              </h3>
              <label className="check">
                <input type="checkbox" checked disabled />
                <span>
                  猜 SSH 密码的地址
                  <small>
                    {Math.round(view.window_seconds / 60)} 分钟内连续输错 {view.ssh_threshold} 次
                  </small>
                </span>
              </label>
              <label className="check">
                <input type="checkbox" checked={web} onChange={(e) => setWeb(e.target.checked)} />
                <span>
                  反复试探网站漏洞、扫描端口、长时间踩点的公网地址
                  <small>
                    一分钟内 {view.web_threshold} 次以上带攻击特征的请求；或短时间探测几十个端口；或长时间盯着一批敏感路径、上传接口。内网地址多半是反向代理，只提醒不封禁
                  </small>
                </span>
              </label>
              <label className="protect-inline">
                第一次封禁
                <select value={seconds} onChange={(e) => setSeconds(Number(e.target.value))}>
                  {durations.map(([v, label]) => (
                    <option key={v} value={v}>
                      {label}
                    </option>
                  ))}
                </select>
                <small>
                  到期自动解除。一周内再犯就按阶梯加长：{[secondsLabel(seconds), ...ladderAfter(seconds)].join(" → ")}
                  ，最长 24 小时；再犯第 4 次起不再到期（永久封禁该地址），你在「正在挡住」里可以随时解除。有证据被判为再犯才会加长，已经被挡住期间的新请求不算
                </small>
              </label>
            </section>

            <section>
              <h3>
                <b>二</b>永远不封禁谁
              </h3>
              <p className="protect-lead">
                这一步最重要：把你自己的地址放进来，哪怕你连续输错密码，也不会被关在门外。
              </p>
              {kept.length > 0 && (
                <p className="protect-kept">
                  已在名单里：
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
                              {s.user ? `账号 ${s.user} · ` : ""}
                              最近登录 {time(s.last).slice(0, 11)}
                              {s.count > 1 ? ` · 共 ${s.count} 次` : ""}
                            </small>
                          </span>
                        </label>
                      </li>
                    ))}
                </ul>
              ) : (
                !kept.length && (
                  <p className="protect-warn">
                    还没有看到成功登录的记录。请在下面填上你自己电脑的公网 IP（用那台电脑打开 ip.sb 就能看到）。
                  </p>
                )
              )}
              <label>
                其他要保护的地址（选填）
                <input
                  className="mono"
                  value={extra}
                  placeholder="例如 203.0.113.8，多个用逗号或空格分开"
                  onChange={(e) => setExtra(e.target.value)}
                />
              </label>
            </section>

            <section>
              <h3>
                <b>三</b>如果早就开着
              </h3>
              {would.length ? (
                <>
                  <p className="protect-lead">
                    按现在保留的记录，这 {would.length} 个地址会被自动封禁：
                  </p>
                  <ul className="protect-replay">
                    {would.slice(0, 6).map((c) => (
                      <li key={c.kind + c.source}>
                        <code>{c.source}</code>
                        <span>
                          {c.label}
                          {c.count > 1 ? ` · ${c.count} 次` : ""}
                        </span>
                        <time>{time(c.last).slice(0, 11)}</time>
                      </li>
                    ))}
                  </ul>
                </>
              ) : (
                <p className="protect-lead">
                  现在保留的记录里，没有地址达到封禁条件。开启后，新的攻击来了会自动处理。
                </p>
              )}
              {spared.length > 0 && (
                <ul className="protect-replay spared">
                  {spared.slice(0, 4).map((c) => (
                    <li key={c.kind + c.source}>
                      <code>{c.source}</code>
                      <span>
                        {c.label}
                        {c.count > 1 ? ` · ${c.count} 次` : ""}
                      </span>
                      <em>不封禁：{c.spared}</em>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            {view.problems.map((p) => (
              <ErrorBox key={p} message={p} />
            ))}
            {!guarded && (
              <p className="protect-warn">至少要有一个不封禁的地址，才能开启自动拦截。</p>
            )}
            <ErrorBox message={error} />
            <div className="dialog-actions">
              <button className="btn subtle" type="button" onClick={close}>
                暂不开启
              </button>
              <button
                className="btn primary"
                type="button"
                disabled={busy || !guarded || view.problems.length > 0}
                onClick={enable}
              >
                <ShieldCheckIcon />
                {busy ? "正在开启…" : "开启自动拦截"}
              </button>
            </div>
            <p className="help">
              随时可以在「设置」里关闭。人工封禁、端口限制不受这个开关影响。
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
  if (!ai) return <p className="quiet" role="status">AI 状态暂时无法读取，设置进度不会被当作已完成。<button className="link-btn" onClick={() => go("ai")}>检查 AI 设置</button></p>;
  const analysis = ai.purposes.find((p) => p.id === "analysis");
  const protection = data.protection;
  const steps = [
    {
      id: "block",
      icon: ShieldCheckIcon,
      title: protectionSnapshotAt ? "自动拦截（快照）" : "自动拦截",
      done: protection.automatic,
      todo: protectionSnapshotAt ? "上次总览记录为只提醒模式；请读取当前配置后决定是否开启。" : "现在只提醒不拦截：有人猜密码、扫描网站时，要等你手动封禁。",
      ok: protectionSnapshotAt ? "上次总览记录为已开启，当前状态仍需核对。" : `已开启：${protection.web ? "猜 SSH 密码和反复试探网站" : "猜 SSH 密码"}的地址会被自动临时封禁。`,
      label: protectionSnapshotAt ? "检查设置" : "开启",
      act: enable,
    },
    {
      id: "notify",
      icon: BellRingingIcon,
      title: "消息通知",
      done: notify.channels.some((c) => c.enabled),
      todo: "出事时你不在控制台就不会知道。添加一个企业微信、钉钉或飞书群机器人。",
      ok: "已开启：出现需要你处理的事，会发消息到群里。",
      label: "去添加",
      act: () => go("settings"),
    },
    {
      id: "ai",
      icon: SparkleIcon,
      title: "AI 助手",
      done: analysis?.state === "ready" && ai.allow_evidence_export,
      todo: "接上一个大模型后，每件事都可以让 AI 用大白话解释，并给出修复步骤。",
      ok: "已就绪：每件事都可以让 AI 解释并给出修复步骤。",
      label: "去配置",
      act: () => go("ai"),
    },
  ];
  const left = steps.filter((s) => !s.done).length;
  if (!left) return null;
  return (
    <section className="setup" aria-label="防护设置进度">
      <header>
        <h2>
          有<em>{left}</em>项设置可检查
        </h2>
        <span className="muted">{protectionSnapshotAt ? "自动拦截状态来自总览快照，其余设置独立读取" : "做完后这一栏会自动消失"}</span>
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
      {protectionSnapshotAt && <button className="link-btn" onClick={() => go("settings")}>检查防护设置</button>}
    </section>
  );
}
