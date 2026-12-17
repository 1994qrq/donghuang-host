import { useState } from "react";
import {
  BellRingingIcon,
  PlusIcon,
  PowerIcon,
  WrenchIcon,
} from "@phosphor-icons/react";
import type { API } from "./api";
import { useResource } from "./api";
import { ErrorBox, Modal, Panel, time } from "./components";
import type { ActionRequest, StoppedService, Summary, SummaryRead } from "./types";

// Presentation only. Never use this classification to authorize an operation,
// clear stale metadata, or remove the existing snapshot labels/action guards.
export function recentSummarySyncState(
  snapshot: Summary | undefined,
  read: SummaryRead | undefined,
  receipt: { receivedAtMonotonic?: number; requestDurationMs?: number },
  nowMonotonic: number,
  error: string,
): "idle" | "running" | undefined {
  if (!snapshot || !read || snapshot.summary_read !== read || error || read.last_error ||
      read.cached !== true || read.stale !== true ||
      !Array.isArray(read.stale_reasons) || read.stale_reasons.length !== 1 || read.stale_reasons[0] !== "generation_changed" ||
      (read.refresh_state !== "idle" && read.refresh_state !== "running")) return;
  if (!read.boot_epoch || !Number.isSafeInteger(read.snapshot_generation) || !Number.isSafeInteger(read.current_generation) ||
      read.snapshot_generation! < 0 || read.current_generation! <= read.snapshot_generation!) return;
  const captured = Date.parse(read.captured_at || ""), completed = Date.parse(read.completed_at || ""),
    served = Date.parse(read.served_at || ""), validUntil = read.valid_until === undefined ? Infinity : Date.parse(read.valid_until),
    generated = Date.parse(snapshot.generated_at || "");
  const received = receipt.receivedAtMonotonic, requestDuration = receipt.requestDurationMs;
  if (![captured, completed, served, generated, nowMonotonic].every(Number.isFinite) ||
      (read.valid_until !== undefined && !Number.isFinite(validUntil)) ||
      captured > completed || completed > served || Math.abs(generated - captured) > 1 ||
      typeof read.age_seconds !== "number" || !Number.isFinite(read.age_seconds) || read.age_seconds < 0 ||
      Math.abs(read.age_seconds * 1000 - (served - captured)) > 1000 ||
      typeof received !== "number" || !Number.isFinite(received) || received < 0 || nowMonotonic < received ||
      typeof requestDuration !== "number" || !Number.isFinite(requestDuration) || requestDuration < 0) return;
  // Both timestamps come from the server. Monotonic receipt age avoids client
  // clock skew; including the entire request duration conservatively covers
  // response transit rather than treating a delayed response as newly captured.
  const elapsed = requestDuration + nowMonotonic - received;
  const age = Math.max(read.age_seconds * 1000, served - captured) + elapsed;
  if (age >= 30000 || served + elapsed >= validUntil) return;
  return read.refresh_state;
}

// ── maintenance window ──────────────────────────────────────

async function withRevision(api: API, path: string, init: RequestInit) {
  const { revision } = await api<{ revision: number }>("/api/v1/maintenance/window");
  return api(path, { ...init, headers: { "If-Match": String(revision) } });
}

export function MaintenanceBar({
  window,
  now,
  api,
  refresh,
}: {
  window: NonNullable<Summary["maintenance"]>;
  now: number;
  api: API;
  refresh: () => void;
}) {
  const [error, setError] = useState("");
  const left = Math.max(0, Math.ceil((new Date(window.until).getTime() - now) / 60000));
  return (
    <div className="maint-bar" role="status">
      <WrenchIcon size={18} />
      <span>
        <b>维护中</b>，还剩 {left} 分钟 · {window.reason}。这段时间你在服务器上装软件、改服务不会产生提醒；入侵迹象和网络攻击照常提醒。
        {error && <em> {error}</em>}
      </span>
      <button
        className="btn subtle"
        onClick={async () => {
          try {
            await withRevision(api, "/api/v1/maintenance/window", { method: "DELETE" });
            refresh();
          } catch (e) {
            setError((e as Error).message);
          }
        }}
      >
        结束维护
      </button>
    </div>
  );
}

export function MaintenanceButton({ api, refresh }: { api: API; refresh: () => void }) {
  const [open, setOpen] = useState(false);
  const [minutes, setMinutes] = useState(30);
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <>
      <button className="link-btn" onClick={() => setOpen(true)}>
        <WrenchIcon size={15} />
        我要维护服务器
      </button>
      <Modal
        open={open}
        onOpenChange={setOpen}
        title="开始维护"
        description="告诉东皇钟：接下来一段时间，服务器上的改动是你自己做的。"
      >
        <form
          className="dialog-body form-stack"
          onSubmit={async (e) => {
            e.preventDefault();
            e.stopPropagation();
            setBusy(true);
            setError("");
            try {
              await withRevision(api, "/api/v1/maintenance/window", {
                method: "POST",
                body: JSON.stringify({ minutes, reason }),
              });
              setOpen(false);
              refresh();
            } catch (err) {
              setError((err as Error).message);
            } finally {
              setBusy(false);
            }
          }}
        >
          <label>
            维护多久
            <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
              <option value={15}>15 分钟</option>
              <option value={30}>30 分钟</option>
              <option value={60}>1 小时</option>
              <option value={120}>2 小时</option>
              <option value={240}>4 小时</option>
            </select>
          </label>
          <label>
            做什么（选填）
            <input
              value={reason}
              maxLength={200}
              placeholder="例如：升级网站程序"
              onChange={(e) => setReason(e.target.value)}
            />
          </label>
          <p className="help">
            维护期间不提醒：新增或修改开机自启项、在临时目录里运行程序。
            <br />
            仍然提醒：网站程序启动命令行、网站目录出现新脚本、登录密钥被改、猜密码和网络攻击。到时间自动结束，也可以提前结束。
          </p>
          <ErrorBox message={error} />
          <div className="dialog-actions">
            <button className="btn subtle" type="button" onClick={() => setOpen(false)}>
              取消
            </button>
            <button className="btn primary" disabled={busy}>
              {busy ? "处理中…" : "开始维护"}
            </button>
          </div>
        </form>
      </Modal>
    </>
  );
}

// ── stopped services ────────────────────────────────────────

export function StoppedServices({
  items,
  act,
}: {
  items: StoppedService[];
  act: (r: Partial<ActionRequest>) => void;
}) {
  if (!items.length) return null;
  return (
    <div className="block-list">
      {items.map((s) => (
        <div className="block-row" key={s.unit}>
          <div>
            <strong className="mono">{s.unit}</strong>
            <small>
              {s.origin === "ai" ? "AI 紧急停止" : "人工停止"} · {time(s.time)} · {s.reason}
            </small>
          </div>
          <button
            className="btn primary"
            onClick={() => act({ kind: "start_service", unit: s.unit, alert_id: "" })}
          >
            <PowerIcon />
            预览启动服务…
          </button>
        </div>
      ))}
    </div>
  );
}

// ── quarantined files and disabled autostart entries ────────

export function Remedies({
  data,
  act,
}: {
  data: NonNullable<Summary["remedies"]>;
  act: (r: Partial<ActionRequest>) => void;
}) {
  return (
    <div className="block-list">
      {data.quarantined.map((f) => (
        <div className="block-row" key={f.id}>
          <div>
            <strong className="mono">{f.path}</strong>
            <small>
              已隔离 · {time(f.time)} · {f.reason}
            </small>
          </div>
          <button className="btn subtle" onClick={() => act({ kind: "restore_file", quarantine_id: f.id, alert_id: "" })}>
            预览恢复文件…
          </button>
        </div>
      ))}
      {data.disabled_units.map((u) => (
        <div className="block-row" key={u.unit}>
          <div>
            <strong className="mono">{u.unit}</strong>
            <small>
              已禁用自启 · {time(u.time)} · {u.reason}
            </small>
          </div>
          <button className="btn subtle" onClick={() => act({ kind: "enable_unit", unit: u.unit, alert_id: "" })}>
            预览重新启用…
          </button>
        </div>
      ))}
    </div>
  );
}

// ── notifications ───────────────────────────────────────────

type Channel = {
  id: string;
  type: string;
  type_name: string;
  name: string;
  enabled: boolean;
  url_hint: string;
  has_secret: boolean;
  last?: { time: string; ok: boolean; error?: string; title: string };
};
type Notify = { level: string; channels: Channel[]; limit: number };

const channelTypes: [string, string, string][] = [
  ["wecom", "企业微信机器人", "群设置 → 群机器人 → 添加，复制 Webhook 地址"],
  ["dingtalk", "钉钉机器人", "群设置 → 智能群助手 → 添加自定义机器人；安全设置选「加签」并把密钥填在下面，或选「自定义关键词」并填「东皇钟」"],
  ["feishu", "飞书机器人", "群设置 → 群机器人 → 添加自定义机器人；如开启签名校验，把密钥填在下面"],
  ["webhook", "通用 Webhook", "向这个地址 POST 一段 JSON，可以接到自己的系统里"],
];

function ChannelForm({
  api,
  channel,
  taken,
  close,
  onDone,
}: {
  api: API;
  channel: Channel | null;
  taken: string[];
  close: () => void;
  onDone: () => void;
}) {
  const [type, setType] = useState(channel?.type || "wecom");
  const [name, setName] = useState(channel?.name || "");
  const [url, setUrl] = useState("");
  const [secret, setSecret] = useState("");
  const [enabled, setEnabled] = useState(channel?.enabled ?? true);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const hint = channelTypes.find((t) => t[0] === type)?.[2];
  return (
    <form
      className="dialog-body form-stack"
      onSubmit={async (e) => {
        e.preventDefault();
        // Dialogs render in a portal, but React still bubbles submit to any
        // form around the panel.
        e.stopPropagation();
        setBusy(true);
        setError("");
        let id = channel?.id || "";
        for (let n = 1; !id; n++) if (!taken.includes(`${type}-${n}`)) id = `${type}-${n}`;
        try {
          await api(`/api/v1/notify/channels/${id}`, {
            method: "PUT",
            body: JSON.stringify({ type, name: name.trim() || channelTypes.find((t) => t[0] === type)![1], enabled, url, secret }),
          });
          onDone();
          close();
        } catch (err) {
          setError((err as Error).message);
        } finally {
          setBusy(false);
        }
      }}
    >
      <label>
        发到哪里
        <select value={type} disabled={!!channel} onChange={(e) => setType(e.target.value)}>
          {channelTypes.map(([id, label]) => (
            <option key={id} value={id}>
              {label}
            </option>
          ))}
        </select>
        <small className="help">{hint}</small>
      </label>
      <label>
        名称
        <input value={name} maxLength={40} placeholder="例如：运维群" onChange={(e) => setName(e.target.value)} />
      </label>
      <label>
        Webhook 地址
        <input
          type="password"
          autoComplete="off"
          value={url}
          required={!channel}
          placeholder={channel ? `已保存（${channel.url_hint}），留空则不修改` : "https://…"}
          onChange={(e) => setUrl(e.target.value)}
        />
        <small className="help">地址相当于密码：保存后不再显示，只存在这台服务器上。</small>
      </label>
      {(type === "dingtalk" || type === "feishu") && (
        <label>
          加签密钥（选填）
          <input
            type="password"
            autoComplete="off"
            value={secret}
            placeholder={channel?.has_secret ? "已保存，留空则不修改" : "机器人安全设置里的密钥"}
            onChange={(e) => setSecret(e.target.value)}
          />
        </label>
      )}
      <label className="check">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
        启用这个渠道
      </label>
      <ErrorBox message={error} />
      <div className="dialog-actions">
        <button className="btn subtle" type="button" onClick={close}>
          取消
        </button>
        <button className="btn primary" disabled={busy}>
          {busy ? "保存中…" : "保存"}
        </button>
      </div>
    </form>
  );
}

export function NotifyPanel({ api }: { api: API }) {
  const [tick, setTick] = useState(0);
  const { data, error } = useResource<Notify>(api, "/api/v1/notify", tick);
  const [editing, setEditing] = useState<Channel | "new" | null>(null);
  const [problem, setProblem] = useState("");
  const [testing, setTesting] = useState("");
  const bump = () => setTick((t) => t + 1);
  const channels = data?.channels || [];
  return (
    <Panel
      title="通知"
      className="spaced"
      action={
        <button
          className="btn subtle"
          type="button"
          disabled={channels.length >= (data?.limit || 8)}
          onClick={() => setEditing("new")}
        >
          <PlusIcon />
          添加通知渠道
        </button>
      }
    >
      <div className="panel-body form-stack">
        <p className="help">
          出现需要你处理的事时，发消息到群里，不用一直盯着控制台。同一件事只通知一次；东皇钟自己做了重要操作（例如 AI 紧急停止服务）也会通知。
        </p>
        <ErrorBox message={error || problem} />
        {!channels.length && data && (
          <div className="empty-inline">
            <BellRingingIcon size={26} />
            <p>还没有通知渠道。添加一个企业微信、钉钉或飞书的群机器人即可。</p>
          </div>
        )}
        {channels.map((c) => (
          <div className="block-row" key={c.id}>
            <div>
              <strong>
                {c.name}
                {!c.enabled && <span className="muted">（已停用）</span>}
              </strong>
              <small>
                {c.type_name} · {c.url_hint}
                {c.last && (
                  <span className={c.last.ok ? "notify-ok" : "notify-bad"}>
                    {" "}
                    · {c.last.ok ? "上次发送成功" : `上次发送失败：${c.last.error}`} {time(c.last.time)}
                  </span>
                )}
              </small>
            </div>
            <button
              className="btn subtle"
              type="button"
              disabled={testing === c.id}
              onClick={async () => {
                setTesting(c.id);
                setProblem("");
                try {
                  const r = await api<{ ok: boolean; error?: string }>(`/api/v1/notify/channels/${c.id}/test`, { method: "POST", body: "{}" });
                  if (!r.ok) setProblem(`「${c.name}」发送失败：${r.error}`);
                } catch (e) {
                  setProblem((e as Error).message);
                } finally {
                  setTesting("");
                  bump();
                }
              }}
            >
              {testing === c.id ? "发送中…" : "发一条测试"}
            </button>
            <button className="btn subtle" type="button" onClick={() => setEditing(c)}>
              编辑
            </button>
            <button
              className="btn subtle"
              type="button"
              onClick={async () => {
                await api(`/api/v1/notify/channels/${c.id}`, { method: "DELETE" }).catch((e) => setProblem((e as Error).message));
                bump();
              }}
            >
              删除
            </button>
          </div>
        ))}
        {channels.length > 0 && (
          <label>
            什么时候通知
            <select
              value={data?.level || "danger"}
              onChange={async (e) => {
                await api("/api/v1/notify/level", { method: "PUT", body: JSON.stringify({ level: e.target.value }) }).catch((err) => setProblem((err as Error).message));
                bump();
              }}
            >
              <option value="danger">只在「需要马上看」时通知</option>
              <option value="attention">「需要马上看」和「需要你确认」都通知</option>
            </select>
          </label>
        )}
      </div>
      <Modal
        open={!!editing}
        onOpenChange={(v) => {
          if (!v) setEditing(null);
        }}
        title={editing === "new" ? "添加通知渠道" : "编辑通知渠道"}
        description="消息只包含事情的标题、说明和建议，不包含令牌或密钥。"
      >
        {editing && (
          <ChannelForm
            api={api}
            channel={editing === "new" ? null : editing}
            taken={channels.map((c) => c.id)}
            close={() => setEditing(null)}
            onDone={bump}
          />
        )}
      </Modal>
    </Panel>
  );
}

// ── emergency stop switch ───────────────────────────────────

export function EmergencyPanel({
  enabled,
  onChange,
  summary,
  snapshotAt,
}: {
  enabled: boolean;
  onChange: (v: boolean) => void;
  summary?: Summary;
  snapshotAt?: string;
}) {
  const info = summary?.emergency;
  return (
    <Panel title="AI 紧急停止服务" className="spaced">
      <div className="panel-body form-stack">
        <label className="check">
          <input
            type="checkbox"
            checked={enabled}
            disabled={!snapshotAt && !!info && !info.available && !enabled}
            onChange={(e) => onChange(e.target.checked)}
          />
          <span>
            允许 AI 在出现入侵证据且存在严重风险时，不等我确认就停止相关服务
          </span>
        </label>
        <p className="help">此权限独立于 AI 自主处置和规则封禁。暂停自主处置不会关闭紧急停服，停服会中断该服务的正常访问。</p>
        {snapshotAt && <p className="help">助手状态与规则来自{snapshotAt === "unknown" ? "时间未知的旧快照" : ` ${time(snapshotAt)} 的快照`}；开关读取当前配置，提交前重新预览。</p>}
        {info && !info.available && (
          <p className="notify-bad">
            {snapshotAt ? "旧快照中的停服务助手不可用，当前状态待核对；请以提交前的配置预览为准。" : "停服务助手还没有安装，这个开关暂时不能打开。用新版安装包重新安装一次即可（sudo bash install.sh）。"}
          </p>
        )}
        <div>
          <p className="help">开启后的规则（写在程序里，AI 不能改变）：</p>
          <ul className="rule-list">
            {(info?.rules || []).map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
        </div>
        <p className="help">
          关闭时，AI 只会在对话里建议「停止服务」，要你预览影响并确认后才执行。
        </p>
      </div>
    </Panel>
  );
}
