import { useState } from "react";
import {
  ArchiveIcon,
  CaretDownIcon,
  CheckCircleIcon,
  ClockCounterClockwiseIcon,
  FlaskIcon,
  GlobeIcon,
  KeyIcon,
  PowerIcon,
  ShieldCheckIcon,
  TerminalWindowIcon,
  UserIcon,
  WarningIcon,
} from "@phosphor-icons/react";
import type { API } from "./api";
import { useResource } from "./api";
import { ErrorBox, Modal, time } from "./components";
import type { ActionRequest, InboxGroup } from "./types";
import { AnalyzeButton } from "./chat";
import { MaintenanceButton } from "./guard";

type Inbox = {
  groups: InboxGroup[];
  chat_summary_state?: "available" | "loading" | "unavailable";
  counts: { groups: number; needs_you: number; danger: number };
  revision: number;
};

// Closing reasons are written for the audit trail, so a later reviewer can
// tell a confirmed test from an archived stale alert.
const closeReasons: Record<string, string> = {
  test_traffic: "管理员确认：来自保留测试地址的模拟攻击",
  self: "管理员确认：本人或同事登录服务器后的操作",
  stale: "旧提醒归档：证据已按容量清理，之后未再出现",
  handled: "已自动封禁的攻击来源，确认归档",
  background: "公网常见的扫描与猜密码，未见入侵迹象，确认归档",
  assistant_check: "AI 巡检的验证请求引起，确认归档",
};

function closeLabel(g: InboxGroup) {
  if (g.risk === "stale") return "全部归档";
  if (
    g.kind === "handled" ||
    g.kind === "background" ||
    g.kind === "assistant_check"
  )
    return "知道了";
  return "是我们做的";
}

async function closeGroup(api: API, g: InboxGroup) {
  const reason =
    closeReasons[g.kind] || "管理员确认：已核对，属于本人或同事的操作";
  for (let i = 0; i < g.alert_ids.length; i += 200) {
    const { revision } = await api<{ revision: number }>(
      "/api/v1/suppressions",
    );
    await api("/api/v1/alerts/review", {
      method: "POST",
      headers: { "If-Match": String(revision) },
      body: JSON.stringify({
        ids: g.alert_ids.slice(i, i + 200),
        status: "resolve",
        reason,
      }),
    });
  }
}

function ConfirmClose({
  group,
  api,
  close,
  onDone,
}: {
  group: InboxGroup | null;
  api: API;
  close: () => void;
  onDone: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [sure, setSure] = useState(false);
  if (!group) return null;
  const risky = group.risk === "danger";
  return (
    <Modal
      open={!!group}
      onOpenChange={(v) => {
        if (!v) close();
      }}
      title={
        group.risk === "stale"
          ? "归档这些旧提醒？"
          : group.kind === "handled" ||
              group.kind === "background" ||
              group.kind === "assistant_check"
            ? "归档这些记录？"
            : "确认是你们做的？"
      }
      description={`「${group.title}」共 ${group.alert_ids.length} 条提醒会标记为已处理。记录和证据都会保留，随时可以在「告警与事件」里重新打开。`}
    >
      <div className="dialog-body form-stack">
        {risky && (
          <label className="check inbox-sure">
            <input
              type="checkbox"
              checked={sure}
              onChange={(e) => setSure(e.target.checked)}
            />
            <span>我清楚这是什么：这是我们自己在测试或操作，不是入侵。</span>
          </label>
        )}
        <ErrorBox message={error} />
        <div className="dialog-actions">
          <button className="btn subtle" type="button" onClick={close}>
            再想想
          </button>
          <button
            className="btn primary"
            disabled={busy || (risky && !sure)}
            onClick={async () => {
              setBusy(true);
              setError("");
              try {
                await closeGroup(api, group);
                onDone();
                close();
              } catch (err) {
                setError((err as Error).message);
              } finally {
                setBusy(false);
              }
            }}
          >
            {busy ? "处理中…" : closeLabel(group)}
          </button>
        </div>
      </div>
    </Modal>
  );
}

const kindIcons: Record<string, typeof KeyIcon> = {
  service_stopped: PowerIcon,
  ssh_keys: KeyIcon,
  web_shell: TerminalWindowIcon,
  persistence: ClockCounterClockwiseIcon,
  source: GlobeIcon,
  background: GlobeIcon,
  handled: ShieldCheckIcon,
  assistant_check: ShieldCheckIcon,
  self: UserIcon,
  test_traffic: FlaskIcon,
  stale: ArchiveIcon,
};
const sections: [InboxGroup["risk"], string][] = [
  ["danger", "需要马上看"],
  ["attention", "需要你确认"],
  ["routine", "不用操心 · 确认后归档"],
  ["stale", "旧提醒 · 建议归档"],
];
const filters: [string, string, InboxGroup["risk"][]][] = [
  ["all", "全部", ["danger", "attention", "routine", "stale"]],
  ["danger", "马上看", ["danger"]],
  ["attention", "待确认", ["attention"]],
  ["rest", "可归档", ["routine", "stale"]],
];

type MatterProps = {
  api: API;
  g: InboxGroup;
  openAlert: (id: string) => void;
  onClose: () => void;
  act: (r: Partial<ActionRequest>) => void;
  enable: () => void;
};

const canAnalyze = (g: InboxGroup) =>
  g.risk !== "routine" && g.risk !== "stale";

// The decision a matter asks for. The same buttons sit in the row and, on a
// wide window, under the detail beside it.
function MatterActs({ api, g, openAlert, onClose, act, enable }: MatterProps) {
  return (
    <>
      {canAnalyze(g) && (
        <AnalyzeButton
          api={api}
          subject={{ kind: "inbox", ids: g.alert_ids, label: g.title }}
        />
      )}
      {g.kind === "service_stopped" && g.unit ? (
        <button
          className="btn danger"
          onClick={() =>
            act({ kind: "start_service", unit: g.unit, alert_id: "" })
          }
        >
          恢复服务
        </button>
      ) : g.risk === "danger" ? (
        <>
          <button className="btn subtle" onClick={onClose}>
            是我们做的
          </button>
          <button className="btn danger" onClick={() => openAlert(g.lead)}>
            查看并处置
          </button>
        </>
      ) : g.enable ? (
        <>
          <button className="btn subtle" onClick={onClose}>
            知道了
          </button>
          <button className="btn primary" onClick={enable}>
            开启自动拦截
          </button>
        </>
      ) : (
        <>
          {g.block && g.source && (
            <button
              className="btn subtle"
              onClick={() => openAlert(g.lead)}
            >
              查看来源防护…
            </button>
          )}
          {g.risk === "attention" && !g.block && g.kind !== "source" && (
            <button className="btn subtle" onClick={() => openAlert(g.lead)}>
              不认识
            </button>
          )}
          <button
            className={`btn ${g.risk === "attention" ? "primary" : "subtle"}`}
            onClick={onClose}
          >
            {closeLabel(g)}
          </button>
        </>
      )}
    </>
  );
}

function Records({
  g,
  openAlert,
}: {
  g: InboxGroup;
  openAlert: (id: string) => void;
}) {
  const hidden = g.alert_ids.length - g.items.length;
  return (
    <ul className="inbox-items">
      {g.items.map((it) => (
        <li key={it.alert_id}>
          <span>{time(it.time)}</span>
          <code>{it.text}</code>
          {it.count > 1 && <em>×{it.count}</em>}
          <button className="link-btn" onClick={() => openAlert(it.alert_id)}>
            详情
          </button>
        </li>
      ))}
      {hidden > 0 && <li className="quiet">另有 {hidden} 条同类记录</li>}
    </ul>
  );
}

// One matter, one row: what happened, and the decision to make about it.
function Matter(props: MatterProps & { selected: boolean; pick: () => void }) {
  const { g, openAlert, selected, pick } = props;
  const [open, setOpen] = useState(false);
  const Icon = kindIcons[g.kind] || WarningIcon;
  return (
    <article
      className={`inbox-card ${g.risk} ${open ? "open" : ""} ${selected ? "selected" : ""}`}
      onClick={(e) => {
        if (!(e.target as HTMLElement).closest("button, a, [role=dialog]"))
          pick();
      }}
    >
      <div className="matter-main">
        <span className="matter-icon">
          <Icon size={22} />
        </span>
        <div className="matter-text">
          <h3>
            {g.title}
            <small>
              {g.count > 1 ? `${g.count} 次 · ` : ""}
              {time(g.last).slice(0, 11)}
            </small>
          </h3>
          <p>{g.explain}</p>
          <button
            className="inbox-more"
            aria-expanded={open}
            onClick={() => {
              setOpen(!open);
              pick();
            }}
          >
            <span className="when-narrow">
              {open ? "收起" : `建议与记录（${g.alert_ids.length} 条）`}
            </span>
            <span className="when-wide">记录 {g.alert_ids.length} 条</span>
            <CaretDownIcon size={13} />
          </button>
        </div>
        <div className="matter-acts">
          <MatterActs {...props} />
        </div>
      </div>
      {open && (
        <div className="matter-more">
          <p className="inbox-advice">
            <b>建议</b>
            {g.advice}
          </p>
          <Records g={g} openAlert={openAlert} />
        </div>
      )}
    </article>
  );
}

// All there is to know about the picked matter, beside the list. Only a
// wide window has room for it; the stylesheet decides.
function MatterDetail(props: MatterProps) {
  const { api, g, openAlert } = props;
  const Icon = kindIcons[g.kind] || WarningIcon;
  const ai = g.chat ? (
    <a className="detail-ai" href={`#chat/${g.chat.id}`}>
      <p>
        {g.chat.pending
          ? "AI 正在解析这件事…"
          : g.chat.answer || "AI 还没有给出结论。"}
      </p>
      <small>{time(g.chat.updated)} · 打开对话，可以继续追问</small>
    </a>
  ) : canAnalyze(g) ? (
    <div className="detail-ai none">
      <p>
        还没有让 AI
        看过这件事。它会自己查看相关的文件、进程和记录，再告诉你是什么、危险吗、该怎么做。
      </p>
      <AnalyzeButton
        api={api}
        subject={{ kind: "inbox", ids: g.alert_ids, label: g.title }}
      />
    </div>
  ) : null;
  return (
    <aside
      className={`inbox-detail ${g.risk}`}
      aria-label={`「${g.title}」的详情`}
    >
      <header>
        <span className="matter-icon">
          <Icon size={22} />
        </span>
        <div>
          <h3>{g.title}</h3>
          <small>
            {g.count > 1
              ? `${g.count} 次 · 最早 ${time(g.first)} · 最近 ${time(g.last)}`
              : time(g.last)}
          </small>
        </div>
      </header>
      <div className="detail-body">
        <div className="detail-col">
          <section>
            <h4>发生了什么</h4>
            <p>{g.explain}</p>
          </section>
          <section>
            <h4>建议</h4>
            <p>{g.advice}</p>
          </section>
        </div>
        {ai && (
          <div className="detail-col">
            <section>
              <h4>AI 的判断</h4>
              {ai}
            </section>
          </div>
        )}
        <section className="detail-records">
          <h4>记录（{g.alert_ids.length} 条）</h4>
          <Records g={g} openAlert={openAlert} />
        </section>
      </div>
      <footer>
        <MatterActs {...props} />
      </footer>
    </aside>
  );
}

export function InboxPage({
  api,
  revision,
  refresh,
  openAlert,
  act,
  go,
  enable,
}: {
  api: API;
  revision: number;
  refresh: () => void;
  openAlert: (id: string) => void;
  act: (r: Partial<ActionRequest>) => void;
  go: (p: string) => void;
  enable: () => void;
}) {
  const { data, error } = useResource<Inbox>(api, "/api/v1/inbox", revision, 3000);
  const [closing, setClosing] = useState<InboxGroup | null>(null);
  const [filter, setFilter] = useState("all");
  const [picked, setPicked] = useState("");
  const groups = data?.groups || [];
  const raw = groups.reduce((n, g) => n + g.alert_ids.length, 0);
  const allowed = filters.find((f) => f[0] === filter)![2];
  const count = (risks: InboxGroup["risk"][]) =>
    groups.filter((g) => risks.includes(g.risk)).length;
  // In the order they are listed, so the first one shown is the one picked
  // until the owner picks another.
  const shown = sections.flatMap(([risk]) =>
    allowed.includes(risk) ? groups.filter((g) => g.risk === risk) : [],
  );
  const current = shown.find((g) => g.id === picked) || shown[0];
  const matter = (g: InboxGroup) => ({
    api,
    g,
    openAlert,
    act,
    enable,
    onClose: () => setClosing(g),
  });
  return (
    <div className="fluid-page inbox-page">
      <header className="inbox-head">
        <div>
          {!data || error ? (
            <h1>{error ? "暂时读不到待处理事项" : "正在读取待处理事项…"}</h1>
          ) : groups.length ? (
            <h1>
              <em>{data.counts.needs_you}</em> 件事需要你决定
            </h1>
          ) : (
            <h1>没有需要你处理的事</h1>
          )}
          <p>
            {error
              ? "读取失败，下方如有记录为上次结果，当前提醒尚未刷新。"
              : !data
                ? "正在读取已记录的提醒，无需等待 AI 研判。"
                : groups.length
                  ? `${raw} 条告警已整理为 ${groups.length} 件事项；其中 ${data.counts.needs_you} 件需要决定，其余可查看或归档。`
                  : "服务器上没有待确认的提醒，防护在持续运行。"}
          </p>
        </div>
        {groups.length > 0 && (
          <div className="tabs" role="tablist" aria-label="按紧急程度筛选">
            {filters.map(([id, label, risks]) => (
              <button
                key={id}
                role="tab"
                aria-selected={filter === id}
                className={filter === id ? "selected" : ""}
                onClick={() => setFilter(id)}
              >
                {label} {count(risks)}
              </button>
            ))}
          </div>
        )}
      </header>
      <ErrorBox message={error} />
      {data?.chat_summary_state && data.chat_summary_state !== "available" && (
        <p className="muted" role="status">
          AI 摘要暂不可用，事项和处置记录仍可查看。
        </p>
      )}
      {error && (
        <button className="btn subtle" onClick={refresh}>
          重新读取
        </button>
      )}
      {data && !error && !groups.length && (
        <div className="inbox-clear">
          <CheckCircleIcon size={40} weight="light" />
          <p>钟声未起，一切安好。</p>
        </div>
      )}
      <div className="inbox-split">
        <div className="inbox-list">
          {sections.map(([risk, label]) => {
            const list = groups.filter((g) => g.risk === risk);
            if (!list.length || !allowed.includes(risk)) return null;
            return (
              <section
                key={risk}
                className={`inbox-group ${risk}`}
                aria-label={label}
              >
                <h2>{label}</h2>
                {list.map((g) => (
                  <Matter
                    key={g.id}
                    {...matter(g)}
                    selected={g.id === current?.id}
                    pick={() => setPicked(g.id)}
                  />
                ))}
              </section>
            );
          })}
          <p className="inbox-foot">
            想看全部原始记录？
            <button className="link-btn" onClick={() => go("alerts")}>
              打开「原始告警」
            </button>
            <span className="inbox-foot-gap" />
            要装软件或部署程序？
            <MaintenanceButton api={api} refresh={refresh} />
          </p>
        </div>
        {current && <MatterDetail key={current.id} {...matter(current)} />}
      </div>
      <ConfirmClose
        group={closing}
        api={api}
        close={() => setClosing(null)}
        onDone={refresh}
      />
    </div>
  );
}
