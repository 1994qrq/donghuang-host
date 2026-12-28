import { tr, labelsForUI } from "./language";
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
import { ErrorBox, Modal, shortTime, time } from "./components";
import { recordText } from "./record-text";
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
const closeReasons: Record<string, string> = labelsForUI(() => ({
  test_traffic: tr("管理员确认：来自保留测试地址的模拟攻击", "Administrator confirmed simulation from a reserved test address"),
  self: tr("管理员确认：本人或同事登录服务器后的操作", "Administrator confirmed team activity after login"),
  stale: tr("旧提醒归档：证据已按容量清理，之后未再出现", "Old alert archived. Evidence expired and activity did not recur."),
  handled: tr("已自动封禁的攻击来源，确认归档", "Confirmed archive of automatically blocked activity"),
  background: tr("公网常见的扫描与猜密码，未见入侵迹象，确认归档", "Routine scanning or guessing, no signs of intrusion seen. Archive confirmed."),
  assistant_check: tr("已核对当时的访问记录，确认归档", "Requests of that moment checked. Archive confirmed."),
}));

function closeLabel(g: InboxGroup) {
  if (g.risk === "stale") return tr("全部归档", "Archive all");
  if (
    g.kind === "handled" ||
    g.kind === "background" ||
    g.kind === "assistant_check"
  )
    return tr("知道了", "Acknowledge");
  return tr("是我们做的", "Our activity");
}

async function closeGroup(api: API, g: InboxGroup) {
  const reason =
    closeReasons[g.kind] || tr("管理员确认：已核对，属于本人或同事的操作", "Administrator confirmed activity by the team");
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
          ? tr("归档这些旧提醒？", "Archive these old reminders?")
          : group.kind === "handled" ||
              group.kind === "background" ||
              group.kind === "assistant_check"
            ? tr("归档这些记录？", "Archive these records?")
            : tr("确认是你们做的？", "Confirm this was your team?")
      }
      description={tr("「{0}」共 {1} 条提醒会标记为已处理。记录和证据都会保留，随时可以在「告警与事件」里重新打开。", "Mark {1} reminders for “{0}” resolved. Evidence remains available and alerts can be reopened.", recordText(group.title), group.alert_ids.length)}
    >
      <div className="dialog-body form-stack">
        {risky && (
          <label className="check inbox-sure">
            <input
              type="checkbox"
              checked={sure}
              onChange={(e) => setSure(e.target.checked)}
            />
            <span>{tr("我清楚这是什么：这是我们自己在测试或操作，不是入侵。", "I recognise this as our own test or operation, not an intrusion.")}</span>
          </label>
        )}
        <ErrorBox message={error} />
        <div className="dialog-actions">
          <button className="btn subtle" type="button" onClick={close}>
            {tr("再想想", "Go back")}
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
            {busy ? tr("处理中…", "Working…") : closeLabel(group)}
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
const sections: [InboxGroup["risk"], string][] = labelsForUI(() => ([
  ["danger", tr("需要马上看", "Needs immediate attention")],
  ["attention", tr("需要你确认", "Needs your decision")],
  ["routine", tr("不用操心 · 确认后归档", "Review and archive")],
  ["stale", tr("旧提醒 · 建议归档", "Older reminders · Consider archiving")],
]));
const filters: [string, string, InboxGroup["risk"][]][] = labelsForUI(() => ([
  ["all", tr("全部", "All"), ["danger", "attention", "routine", "stale"]],
  ["danger", tr("马上看", "Urgent"), ["danger"]],
  ["attention", tr("待确认", "Pending"), ["attention"]],
  ["rest", tr("可归档", "Can archive"), ["routine", "stale"]],
]));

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
          subject={{ kind: "inbox", ids: g.alert_ids, label: recordText(g.title) }}
        />
      )}
      {g.kind === "service_stopped" && g.unit ? (
        <button
          className="btn danger"
          onClick={() =>
            act({ kind: "start_service", unit: g.unit, alert_id: "" })
          }
        >
          {tr("恢复服务", "Restore service")}
        </button>
      ) : g.risk === "danger" ? (
        <>
          <button className="btn subtle" onClick={onClose}>
            {tr("是我们做的", "Our activity")}
          </button>
          <button className="btn danger" onClick={() => openAlert(g.lead)}>
            {tr("查看并处置", "Review and act")}
          </button>
        </>
      ) : g.enable ? (
        <>
          <button className="btn subtle" onClick={onClose}>
            {tr("知道了", "Acknowledge")}
          </button>
          <button className="btn primary" onClick={enable}>
            {tr("开启自动拦截", "Enable blocking")}
          </button>
        </>
      ) : (
        <>
          {g.block && g.source && (
            <button
              className="btn subtle"
              onClick={() => openAlert(g.lead)}
            >
              {tr("查看来源防护…", "View source protection…")}
            </button>
          )}
          {g.risk === "attention" && !g.block && g.kind !== "source" && (
            <button className="btn subtle" onClick={() => openAlert(g.lead)}>
              {tr("不认识", "Unrecognised")}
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
  // One alert may take several lines, one for each place it names.
  const listed = new Set(g.items.map((it) => it.alert_id)).size;
  const hidden = g.alert_ids.length - listed;
  const unplaced = g.items.length > listed ? g.count - g.items.reduce((n, it) => n + it.count, 0) : 0;
  return (
    <ul className="inbox-items">
      {g.items.map((it, i) => (
        <li key={`${it.alert_id}:${i}`}>
          <span>{time(it.time)}</span>
          <code>{recordText(it.text)}</code>
          {it.count > 1 && <em>×{it.count}</em>}
          <button className="link-btn" onClick={() => openAlert(it.alert_id)}>
            {tr("详情", "Details")}
          </button>
        </li>
      ))}
      {unplaced > 0 ? <li className="quiet">{tr("另有 {0} 次改动没有列在这里，请在详情里核对", "{0} more changes are not listed here. Check them in the details.", unplaced)}</li> : hidden > 0 && <li className="quiet">{tr("另有 ", "Plus ")}{tr("{0} 条同类记录", "{0} similar records", hidden)}</li>}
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
            {recordText(g.title)}
            <small>
              {g.count > 1 ? tr("{0} 次 · ", "{0} occurrences · ", g.count) : ""}
              {shortTime(g.last)}
            </small>
          </h3>
          <p>{recordText(g.explain)}</p>
          <button
            className="inbox-more"
            aria-expanded={open}
            onClick={() => {
              setOpen(!open);
              pick();
            }}
          >
            <span className="when-narrow">
              {open ? tr("收起", "Collapse") : tr("建议与记录（{0} 条）", "Suggestions and records ({0})", g.alert_ids.length)}
            </span>
            <span className="when-wide">{tr("记录 ", "Recorded ")}{tr("{0} 条", "{0} records", g.alert_ids.length)}</span>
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
            <b>{tr("建议", "Suggestions")}</b>
            {recordText(g.advice)}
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
          ? tr("AI 正在解析这件事…", "AI is analysing this item…")
          : g.chat.answer || tr("AI 还没有给出结论。", "No AI conclusion yet.")}
      </p>
      <small>{time(g.chat.updated)}{tr(" · 打开对话，可以继续追问", " · Open chat to follow up")}</small>
    </a>
  ) : canAnalyze(g) ? (
    <div className="detail-ai none">
      <p>
        {tr("还没有让 AI 看过这件事。它会自己查看相关的文件、进程和记录，再告诉你是什么、危险吗、该怎么做。", "No AI assessment yet. AI can review related files, processes and records to assess risk and suggest next steps.")}
      </p>
      <AnalyzeButton
        api={api}
        subject={{ kind: "inbox", ids: g.alert_ids, label: recordText(g.title) }}
      />
    </div>
  ) : null;
  return (
    <aside
      className={`inbox-detail ${g.risk}`}
      aria-label={tr("「{0}」的详情", "Details for “{0}”", recordText(g.title))}
    >
      <header>
        <span className="matter-icon">
          <Icon size={22} />
        </span>
        <div>
          <h3>{recordText(g.title)}</h3>
          <small>
            {g.count > 1
              ? tr("{0} 次 · 最早 {1} · 最近 {2}", "{0} times · First {1} · Last {2}", g.count, time(g.first), time(g.last))
              : time(g.last)}
          </small>
        </div>
      </header>
      <div className="detail-body">
        <div className="detail-col">
          <section>
            <h4>{tr("发生了什么", "What happened")}</h4>
            <p>{recordText(g.explain)}</p>
          </section>
          <section>
            <h4>{tr("建议", "Suggestions")}</h4>
            <p>{recordText(g.advice)}</p>
          </section>
        </div>
        {ai && (
          <div className="detail-col">
            <section>
              <h4>{tr("AI 的判断", "AI assessment")}</h4>
              {ai}
            </section>
          </div>
        )}
        <section className="detail-records">
          <h4>{tr("记录（", "Records (")}{tr("{0} 条）", "{0} records)", g.alert_ids.length)}</h4>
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
            <h1>{error ? tr("暂时读不到待处理事项", "Inbox unavailable") : tr("正在读取待处理事项…", "Loading inbox…")}</h1>
          ) : groups.length ? (
            <h1>
              <em>{data.counts.needs_you}</em>{tr(" 件事需要你决定", " items need your decision")}
            </h1>
          ) : (
            <h1>{tr("没有需要你处理的事", "Nothing needs your attention")}</h1>
          )}
          <p>
            {error
              ? tr("读取失败，下方如有记录为上次结果，当前提醒尚未刷新。", "Could not refresh. Any records below are from the last read.")
              : !data
                ? tr("正在读取已记录的提醒，无需等待 AI 研判。", "Reading recorded alerts independently of AI.")
                : groups.length
                  ? tr("{0} 条告警已整理为 {1} 件事项；其中 {2} 件需要决定，其余可查看或归档。", "{0} alerts grouped into {1} items. {2} need a decision. Review or archive the rest.", raw, groups.length, data.counts.needs_you)
                  : tr("服务器上没有待确认的提醒，防护在持续运行。", "No pending decisions. Monitoring continues.")}
          </p>
        </div>
        {groups.length > 0 && (
          <div className="tabs" role="tablist" aria-label={tr("按紧急程度筛选", "Filter by urgency")}>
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
          {tr("AI 摘要暂不可用，事项和处置记录仍可查看。", "AI summary unavailable. Items and receipts remain accessible.")}
        </p>
      )}
      {error && (
        <button className="btn subtle" onClick={refresh}>
          {tr("重新读取", "Reload")}
        </button>
      )}
      {data && !error && !groups.length && (
        <div className="inbox-clear">
          <CheckCircleIcon size={40} weight="light" />
          <p>{tr("钟声未起，一切安好。", "No pending alerts.")}</p>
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
            {tr("想看全部原始记录？", "Want to see every alert?")}
            <button className="link-btn" onClick={() => go("alerts")}>
              {tr("打开「原始告警」", "Open raw alerts")}
            </button>
            <span className="inbox-foot-gap" />
            {tr("要装软件或部署程序？", "Installing or deploying software?")}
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
