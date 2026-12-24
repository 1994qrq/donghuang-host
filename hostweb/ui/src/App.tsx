import { tr, labelsForUI, useLanguage, LanguageSwitch } from "./language";
import { Component, lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  HouseIcon,
  ListChecksIcon,
  ClockCounterClockwiseIcon,
  ShieldCheckIcon,
  StackIcon,
  SparkleIcon,
  RowsIcon,
  GearSixIcon,
  SignOutIcon,
  ArrowRightIcon,
  SunIcon,
  MoonIcon,
  PaletteIcon,
} from "@phosphor-icons/react";
import { client, useResource, useStream } from "./api";
import { ErrorBox, time } from "./components";
import { Mark, Wordmark } from "./brand";
import { Home } from "./home";
import { MaintenanceBar, recentSummarySyncState } from "./guard";
import { EnableProtection } from "./protect";
import { VersionMenu } from "./updates";
import { ResourceStatus, type SnapshotState } from "./resources";
import type { ActionRequest, Summary } from "./types";

const AboutPage = lazy(() => import("./pages").then(module => ({default: module.AboutPage})));
const ChainPage = lazy(() => import("./graph").then(module => ({default: module.ChainPage})));
const StrategiesPage = lazy(() => import("./strategy").then(module => ({default: module.StrategiesPage})));
const AlertsPage = lazy(() => import("./incidents").then(module => ({default: module.AlertsPage})));
const ActionsPage = lazy(() => import("./incidents").then(module => ({default: module.ActionsPage})));
const AlertDrawer = lazy(() => import("./incidents").then(module => ({default: module.AlertDrawer})));
const ActionDialog = lazy(() => import("./incidents").then(module => ({default: module.ActionDialog})));
const SettingsPage = lazy(() => import("./settings").then(module => ({default: module.SettingsPage})));
const AllowlistPage = lazy(() => import("./allowlist").then(module => ({default: module.AllowlistPage})));
const AssetsPage = lazy(() => import("./assets").then(module => ({default: module.AssetsPage})));
const VulnerabilitiesPage = lazy(() => import("./vulnerabilities").then(module => ({default: module.VulnerabilitiesPage})));
const PosturePage = lazy(() => import("./posture").then(module => ({default: module.PosturePage})));
const RepairPage = lazy(() => import("./repairs").then(module => ({default: module.RepairPage})));
const ChangesPage = lazy(() => import("./changes").then(module => ({default: module.ChangesPage})));
const AIPage = lazy(() => import("./ai").then(module => ({default: module.AIPage})));
const InboxPage = lazy(() => import("./inbox").then(module => ({default: module.InboxPage})));
const ChatPage = lazy(() => import("./chat").then(module => ({default: module.ChatPage})));

class PageBoundary extends Component<{children: ReactNode; close?: () => void}, {failed: boolean}> {
  state = {failed:false};
  static getDerivedStateFromError() { return {failed:true}; }
  render() {
    if (!this.state.failed) return <Suspense fallback={<p className="loading" role="status">{tr("正在加载页面…", "Loading page…")}</p>}>{this.props.children}</Suspense>;
    return <div role="alert" className={this.props.close ? "toast" : "notice"}>
      <strong>{tr("页面未能加载", "Unable to load page")}</strong>
      <p>{tr("请检查连接或重新加载控制台。若刚提交过操作，先核对回执，不要重复提交。", "Check your connection or reload. If you just requested an action, verify the receipt before trying again.")}</p>
      <button className="btn subtle" onClick={()=>location.reload()}>{tr("重新加载", "Reload")}</button>
      {this.props.close && <button className="link-btn" onClick={this.props.close}>{tr("关闭", "Off")}</button>}
    </div>;
  }
}

// Five destinations a newcomer needs, then two for specialists. A section
// with several pages shows them as tabs in the top line; every page keeps its
// own hash, so existing links still open the right place.
type Section = {
  id: string;
  label: string;
  icon: typeof HouseIcon;
  pages: readonly (readonly [string, string])[];
};
const sections: Section[] = labelsForUI(() => ([
  { id: "home", label: tr("首页", "Home"), icon: HouseIcon, pages: [["overview", tr("首页", "Home")]] },
  {
    id: "todo",
    label: tr("待处理", "Inbox"),
    icon: ListChecksIcon,
    pages: [["inbox", tr("待处理", "Inbox")]],
  },
  {
    id: "history",
    label: tr("变更记录", "Changes"),
    icon: ClockCounterClockwiseIcon,
    pages: [["changes", tr("变更记录", "Changes")]],
  },
  {
    id: "protect",
    label: tr("防护", "Protection"),
    icon: ShieldCheckIcon,
    pages: [
      ["actions", tr("处置", "Actions")],
      ["allowlist", tr("IP 白名单", "IP allowlist")],
      ["strategies", tr("三十六计", "Strategies")],
      ["repairs", tr("修复与备份", "Repairs & backups")],
    ],
  },
  {
    id: "estate",
    label: tr("资产漏洞", "Inventory"),
    icon: StackIcon,
    pages: [
      ["assets", tr("资产", "Assets")],
      ["vulnerabilities", tr("漏洞", "Vulnerabilities")],
      ["posture", tr("体检", "Posture")],
    ],
  },
  {
    id: "assistant",
    label: tr("AI 助手", "AI assistant"),
    icon: SparkleIcon,
    pages: [
      ["chat", tr("对话", "Chat")],
      ["ai", tr("模型", "Models")],
    ],
  },
]));
const tools: Section[] = labelsForUI(() => ([
  {
    id: "pro",
    label: tr("专业视图", "Expert"),
    icon: RowsIcon,
    pages: [
      ["alerts", tr("原始告警", "Raw alerts")],
      ["chain", tr("关系图", "Graph")],
    ],
  },
  {
    id: "system",
    label: tr("设置", "Settings"),
    icon: GearSixIcon,
    pages: [
      ["settings", tr("设置", "Settings")],
      ["about", tr("关于", "About")],
    ],
  },
]));
const all = labelsForUI(() => [...sections, ...tools]);

function Login({
  onLogin,
  message,
}: {
  onLogin: (token: string, remember: boolean) => Promise<void>;
  message: string;
}) {
  const [token, setToken] = useState("");
  const [remember, setRemember] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(message);
  return (
    <main className="login-page">
      <div className="login-story">
        <div className="login-rings" aria-hidden="true">
          <i />
          <i />
          <i />
        </div>
        <Mark size={132} />
        <Wordmark height={54} />
        <h1>
          {tr("观全局，", "See the whole picture.")}<span>{tr("守一机。", "Protect one host.")}</span>
        </h1>
        <p>{tr("钟鸣则警，日出则明。看清这台服务器上发生了什么，再决定怎么做。", "Review what happened on this server before choosing how to respond.")}</p>
      </div>
      <form
        className="login-card"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError("");
          try {
            await onLogin(token.trim(), remember);
          } catch (e) {
            setError((e as Error).message);
          } finally {
            setBusy(false);
          }
        }}
      >
        <LanguageSwitch />
        <h2>{tr("连接这台服务器", "Connect to this server")}</h2>
        <p>{tr("请核对本机地址或自己的 SSH 隧道。不要在告警、邮件或聊天中的陌生链接里输入令牌。", "Verify the local address or your SSH tunnel. Never enter a token on an unfamiliar link from an alert, email or chat.")}</p>
        <label>
          {tr("管理令牌", "Admin token")}
          <input
            type="password"
            value={token}
            autoComplete="off"
            onChange={(e) => setToken(e.target.value)}
            placeholder={tr("粘贴主机管理令牌", "Paste the host admin token")}
            required
            minLength={32}
          />
        </label>
        <label className="check">
          <input
            type="checkbox"
            checked={remember}
            onChange={(e) => setRemember(e.target.checked)}
          />
          {tr("仅在此标签页会话中记住", "Remember for this tab only")}
        </label>
        <ErrorBox message={error} />
        <button className="btn primary full" disabled={busy}>
          {busy ? tr("正在验证…", "Verifying…") : tr("进入控制台", "Open console")}
          <ArrowRightIcon />
        </button>
        <p className="help">
          {tr("令牌由主机生成。技术支持和 AI 调查都不需要你提供令牌。在共享设备上请勿记住会话，离开时主动退出。", "The host generates this token. Support and AI investigations never need it. On a shared device, leave this option off and sign out when done.")}
        </p>
      </form>
    </main>
  );
}
// Five accents per ground. A colour that glows on black is unreadable on
// white, so the two grounds get their own sets and remember their own choice.
const ACCENTS = labelsForUI(() => ({
  dark: [
    { id: "cyan", label: tr("青", "Cyan"), color: "#35d3e8" },
    { id: "azure", label: tr("靛", "Indigo"), color: "#6f8bff" },
    { id: "emerald", label: tr("翠", "Green"), color: "#2fd68a" },
    { id: "amber", label: tr("金", "Gold"), color: "#f2a93b" },
    { id: "rose", label: tr("绯", "Rose"), color: "#ff6b8a" },
  ],
  light: [
    { id: "indigo", label: tr("靛", "Indigo"), color: "#1e46c8" },
    { id: "teal", label: tr("松", "Teal"), color: "#0f766e" },
    { id: "violet", label: tr("紫", "Purple"), color: "#6d28d9" },
    { id: "amber", label: tr("金", "Gold"), color: "#b45309" },
    { id: "rose", label: tr("绯", "Rose"), color: "#be123c" },
  ],
} as const));
type Ground = keyof typeof ACCENTS;
const defaultAccent = (ground: string) =>
  ground === "light" ? "indigo" : "cyan";

// A link may name a page (#inbox) or a section (#protect). A section means
// its first page; anything unrecognised means the first screen. Before this,
// a section link rendered an empty main area with no way back.
function resolvePage(hash: string) {
  const raw = hash.replace(/^#/, "").split("?")[0];
  if (!raw) return "overview";
  if (raw === "settings/sensors" || raw === "settings/emergency") return raw;
  // Both navs: the five everyday destinations and the tool group that holds
  // 专业视图 and 设置. Checking only the first sent #alerts and #chain home.
  const all = [...sections, ...tools];
  for (const section of all) {
    for (const [id] of section.pages) {
      if (id === raw) return id;
      if ((id === "chat" || id === "changes") && raw.startsWith(id + "/") && raw.length > id.length + 1) return raw;
    }
  }
  const section = all.find((s) => s.id === raw);
  if (section) return section.pages[0][0];
  return "overview";
}

export function App() {
  const language = useLanguage();
  const [theme, setTheme] = useState(() =>
    localStorage.getItem("dh-theme") === "light" ? "light" : "dark",
  );
  const [accent, setAccent] = useState<Record<Ground, string>>(() => ({
    dark: localStorage.getItem("dh-accent-dark") || defaultAccent("dark"),
    light: localStorage.getItem("dh-accent-light") || defaultAccent("light"),
  }));
  useEffect(() => {
    const ground: Ground = theme === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = theme;
    document.documentElement.dataset.accent = accent[ground];
    localStorage.setItem("dh-theme", theme);
    localStorage.setItem(`dh-accent-${ground}`, accent[ground]);
  }, [theme, accent]);
  const [token, setToken] = useState(
    () => sessionStorage.getItem("dh-token") || "",
  );
  const [message, setMessage] = useState("");
  const expire = useCallback(() => {
    sessionStorage.removeItem("dh-token");
    setToken("");
    setMessage(tr("会话验证失败，请重新输入有效的管理令牌。", "Session verification failed. Enter a valid admin token."));
  }, []);
  const currentToken = useRef(token);
  currentToken.current = token;
  const api = useMemo(
    () =>
      client(token, () => {
        if (currentToken.current === token) expire();
      }),
    [token, expire],
  );
  // What a model writes is in no table: the agent asks for it in the language
  // of the console last opened. An older agent does not know the address.
  useEffect(() => {
    if (token) void api("/api/v1/console-language", { method: "PUT", body: JSON.stringify({ language }) }).catch(() => {});
  }, [token, api, language]);
  if (!token)
    return (
      <Login
        message={message}
        onLogin={async (t, remember) => {
          await client(t, () => {})("/api/v1/resources");
          if (remember) sessionStorage.setItem("dh-token", t);
          setMessage("");
          setToken(t);
        }}
      />
    );
  return (
    <Console
      token={token}
      api={api}
      theme={theme}
      toggleTheme={() => setTheme((v) => (v === "light" ? "dark" : "light"))}
      accent={accent[theme === "light" ? "light" : "dark"]}
      onAccent={(id) =>
        setAccent((v) => ({ ...v, [theme === "light" ? "light" : "dark"]: id }))
      }
      logout={() => {
        expire();
        setMessage("");
      }}
    />
  );
}
function Console({
  token,
  api,
  logout,
  theme,
  toggleTheme,
  accent,
  onAccent,
}: {
  token: string;
  api: ReturnType<typeof client>;
  logout: () => void;
  theme: string;
  toggleTheme: () => void;
  accent: string;
  onAccent: (id: string) => void;
}) {
  const ground: Ground = theme === "light" ? "light" : "dark";
  const [accentOpen, setAccentOpen] = useState(false);
  useEffect(() => {
    if (!accentOpen) return;
    const close = () => setAccentOpen(false);
    window.addEventListener("click", close);
    window.addEventListener("keydown", (e) => e.key === "Escape" && close());
    return () => {
      window.removeEventListener("click", close);
      window.removeEventListener("keydown", close);
    };
  }, [accentOpen]);
  const [page, setPage] = useState(() => resolvePage(location.hash));
  const [revision, setRevision] = useState(0);
  const [selected, setSelected] = useState("");
  const [action, setAction] = useState<Partial<ActionRequest> | null>(null);
  const [now, setNow] = useState(Date.now());
  const [notice, setNotice] = useState("");
  const [protect, setProtect] = useState(false);
  // Counter-only moves are folded into at most one reload every ten seconds.
  // Before, any journal line anywhere on the host reloaded every open page
  // every two seconds.
  const lastStatus = useRef(0);
  const refresh = useCallback((kind: "change" | "status" = "change") => {
    const at = Date.now();
    if (kind === "status" && at - lastStatus.current < 10000) return;
    lastStatus.current = at;
    setRevision((v) => v + 1);
  }, []);
  const stream = useStream(token, refresh);
  const summary = useResource<Summary>(api, "/api/v1/summary", revision, 5000, true);
  useEffect(() => {
    const change = () => setPage(resolvePage(location.hash));
    addEventListener("hashchange", change);
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => {
      removeEventListener("hashchange", change);
      clearInterval(timer);
    };
  }, []);
  useEffect(() => {
    if (notice) {
      const t = setTimeout(() => setNotice(""), 6000);
      return () => clearTimeout(t);
    }
  }, [notice]);
  const go = (p: string) => {
    location.hash = p;
  };
  const props = {
    api,
    revision,
    refresh,
    openAlert: setSelected,
    act: setAction,
    now,
  };
  const enable = () => setProtect(true);
  // "chat/<id>" opens one conversation; the part before the slash is the page.
  const [base, sub] = page.split("/");
  const here = all.find((s) => s.pages.some(([id]) => id === base)) || all[0];
  const enforcing = summary.data?.status.mode === "enforce";
  const live = stream === "connected";
  const summaryRead = summary.summaryRead;
  const snapshotAt = summary.data?.generated_at || summary.data?.summary_read?.captured_at;
  const snapshotPending = !!summary.data && (summaryRead?.stale !== false || summaryRead.refresh_state !== "idle" || summary.busy || !!summary.error);
  const readFailed = summaryRead?.refresh_state === "failed" || (!!summary.error && !summary.busy);
  const freshSummary = !!summary.data && summaryRead?.stale === false && summaryRead.refresh_state === "idle" && !summary.error && !summary.busy;
  const recentSync = recentSummarySyncState(summary.data, summaryRead, summary, performance.now(), summary.error);
  let snapshotState: SnapshotState = "cached";
  if (readFailed) snapshotState = "failed";
  else if (!summary.data) snapshotState = "initial";
  else if (recentSync === "idle") snapshotState = "pending";
  else if (summaryRead?.refresh_state === "running" || summary.busy) snapshotState = "running";
  else if (summaryRead?.stale) snapshotState = "stale";
  else if (freshSummary) snapshotState = "fresh";
  const summaryPhase: Record<string, string> = {
    starting: tr("启动汇总", "Preparing summary"),
    helpers: tr("读取执行器状态", "Reading executor status"),
    state_lock: tr("等待读取主机状态", "Waiting for host state"),
    vulnerability_groups: tr("整理漏洞分组", "Grouping vulnerabilities"),
    encoding: tr("生成完整总览", "Building full overview"),
  };
  const inbox = summary.data?.inbox;
  const item = (s: Section) => (
    <a
      href={`#${s.pages[0][0]}`}
      key={s.id}
      className={`dock-item ${here.id === s.id ? "active" : ""}`}
      aria-current={here.id === s.id ? "page" : undefined}
    >
      <s.icon size={22} weight={here.id === s.id ? "fill" : "regular"} />
      <span>{s.label}</span>
      {s.id === "todo" && page !== "inbox" && !!inbox?.needs_you && (
        <b className={inbox.danger ? "" : "calm"} title={tr("快照中需要决定的事项{0}；以待处理页为准", "Pending decisions in this snapshot{0}. See Inbox for details.", snapshotAt ? tr(" · 截至 {0}", " · As of {0}", time(snapshotAt)) : "")} aria-label={tr("快照中 {0} 件事需要决定", "{0} decisions pending in snapshot", inbox.needs_you)}>{inbox.needs_you}</b>
      )}
    </a>
  );
  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">
        {tr("跳转到主内容", "Skip to content")}
      </a>
      <aside className="dock">
        <a href="#overview" className="dock-mark" aria-label={tr("东皇钟 首页", "Donghuang home")}>
          <Mark size={40} />
        </a>
        <nav aria-label={tr("主导航", "Main navigation")}>
          {sections.map(item)}
          <i className="dock-gap" />
          {tools.map(item)}
        </nav>
      </aside>
      <div className="stage">
        <header className="topline">
          <a
            href="#overview"
            className="topline-brand"
            aria-hidden="true"
            tabIndex={-1}
          >
            <Wordmark height={24} />
          </a>
          {here.pages.length > 1 && (
            <nav className="subnav" aria-label={tr("{0}内的页面", "{0} pages", here.label)}>
              {here.pages.map(([id, label]) => (
                <a
                  key={id}
                  href={`#${id}`}
                  className={base === id ? "active" : ""}
                  aria-current={base === id ? "page" : undefined}
                >
                  {label}
                </a>
              ))}
            </nav>
          )}
          <div className="topline-status">
            <LanguageSwitch />
            <VersionMenu api={api} />
            {summary.data?.status.replay && (
              <span className="state warn">
                <i />
                {tr("离线回放 · 只读", "Offline replay · Read only")}
              </span>
            )}
            <span className={`state ${live ? "ok" : "warn"}`}>
              <i />
              {live ? tr("实时连接正常", "Connected") : tr("正在重连", "Reconnecting")}
            </span>
            {!summary.data ? (
              <span className="state warn"><i />{tr("防护模式待确认", "Mode unconfirmed")}</span>
            ) : enforcing || summary.data.status.replay ? (
              <span className={`state ${snapshotPending ? "warn" : enforcing ? "ok" : "brand"}`} title={snapshotAt ? tr("总览快照生成于 {0}", "Overview generated at {0}", time(snapshotAt)) : tr("来自上次完整总览", "From the last complete overview")}>
                <i />
                {snapshotPending && tr("上次快照：", "Last snapshot: ")}
                {enforcing ? tr("自动拦截已开启", "Automatic blocking on") : tr("观察模式 · 只提醒不拦截", "Observe · Alerts only")}
              </span>
            ) : (
              <button
                className="state brand"
                onClick={enable}
                title={tr("读取当前配置并预览开启自动拦截", "Read the current configuration and preview automatic blocking")}
              >
                <i />
                {snapshotPending && tr("上次快照：", "Last snapshot: ")}{tr("观察模式 · 只提醒不拦截", "Observe · Alerts only")}
              </button>
            )}
            <div className="accent-pick">
              <button
                className="icon-btn"
                aria-label={tr("选择主题色", "Choose accent colour")}
                aria-expanded={accentOpen}
                aria-haspopup="true"
                title={tr("主题色", "Accent colour")}
                onClick={(e) => {
                  e.stopPropagation();
                  setAccentOpen((v) => !v);
                }}
              >
                <PaletteIcon size={19} />
              </button>
              {accentOpen && (
                <div
                  className="accent-pop"
                  role="group"
                  aria-label={tr("主题色", "Accent colour")}
                  onClick={(e) => e.stopPropagation()}
                >
                  <span className="accent-pop-label">{tr("主题色", "Accent colour")}</span>
                  <div className="accent-dots">
                    {ACCENTS[ground].map((a) => (
                      <button
                        key={a.id}
                        className={`accent-dot ${a.id === accent ? "on" : ""}`}
                        style={{ ["--c" as string]: a.color }}
                        title={a.label}
                        aria-label={tr("主题色 {0}", "Accent colour: {0}", a.label)}
                        aria-pressed={a.id === accent}
                        onClick={() => {
                          onAccent(a.id);
                          setAccentOpen(false);
                        }}
                      />
                    ))}
                  </div>
                </div>
              )}
            </div>
            <button
              className="icon-btn"
              aria-label={theme === "light" ? tr("切换深色主题", "Switch to dark theme") : tr("切换浅色主题", "Switch to light theme")}
              onClick={toggleTheme}
            >
              {theme === "light" ? (
                <MoonIcon size={19} />
              ) : (
                <SunIcon size={19} />
              )}
            </button>
            <button
              className="icon-btn"
              onClick={logout}
              title={tr("退出当前会话", "Sign out")}
              aria-label={tr("退出当前会话", "Sign out")}
            >
              <SignOutIcon size={19} />
            </button>
          </div>
        </header>
        <main id="main-content" className="main-content" tabIndex={-1}>
          <ResourceStatus api={api} snapshotAt={snapshotAt} state={snapshotState}>
            <p>{!summary.data ? tr("首份总览尚未就绪，当前防护状态待确认。", "The first overview is not ready. Protection status is unknown.") : summaryRead?.stale || readFailed ? tr("当前显示上次完整快照，不能据此确认此刻的防护或业务状态。", "Showing the last complete snapshot. Current protection and service health are unverified.") : tr("当前提醒独立更新。", "Reminders update independently.")}
              {summary.retrying && tr(" 页面会自动重新读取。", " This page retries automatically.")}</p>
            {(summaryRead?.captured_at || summaryRead?.completed_at) && <p>{tr("采集于 ", "Collected ")}{time(summaryRead.captured_at)}{tr(" · 汇总完成于 ", " · Summary complete ")}{time(summaryRead.completed_at)}</p>}
            {summaryRead?.phase && <p>{tr("汇总阶段：", "Summary phase: ")}{summaryPhase[summaryRead.phase] || summaryRead.phase}{summaryRead.phase_since && ` · ${time(summaryRead.phase_since)}`}</p>}
            {readFailed && <ErrorBox message={summaryRead?.last_error || summary.error || tr("未能读取总览，请稍后重试。", "Overview unavailable. Try again later.")} />}
            {summaryRead?.last_failure_at && <p>{tr("上次失败于 ", "Last failure ")}{time(summaryRead.last_failure_at)}</p>}
            <button className="link-btn" disabled={summary.loading} onClick={summary.retry}>{readFailed || !summary.data || summaryRead?.stale ? tr("立即重试总览", "Retry overview") : tr("重新读取总览", "Refresh overview")}</button>
          </ResourceStatus>
          {summary.data?.maintenance && (
            <div>
              {snapshotPending && <p className="quiet">{tr("维护状态来自 ", "Maintenance status from ")}{snapshotAt ? time(snapshotAt) : tr("上次完整总览", "Last complete overview")}{tr(" 的快照；变更前仍会读取当前配置。", " snapshot. Current settings are rechecked before changes.")}</p>}
              <MaintenanceBar
                window={summary.data.maintenance}
                now={now}
                api={api}
                refresh={refresh}
              />
            </div>
          )}
          <PageBoundary key={base}>
          {page === "overview" && (
            <Home
              data={summary.data}
              {...props}
              go={go}
              live={live}
              enable={enable}
              snapshotPending={snapshotPending}
            />
          )}
          {page === "inbox" && <InboxPage {...props} go={go} enable={enable} />}
          {base === "changes" && <ChangesPage key={sub} {...props} initialSection={sub} />}
          {base === "chat" && <ChatPage {...props} sub={sub} />}
          {page === "alerts" && <AlertsPage {...props} />}
          {page === "actions" && <ActionsPage {...props} summary={summary.data} summarySnapshotAt={snapshotPending ? snapshotAt || "unknown" : undefined} />}
          {page === "allowlist" && <AllowlistPage api={api} revision={revision} refresh={refresh} readOnly={!!summary.data?.status.replay} />}
          {base === "settings" && <SettingsPage {...props} section={sub} summary={summary.data} summarySnapshotAt={snapshotPending ? snapshotAt || "unknown" : undefined} />}
          {page === "chain" && <ChainPage {...props} />}
          {page === "strategies" && <StrategiesPage {...props} go={go} />}
          {page === "about" && <AboutPage api={api} />}
          {page === "assets" && <AssetsPage {...props} />}
          {page === "vulnerabilities" && <VulnerabilitiesPage {...props} />}
          {page === "posture" && <PosturePage {...props} />}
          {base === "repairs" && <RepairPage {...props} receiptID={sub} />}
          {page === "ai" && <AIPage {...props} />}
          </PageBoundary>
        </main>
      </div>
      {selected && <PageBoundary close={()=>setSelected("")}><AlertDrawer id={selected} close={() => setSelected("")} {...props} /></PageBoundary>}
      {action && <PageBoundary close={()=>setAction(null)}><ActionDialog
        request={action}
        close={() => setAction(null)}
        api={api}
        onDone={() => {
          refresh();
          setNotice(tr("操作回执已保存", "Action receipt saved"));
        }}
      /></PageBoundary>}
      <EnableProtection
        api={api}
        open={protect}
        close={() => setProtect(false)}
        onDone={() => {
          refresh();
          setNotice(tr("自动拦截已开启", "Automatic blocking on"));
        }}
      />
      {notice && (
        <div className="toast" role="status">
          {notice}
        </div>
      )}
    </div>
  );
}
