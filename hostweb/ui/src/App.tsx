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
    if (!this.state.failed) return <Suspense fallback={<p className="loading" role="status">正在加载页面…</p>}>{this.props.children}</Suspense>;
    return <div role="alert" className={this.props.close ? "toast" : "notice"}>
      <strong>页面未能加载</strong>
      <p>请检查连接或重新加载控制台。若刚提交过操作，先核对回执，不要重复提交。</p>
      <button className="btn subtle" onClick={()=>location.reload()}>重新加载</button>
      {this.props.close && <button className="link-btn" onClick={this.props.close}>关闭</button>}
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
const sections: Section[] = [
  { id: "home", label: "首页", icon: HouseIcon, pages: [["overview", "首页"]] },
  {
    id: "todo",
    label: "待处理",
    icon: ListChecksIcon,
    pages: [["inbox", "待处理"]],
  },
  {
    id: "history",
    label: "变更记录",
    icon: ClockCounterClockwiseIcon,
    pages: [["changes", "变更记录"]],
  },
  {
    id: "protect",
    label: "防护",
    icon: ShieldCheckIcon,
    pages: [
      ["actions", "处置"],
      ["allowlist", "IP 白名单"],
      ["strategies", "三十六计"],
      ["repairs", "修复与备份"],
    ],
  },
  {
    id: "estate",
    label: "资产漏洞",
    icon: StackIcon,
    pages: [
      ["assets", "资产"],
      ["vulnerabilities", "漏洞"],
      ["posture", "体检"],
    ],
  },
  {
    id: "assistant",
    label: "AI 助手",
    icon: SparkleIcon,
    pages: [
      ["chat", "对话"],
      ["ai", "模型"],
    ],
  },
];
const tools: Section[] = [
  {
    id: "pro",
    label: "专业视图",
    icon: RowsIcon,
    pages: [
      ["alerts", "原始告警"],
      ["chain", "关系图"],
    ],
  },
  {
    id: "system",
    label: "设置",
    icon: GearSixIcon,
    pages: [
      ["settings", "设置"],
      ["about", "关于"],
    ],
  },
];
const all = [...sections, ...tools];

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
          观全局，<span>守一机。</span>
        </h1>
        <p>钟鸣则警，日出则明。看清这台服务器上发生了什么，再决定怎么做。</p>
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
        <h2>连接这台服务器</h2>
        <p>请核对本机地址或自己的 SSH 隧道。不要在告警、邮件或聊天中的陌生链接里输入令牌。</p>
        <label>
          管理令牌
          <input
            type="password"
            value={token}
            autoComplete="off"
            onChange={(e) => setToken(e.target.value)}
            placeholder="粘贴主机管理令牌"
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
          仅在此标签页会话中记住
        </label>
        <ErrorBox message={error} />
        <button className="btn primary full" disabled={busy}>
          {busy ? "正在验证…" : "进入控制台"}
          <ArrowRightIcon />
        </button>
        <p className="help">
          令牌由主机生成。技术支持和 AI 调查都不需要你提供令牌。在共享设备上请勿记住会话，离开时主动退出。
        </p>
      </form>
    </main>
  );
}
// Five accents per ground. A colour that glows on black is unreadable on
// white, so the two grounds get their own sets and remember their own choice.
const ACCENTS = {
  dark: [
    { id: "cyan", label: "青", color: "#35d3e8" },
    { id: "azure", label: "靛", color: "#6f8bff" },
    { id: "emerald", label: "翠", color: "#2fd68a" },
    { id: "amber", label: "金", color: "#f2a93b" },
    { id: "rose", label: "绯", color: "#ff6b8a" },
  ],
  light: [
    { id: "indigo", label: "靛", color: "#1e46c8" },
    { id: "teal", label: "松", color: "#0f766e" },
    { id: "violet", label: "紫", color: "#6d28d9" },
    { id: "amber", label: "金", color: "#b45309" },
    { id: "rose", label: "绯", color: "#be123c" },
  ],
} as const;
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
    setMessage("会话验证失败，请重新输入有效的管理令牌。");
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
    starting: "启动汇总",
    helpers: "读取执行器状态",
    state_lock: "等待读取主机状态",
    vulnerability_groups: "整理漏洞分组",
    encoding: "生成完整总览",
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
        <b className={inbox.danger ? "" : "calm"} title={`快照中需要决定的事项${snapshotAt ? ` · 截至 ${time(snapshotAt)}` : ""}；以待处理页为准`} aria-label={`快照中 ${inbox.needs_you} 件事需要决定`}>{inbox.needs_you}</b>
      )}
    </a>
  );
  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">
        跳转到主内容
      </a>
      <aside className="dock">
        <a href="#overview" className="dock-mark" aria-label="东皇钟 首页">
          <Mark size={40} />
        </a>
        <nav aria-label="主导航">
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
            <nav className="subnav" aria-label={`${here.label}内的页面`}>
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
            <VersionMenu api={api} />
            {summary.data?.status.replay && (
              <span className="state warn">
                <i />
                离线回放 · 只读
              </span>
            )}
            <span className={`state ${live ? "ok" : "warn"}`}>
              <i />
              {live ? "实时连接正常" : "正在重连"}
            </span>
            {!summary.data ? (
              <span className="state warn"><i />防护模式待确认</span>
            ) : enforcing || summary.data.status.replay ? (
              <span className={`state ${snapshotPending ? "warn" : enforcing ? "ok" : "brand"}`} title={snapshotAt ? `总览快照生成于 ${time(snapshotAt)}` : "来自上次完整总览"}>
                <i />
                {snapshotPending && "上次快照："}
                {enforcing ? "自动拦截已开启" : "观察模式 · 只提醒不拦截"}
              </span>
            ) : (
              <button
                className="state brand"
                onClick={enable}
                title="读取当前配置并预览开启自动拦截"
              >
                <i />
                {snapshotPending && "上次快照："}观察模式 · 只提醒不拦截
              </button>
            )}
            <div className="accent-pick">
              <button
                className="icon-btn"
                aria-label="选择主题色"
                aria-expanded={accentOpen}
                aria-haspopup="true"
                title="主题色"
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
                  aria-label="主题色"
                  onClick={(e) => e.stopPropagation()}
                >
                  <span className="accent-pop-label">主题色</span>
                  <div className="accent-dots">
                    {ACCENTS[ground].map((a) => (
                      <button
                        key={a.id}
                        className={`accent-dot ${a.id === accent ? "on" : ""}`}
                        style={{ ["--c" as string]: a.color }}
                        title={a.label}
                        aria-label={`主题色 ${a.label}`}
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
              aria-label={theme === "light" ? "切换深色主题" : "切换浅色主题"}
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
              title="退出当前会话"
              aria-label="退出当前会话"
            >
              <SignOutIcon size={19} />
            </button>
          </div>
        </header>
        <main id="main-content" className="main-content" tabIndex={-1}>
          <ResourceStatus api={api} snapshotAt={snapshotAt} state={snapshotState}>
            <p>{!summary.data ? "首份总览尚未就绪，当前防护状态待确认。" : summaryRead?.stale || readFailed ? "当前显示上次完整快照，不能据此确认此刻的防护或业务状态。" : "当前提醒独立更新。"}
              {summary.retrying && " 页面会自动重新读取。"}</p>
            {(summaryRead?.captured_at || summaryRead?.completed_at) && <p>采集于 {time(summaryRead.captured_at)} · 汇总完成于 {time(summaryRead.completed_at)}</p>}
            {summaryRead?.phase && <p>汇总阶段：{summaryPhase[summaryRead.phase] || summaryRead.phase}{summaryRead.phase_since && ` · ${time(summaryRead.phase_since)}`}</p>}
            {readFailed && <ErrorBox message={summaryRead?.last_error || summary.error || "未能读取总览，请稍后重试。"} />}
            {summaryRead?.last_failure_at && <p>上次失败于 {time(summaryRead.last_failure_at)}</p>}
            <button className="link-btn" disabled={summary.loading} onClick={summary.retry}>{readFailed || !summary.data || summaryRead?.stale ? "立即重试总览" : "重新读取总览"}</button>
          </ResourceStatus>
          {summary.data?.maintenance && (
            <div>
              {snapshotPending && <p className="quiet">维护状态来自 {snapshotAt ? time(snapshotAt) : "上次完整总览"} 的快照；变更前仍会读取当前配置。</p>}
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
          setNotice("操作回执已保存");
        }}
      /></PageBoundary>}
      <EnableProtection
        api={api}
        open={protect}
        close={() => setProtect(false)}
        onDone={() => {
          refresh();
          setNotice("自动拦截已开启");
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
