import { tr, labelsForUI } from "./language";
import { recordText } from "./record-text";
import { useState } from "react";
import {
  ArrowRightIcon,
  ScrollIcon,
  ShieldCheckIcon,
  LockKeyIcon,
} from "@phosphor-icons/react";
import { useResource } from "./api";
import {
  Empty,
  ErrorBox,
  Modal,
  PageTitle,
  Panel,
  Pill,
  actionNames,
  time,
} from "./components";
import type { Props } from "./incidents";
import type { Action, Config } from "./types";

export type Capability = {
  id: number;
  name: string;
  purpose: string;
  stage: string;
  available: boolean;
  mode: string;
  scope: string;
  action_kinds: string[];
  recovery: string;
  evidence: string;
  prerequisites: string[];
  runs: number;
  applied: number;
  failed: number;
  active: number;
  last_used?: string;
  last_receipt?: Action;
};
export type Catalog = {
  read_only?: boolean;
  items: Capability[];
  revision: number;
  retention: string;
  mode: string;
};
export function useCatalog(api: Props["api"], revision: number, minRefreshMs = 0) {
  return useResource<Catalog>(api, "/api/v1/strategies", revision, minRefreshMs);
}
const modeNames: Record<string, string> = labelsForUI(() => ({
  unavailable: tr("规划中", "Planned"),
  manual: tr("人工确认", "Manual confirmation"),
  observation: tr("持续观察", "Observe"),
  ssh_auto_and_manual: tr("SSH 自动 + 人工确认", "Automatic SSH + manual"),
  auto_and_manual: tr("自动拦截 + 人工确认", "Automatic blocking + manual"),
  ai_emergency_and_manual: tr("AI 紧急 + 人工确认", "AI emergency + manual"),
}));

export function StrategiesPage({
  api,
  revision,
  act,
  refresh,
  go,
}: { go: (page: string) => void } & Props) {
  const { data, error } = useCatalog(api, revision);
  const [filter, setFilter] = useState("available");
  const [q, setQ] = useState("");
  const [selected, setSelected] = useState<number>();
  const [automatic, setAutomatic] = useState<boolean>();
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const [preview, setPreview] = useState<{
    config: Config;
    revision: number;
    withdrawn_sources: string[];
  }>();
  const capability = data?.items.find((s) => s.id === selected);
  const available = data?.items.filter((s) => s.available) || [];
  const items =
    data?.items.filter(
      (s) =>
        (filter !== "available" || s.available) &&
        (filter !== "planned" || !s.available) &&
        `${s.name}${s.purpose}${recordText(s.name)} ${recordText(s.purpose)}`.toLowerCase().includes(q.toLowerCase()),
    ) || [];
  const toggle = async (enable: boolean) => {
    setBusy(true);
    setProblem("");
    setAutomatic(enable);
    try {
      const saved = await api<{ config: Config; revision: number }>(
        "/api/config",
      );
      const config = { ...saved.config, mode: enable ? "enforce" : "observe" };
      const p = await api<{ revision: number; withdrawn_sources: string[] }>(
        "/api/v1/config/preview",
        { method: "POST", body: JSON.stringify(config) },
      );
      if (p.revision !== saved.revision)
        throw Error(tr("配置已经变化，请重新预览。", "Settings changed. Preview again."));
      setPreview({ ...p, config });
    } catch (e) {
      setProblem((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <PageTitle
        title={tr("三十六计", "Strategies")}
        subtitle={tr("能用来应对攻击的办法。每一计都写明管什么、怎么撤回。", "Response options with their scope and recovery limits.")}
      />
      <ErrorBox message={error || problem} />
      <div className="arsenal-banner">
        <div className="arsenal-seal">
          <ScrollIcon size={30} />
        </div>
        <div>
          <h2>{tr("察其势，行其策", "Assess and respond")}</h2>
          <p>
            {available.length}{tr(" 项主机能力已接入 ·", " host capabilities available · ")}{" "}
            {data ? 36 - available.length : "—"}{tr(" 项按执行器逐步实现", " awaiting executor support")}
          </p>
        </div>
        <button className="btn primary" onClick={() => go("chain")}>
          {tr("查看攻防关系图 ", "Open incident graph ")}<ArrowRightIcon />
        </button>
      </div>
      <div className="toolbar arsenal-filters">
        <div className="tabs" aria-label={tr("计策范围", "Strategy scope")}>
          {[
            ["available", tr("已接入", "Available")],
            ["all", tr("全部 36 计", "All 36 strategies")],
            ["planned", tr("规划中", "Planned")],
          ].map(([v, label]) => (
            <button
              key={v}
              className={filter === v ? "active" : ""}
              onClick={() => setFilter(v)}
            >
              {label}
            </button>
          ))}
        </div>
        <input
          aria-label={tr("搜索计策", "Find strategy")}
          placeholder={tr("搜索计策或用途…", "Search by name or purpose…")}
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
      </div>
      <div className="arsenal-grid">
        {items.map((s) => (
          <article
            key={s.id}
            className={`arsenal-card ${s.available ? "ready" : "planned"}`}
          >
            <div className="arsenal-heading">
              <span className="arsenal-number">
                {String(s.id).padStart(2, "0")}
              </span>
              <Pill level={s.available ? "success" : "info"}>
                {modeNames[s.mode]}
              </Pill>
            </div>
            <h2>{recordText(s.name)}</h2>
            <p className="arsenal-purpose">{recordText(s.purpose)}</p>
            <small>{recordText(s.scope)}</small>
            {s.available ? (
              <>
                <div className="arsenal-stats">
                  <div>
                    <strong>{s.runs}</strong>
                    <small>{tr("保留使用记录", "Retained usage")}</small>
                  </div>
                  <div>
                    <strong>{s.applied}</strong>
                    <small>{tr("执行成功", "Succeeded")}</small>
                  </div>
                  <div>
                    <strong>{s.active}</strong>
                    <small>{tr("当前生效", "Active")}</small>
                  </div>
                </div>
                <p className="help">
                  {tr("最近使用 ", "Last used ")}{time(s.last_used)}
                  {s.failed > 0 ? tr(" · {0} 条失败/待核对", " · {0} failed or unverified", s.failed) : ""}
                </p>
              </>
            ) : (
              <p className="arsenal-planned">
                <LockKeyIcon />
                {tr("执行器尚未接入", "Executor unavailable")}
              </p>
            )}
            <div className="arsenal-card-actions">
              <button className="btn subtle" onClick={() => setSelected(s.id)}>
                {tr("范围与记录", "Scope and records")}
              </button>
              {s.action_kinds.length > 0 && (
                <button
                  className="btn primary"
                  disabled={data?.read_only}
                  onClick={() => act({ kind: s.action_kinds[0] })}
                >
                  {tr("预览处置 ", "Preview action ")}<ArrowRightIcon />
                </button>
              )}
            </div>
            {s.id === 22 && (
              <label className="strategy-switch">
                <span>{tr("SSH 连续失败自动封禁", "Block repeated SSH failures")}</span>
                <button
                  type="button"
                  role="switch"
                  aria-label={tr("SSH 连续失败自动封禁", "Block repeated SSH failures")}
                  aria-checked={data?.mode === "enforce"}
                  disabled={busy || data?.read_only}
                  onClick={() => toggle(data?.mode !== "enforce")}
                >
                  <i />
                </button>
              </label>
            )}
          </article>
        ))}
      </div>
      {!items.length && (
        <Empty title={tr("没有匹配计策", "No matching strategies")} detail={tr("调整搜索或范围。", "Change search or scope.")} />
      )}
      <p className="chart-note">
        {recordText(data?.retention)}{tr("。执行成功与复测确认有效分别记录。", ". Execution success and verified effectiveness are separate.")}
      </p>
      <Modal
        open={!!capability}
        onOpenChange={(v) => {
          if (!v) setSelected(undefined);
        }}
        title={capability ? tr("{0} · 能力详情", "{0} · Capability", recordText(capability.name)) : tr("能力详情", "Capability details")}
        description={tr("作用范围、授权前提与最近保留回执。", "Scope, authorisation and recent receipts.")}
        drawer
      >
        {capability && (
          <div className="drawer-body form-stack">
            <Pill level={capability.available ? "success" : "info"}>
              {modeNames[capability.mode]}
            </Pill>
            <h3>{recordText(capability.purpose)}</h3>
            <Panel title={tr("作用范围", "Scope")}>
              <p className="panel-body">{recordText(capability.scope)}</p>
            </Panel>
            <Panel title={tr("恢复边界", "Recovery limits")}>
              <p className="panel-body">{recordText(capability.recovery)}</p>
            </Panel>
            <Panel title={tr("授权与前提", "Prerequisites")}>
              <ul>
                {capability.prerequisites.map((p) => (
                  <li key={p}>{recordText(p)}</li>
                ))}
              </ul>
            </Panel>
            <Panel title={tr("保留证据", "Retained evidence")}>
              <p className="panel-body">{recordText(capability.evidence)}</p>
            </Panel>
            {capability.last_receipt ? (
              <Panel title={tr("最近操作回执", "Latest receipts")}>
                <div className="panel-body form-stack">
                  <strong>
                    {actionNames[capability.last_receipt.kind]} ·{" "}
                    {capability.last_receipt.status}
                  </strong>
                  <p>{recordText(capability.last_receipt.detail)}</p>
                  <small>{time(capability.last_receipt.time)}</small>
                  <code>{capability.last_receipt.id}</code>
                </div>
              </Panel>
            ) : (
              <p className="help">{tr("暂无保留的操作回执。", "No retained receipts.")}</p>
            )}
            <button className="btn subtle" onClick={() => go("actions")}>
              {tr("全部处置记录", "All actions")}
            </button>
          </div>
        )}
      </Modal>
      <Modal
        open={!!preview}
        onOpenChange={(v) => {
          if (!v) setPreview(undefined);
        }}
        title={tr("确认自动封禁配置", "Confirm blocking settings")}
        description={tr("此开关仅控制已有 SSH 连续认证失败的自动封禁。", "This setting covers repeated SSH login failures only.")}
      >
        <div className="dialog-body form-stack">
          <ShieldCheckIcon size={28} />
          <p>
            {automatic
              ? tr("启用 SSH 连续认证失败自动封禁。来源仍须通过管理保护与阈值检查。", "Enable SSH blocking after management exemptions and thresholds are checked.")
              : tr("关闭自动封禁；人工确认的限制继续独立生效。", "Disable automatic blocking. Manual restrictions remain active.")}
          </p>
          <p>
            {tr("配置版本 ", "Configuration version ")}{preview?.revision}{tr(" · 将撤销", " · Will revoke ")}{" "}
            {preview?.withdrawn_sources.length || 0}{tr(" 个自动来源限制。", " automatic source restrictions.")}
          </p>
          <ErrorBox message={problem} />
          <button
            className="btn primary"
            disabled={busy}
            onClick={async () => {
              if (!preview) return;
              setBusy(true);
              try {
                await api("/api/config", {
                  method: "PUT",
                  headers: { "If-Match": String(preview.revision) },
                  body: JSON.stringify(preview.config),
                });
                setPreview(undefined);
                refresh();
              } catch (e) {
                setProblem((e as Error).message);
              } finally {
                setBusy(false);
              }
            }}
          >
            {tr("确认保存", "Confirm save")}
          </button>
        </div>
      </Modal>
    </>
  );
}

export function StrategyContext({
  api,
  revision,
  kind,
}: {
  api: Props["api"];
  revision: number;
  kind: string;
}) {
  const { data } = useCatalog(api, revision);
  const s = data?.items.find((s) => s.action_kinds.includes(kind));
  return s ? (
    <div className="strategy-context">
      <strong>
        {recordText(s.name)} · {recordText(s.purpose)}
      </strong>
      <small>{recordText(s.recovery)}</small>
    </div>
  ) : null;
}
