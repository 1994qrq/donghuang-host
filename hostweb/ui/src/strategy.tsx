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
const modeNames: Record<string, string> = {
  unavailable: "规划中",
  manual: "人工确认",
  observation: "持续观察",
  ssh_auto_and_manual: "SSH 自动 + 人工确认",
  auto_and_manual: "自动拦截 + 人工确认",
  ai_emergency_and_manual: "AI 紧急 + 人工确认",
};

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
        `${s.name}${s.purpose}`.includes(q),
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
        throw Error("配置已经变化，请重新预览。");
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
        title="三十六计"
        subtitle="能用来应对攻击的办法。每一计都写明管什么、怎么撤回。"
      />
      <ErrorBox message={error || problem} />
      <div className="arsenal-banner">
        <div className="arsenal-seal">
          <ScrollIcon size={30} />
        </div>
        <div>
          <h2>察其势，行其策</h2>
          <p>
            {available.length} 项主机能力已接入 ·{" "}
            {data ? 36 - available.length : "—"} 项按执行器逐步实现
          </p>
        </div>
        <button className="btn primary" onClick={() => go("chain")}>
          查看攻防关系图 <ArrowRightIcon />
        </button>
      </div>
      <div className="toolbar arsenal-filters">
        <div className="tabs" aria-label="计策范围">
          {[
            ["available", "已接入"],
            ["all", "全部 36 计"],
            ["planned", "规划中"],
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
          aria-label="搜索计策"
          placeholder="搜索计策或用途…"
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
            <h2>{s.name}</h2>
            <p className="arsenal-purpose">{s.purpose}</p>
            <small>{s.scope}</small>
            {s.available ? (
              <>
                <div className="arsenal-stats">
                  <div>
                    <strong>{s.runs}</strong>
                    <small>保留使用记录</small>
                  </div>
                  <div>
                    <strong>{s.applied}</strong>
                    <small>执行成功</small>
                  </div>
                  <div>
                    <strong>{s.active}</strong>
                    <small>当前生效</small>
                  </div>
                </div>
                <p className="help">
                  最近使用 {time(s.last_used)}
                  {s.failed > 0 ? ` · ${s.failed} 条失败/待核对` : ""}
                </p>
              </>
            ) : (
              <p className="arsenal-planned">
                <LockKeyIcon />
                执行器尚未接入
              </p>
            )}
            <div className="arsenal-card-actions">
              <button className="btn subtle" onClick={() => setSelected(s.id)}>
                范围与记录
              </button>
              {s.action_kinds.length > 0 && (
                <button
                  className="btn primary"
                  disabled={data?.read_only}
                  onClick={() => act({ kind: s.action_kinds[0] })}
                >
                  预览处置 <ArrowRightIcon />
                </button>
              )}
            </div>
            {s.id === 22 && (
              <label className="strategy-switch">
                <span>SSH 连续失败自动封禁</span>
                <button
                  type="button"
                  role="switch"
                  aria-label="SSH 连续失败自动封禁"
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
        <Empty title="没有匹配计策" detail="调整搜索或范围。" />
      )}
      <p className="chart-note">
        {data?.retention}。执行成功与复测确认有效分别记录。
      </p>
      <Modal
        open={!!capability}
        onOpenChange={(v) => {
          if (!v) setSelected(undefined);
        }}
        title={capability ? `${capability.name} · 能力详情` : "能力详情"}
        description="作用范围、授权前提与最近保留回执。"
        drawer
      >
        {capability && (
          <div className="drawer-body form-stack">
            <Pill level={capability.available ? "success" : "info"}>
              {modeNames[capability.mode]}
            </Pill>
            <h3>{capability.purpose}</h3>
            <Panel title="作用范围">
              <p className="panel-body">{capability.scope}</p>
            </Panel>
            <Panel title="恢复边界">
              <p className="panel-body">{capability.recovery}</p>
            </Panel>
            <Panel title="授权与前提">
              <ul>
                {capability.prerequisites.map((p) => (
                  <li key={p}>{p}</li>
                ))}
              </ul>
            </Panel>
            <Panel title="保留证据">
              <p className="panel-body">{capability.evidence}</p>
            </Panel>
            {capability.last_receipt ? (
              <Panel title="最近操作回执">
                <div className="panel-body form-stack">
                  <strong>
                    {actionNames[capability.last_receipt.kind]} ·{" "}
                    {capability.last_receipt.status}
                  </strong>
                  <p>{capability.last_receipt.detail}</p>
                  <small>{time(capability.last_receipt.time)}</small>
                  <code>{capability.last_receipt.id}</code>
                </div>
              </Panel>
            ) : (
              <p className="help">暂无保留的操作回执。</p>
            )}
            <button className="btn subtle" onClick={() => go("actions")}>
              全部处置记录
            </button>
          </div>
        )}
      </Modal>
      <Modal
        open={!!preview}
        onOpenChange={(v) => {
          if (!v) setPreview(undefined);
        }}
        title="确认自动封禁配置"
        description="此开关仅控制已有 SSH 连续认证失败的自动封禁。"
      >
        <div className="dialog-body form-stack">
          <ShieldCheckIcon size={28} />
          <p>
            {automatic
              ? "启用 SSH 连续认证失败自动封禁。来源仍须通过管理保护与阈值检查。"
              : "关闭自动封禁；人工确认的限制继续独立生效。"}
          </p>
          <p>
            配置版本 {preview?.revision} · 将撤销{" "}
            {preview?.withdrawn_sources.length || 0} 个自动来源限制。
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
            确认保存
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
        {s.name} · {s.purpose}
      </strong>
      <small>{s.recovery}</small>
    </div>
  ) : null;
}
