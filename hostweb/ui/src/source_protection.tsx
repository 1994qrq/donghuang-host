import { useEffect, useRef, useState } from "react";
import type { API } from "./api";
import { useResource } from "./api";
import { Countdown, ErrorBox, Pager, Pill, time } from "./components";
import type { ActionRequest, Page, SourceProtection } from "./types";
import "./source_protection.css";

type Choose = (request: Partial<ActionRequest>) => void;

// SSE carries writes, but a kernel timeout can expire without a new event.
// Refresh at the nearest expiry, on focus, and periodically for quiet servers.
export function useProtectionRefresh(items: (SourceProtection | undefined)[], refresh: () => void) {
  const callback = useRef(refresh);
  callback.current = refresh;
  const now = Date.now();
  const expiry = Math.min(...items.flatMap((p) => p?.rules.filter((r) => !r.permanent).map((r) => Date.parse(r.expires)).filter((t) => t > now) || []));
  useEffect(() => {
    const run = () => callback.current();
    const interval = setInterval(run, 30000);
    const timer = Number.isFinite(expiry) ? setTimeout(run, Math.max(100, expiry - Date.now() + 100)) : undefined;
    window.addEventListener("focus", run);
    return () => { clearInterval(interval); clearTimeout(timer); window.removeEventListener("focus", run); };
  }, [expiry]);
}

export function SourceProtectionCard({ value, stale = false, refreshing = false, choose, retry }: {
  value: SourceProtection; stale?: boolean; refreshing?: boolean; choose?: Choose; retry?: () => void;
}) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => { const timer = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(timer); }, []);
  const expired = value.rules.some((r) => !r.permanent && Date.parse(r.expires) <= now);
  const unknown = stale || expired || value.state === "unknown";
  const available = !!choose && !unknown;
  const actions: [Partial<ActionRequest> | undefined, string][] = [
    [value.block, "封禁此来源…"],
    [value.settle, `关联处理已覆盖记录（${value.covered_count} 条）…`],
    [value.release, "解除当前全部来源限制…"],
    [value.make_permanent, "改为永久封禁…"],
    [value.allowlist, "加入来源白名单…"],
  ];
  return (
    <section className="source-protection" aria-label={`当前来源防护 ${value.source}`} aria-busy={refreshing}>
      <header>
        <strong className="mono">{value.source}</strong>
        <Pill level={unknown ? "medium" : "info"}>
          {unknown ? "当前状态待核验" : value.state === "active" ? "来源限制生效中" : "无来源限制"}
        </Pill>
      </header>
      <p role="status">{stale ? "当前状态未核验；保留上次信息，重新核验后才能操作。" : expired ? "记录中的限制已到期，正在核对最新状态。" : value.detail}</p>
      {value.rules.length > 0 && <ul className="source-rules">{value.rules.map((rule) => (
        <li key={rule.id}>
          <div><strong>{rule.origin === "manual" ? "人工封禁" : rule.origin === "autonomous" ? "AI 自主封禁" : "自动封禁"}</strong><span>{rule.permanent ? "永久 · 直到管理员解除" : <>到期 {time(rule.expires)} · <Countdown expires={rule.expires} now={now} /></>}</span></div>
          {rule.receipt && <details><summary>查看当前规则回执</summary><p>{rule.receipt.reason}</p><p>{rule.receipt.detail}</p><small>{time(rule.receipt.time)} · {rule.receipt.id}</small></details>}
        </li>
      ))}</ul>}
      {value.rules.length > 0 && <p>如果此地址属于你使用的 CDN 或共享出口，封禁可能影响正常访客。请核对后使用下方按钮解除限制或加入来源白名单；临时限制按显示时间到期。</p>}
      {value.effect ? <p className="muted">该来源历史累计记录拦下 {value.effect.packets.toLocaleString()} 个数据包 · 计数更新 {time(value.effect.updated)}。历史计数不表示当前仍在封禁，也不等于每个数据包都是攻击。</p> : value.rules.length > 0 && <p className="muted">尚无可用的内核拦截计数。</p>}
      <small className="muted">{stale || expired ? "上次读取" : "状态读取"}：{time(value.checked_at)} · 仅指东皇钟管理的来源限制</small>
      {available && <div className="action-buttons">{actions.map(([request, label]) => request && <button type="button" className="btn subtle" key={label} onClick={() => choose!(request)}>{label}</button>)}</div>}
      {unknown && retry && <button className="btn subtle" type="button" disabled={refreshing} onClick={retry}>重新核验当前状态</button>}
    </section>
  );
}

export function SourceProtectionList({ api, revision, choose, compact = false }: {
  api: API; revision: number; choose: Choose; compact?: boolean;
}) {
  const [page, setPage] = useState(1);
  const limit = compact ? 4 : 10;
  const { data, error, loading, retry } = useResource<Page<SourceProtection> & {state: string}>(api, `/api/v1/source-protection?page=${page}&limit=${limit}`, revision, 2000);
  useProtectionRefresh(data?.items || [], retry);
  useEffect(() => { if (data && page > 1 && (page - 1) * limit >= data.total) setPage(Math.max(1, Math.ceil(data.total / limit))); }, [data, page, limit]);
  return <div className="source-protection-list">
    <ErrorBox message={error} />
    {!data && <p>{loading ? "正在核验来源限制…" : "尚未取得来源限制状态。"}</p>}
    {data?.items.map((value) => <SourceProtectionCard key={value.source} value={value} stale={!!error} refreshing={loading} choose={choose} retry={retry} />)}
    {data && data.items.length === 0 && <p className="quiet" role="status">{error || data.state === "unknown" ? "当前来源限制未核验，请重新读取。" : "当前没有生效的东皇钟来源限制。历史事件仍可查看。"}</p>}
    {data && !compact && <Pager page={page} total={data.total} limit={limit} onPage={setPage} />}
    {(error || data?.state === "unknown") && <button className="btn subtle" type="button" onClick={retry}>重新核验当前状态</button>}
  </div>;
}
