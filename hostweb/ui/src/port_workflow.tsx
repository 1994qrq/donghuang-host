import { useState } from "react";
import { useResource } from "./api";
import type { API } from "./api";
import type { Props } from "./incidents";
import type {
  ActionRequest,
  Detail,
  Page,
  PortRestriction,
  Preview,
} from "./types";
import { Countdown, Empty, ErrorBox, Pill, sourceName, time } from "./components";
import { listenerName } from "./incident_facts";

type Listener = {
  id: string;
  observed_type: string;
  protocol: string;
  port: number;
  address: string;
  namespace: string;
  bind_scope: string;
};
export function PortInputs({
  api,
  form,
  update,
}: {
  api: API;
  form: ActionRequest;
  update: (v: Partial<ActionRequest>) => void;
}) {
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(1);
  const [allow, setAllow] = useState((form.allowed_sources || []).join("\n"));
  const { data, error } = useResource<Page<Listener>>(
    api,
    `/api/v1/assets?limit=100&page=${page}&q=${encodeURIComponent(query)}`,
    0,
  );
  const items = (data?.items || []).filter(
    (a) =>
      a.namespace === "host" &&
      a.bind_scope !== "loopback" &&
      ["tcp", "udp"].includes(a.protocol),
  );
  return (
    <>
      <label>
        查找监听服务
        <input
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setPage(1);
          }}
          placeholder="服务名称或端口"
        />
      </label>
      <label>
        目标监听资产
        <select
          required
          value={form.asset_id || ""}
          onChange={(e) =>
            update({
              asset_id: e.target.value,
              port: undefined,
              protocol: undefined,
            })
          }
        >
          <option value="">请选择服务</option>
          {form.asset_id && !items.some((a) => a.id === form.asset_id) && (
            <option value={form.asset_id}>
              已选告警关联资产（预览时重新核验）
            </option>
          )}
          {items.map((a) => (
            <option key={a.id} value={a.id}>
              {a.observed_type} · {a.protocol.toUpperCase()} {a.address}:
              {a.port}
            </option>
          ))}
        </select>
      </label>
      {(data?.total || 0) > 100 && (
        <div className="action-buttons">
          <button
            type="button"
            className="btn subtle"
            disabled={page <= 1}
            onClick={() => setPage(page - 1)}
          >
            上一页
          </button>
          <span>第 {page} 页</span>
          <button
            type="button"
            className="btn subtle"
            disabled={page * 100 >= (data?.total || 0)}
            onClick={() => setPage(page + 1)}
          >
            下一页
          </button>
        </div>
      )}
      <label>
        {form.kind === "limit_rate"
          ? "豁免来源（不受限速，IP / CIDR，一行一项）"
          : "额外允许来源（IP / CIDR，一行一项）"}
        <textarea
          className="mono"
          value={allow}
          rows={3}
          onChange={(e) => {
            setAllow(e.target.value);
            update({
              allowed_sources: e.target.value.split(/[\s,]+/).filter(Boolean),
            });
          }}
          placeholder={
            form.kind === "limit_rate"
              ? "留空则只有管理来源与回环连接不受限速"
              : "留空则只保留管理来源与回环连接"
          }
        />
      </label>
      <ErrorBox message={error} />
    </>
  );
}
export function PortImpact({ preview: p }: { preview: Preview }) {
  return (
    <>
      <p>
        <strong>目标：</strong>
        {p.protocol?.toUpperCase()} / {p.port}
      </p>
      <p>
        <strong>优先放行：</strong>本机回环，以及管理白名单中的来源：
        {p.protected_sources?.join("、") || "无额外管理地址"}。即使从公网连接，命中管理白名单也不会被这条策略拦截。
      </p>
      <p>范围仅限进入宿主机这个协议和端口的流量；其他端口、Docker 转发和云安全组不在这条规则内。</p>
      {p.rate_per_second ? (
        <p>
          <strong>限速：</strong>每个来源新连接 {p.rate_per_second} 次/秒
        </p>
      ) : null}
      <p>
        <strong>{p.rate_per_second ? "豁免来源：" : "额外允许："}</strong>
        {p.allowed_sources?.join("、") || "无"}
      </p>
      <p>
        <strong>{p.permanent ? "有效期：" : "自动恢复："}</strong>
        {p.kind === "release_port" ? "立即解除当前策略" : p.permanent ? "直到管理员手动解除，不自动到期" : `${p.ttl_seconds} 秒后`}
      </p>
      <h4>最近访问与当前连接</h4>
      {p.recent_clients?.length ? (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>来源</th>
                <th>访问 / 连接</th>
                <th>预计影响</th>
              </tr>
            </thead>
            <tbody>
              {p.recent_clients.map((c) => (
                <tr key={c.source}>
                  <td className="mono">{c.source}</td>
                  <td>
                    {c.requests || 0} / {c.connections || 0}
                  </td>
                  <td>
                    <Pill level={c.allowed ? "success" : "high"}>
                      {c.protected
                        ? "管理保护"
                        : c.allowed
                          ? "允许"
                          : "将被限制"}
                    </Pill>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="muted">
          当前没有可展示的来源记录；仍可能影响未观测到的客户端。
        </p>
      )}
    </>
  );
}
export function RestrictionRows({
  items,
  act,
  now,
}: {
  items: PortRestriction[];
  act: Props["act"];
  now: number;
}) {
  return items.length ? (
    <div className="block-list">
      {items.map((p) => (
        <div className="block-row" key={p.id}>
          <div>
            <strong>
              {p.protocol.toUpperCase()} / {p.port}
              <Pill level={p.mode === "rate_limit" ? "medium" : "info"}>
                {p.mode === "rate_limit"
                  ? `限速 ${p.rate_per_second} 次/秒`
                  : "仅允许指定来源"}
              </Pill>
            </strong>
            <small>
              {p.mode === "rate_limit" ? "豁免" : "额外允许"}：
              {p.allowed_sources.join("、") || "无"}
            </small>
            <small>本机回环和管理白名单优先放行；白名单电脑从公网也能连接。</small>
            <details>
              <summary>{p.mode === "rate_limit" ? "哪些来源免于限速？" : "哪些来源可以连接？"}</summary>
              <p>管理白名单：{p.management_sources ? p.management_sources.join("、") || "未配置" : "此快照未记录"}。按服务器实际看到的来源地址匹配。<a className="link-btn" href="#allowlist">管理 IP 白名单 →</a></p>
              <p>这条策略只管宿主机 {p.protocol.toUpperCase()} / {p.port}，不改变其他端口、SSH 隧道内的本机连接、Docker 转发或云安全组。规则已登记不等于已从外网复测。</p>
            </details>
          </div>
          {p.permanent ? <span className="mono">直到手动解除</span> : <Countdown expires={p.expires} now={now} />}
          <button
            className="btn subtle"
            onClick={() =>
              act({
                kind: "release_port",
                restriction_id: p.id,
                asset_id: p.asset_id,
              })
            }
          >
            解除策略
          </button>
        </div>
      ))}
    </div>
  ) : (
    <Empty
      title="没有生效中的端口策略"
      detail="选择服务、核对访问影响后，可限制允许访问的来源并选择有效期，或临时限制每个来源的新连接速率。"
    />
  );
}
export function CorrelationEvidence({
  data,
  act,
}: {
  data: Detail;
  act: Props["act"];
}) {
  const c = data.correlation;
  if (!c?.assets?.length && !c?.at_event?.length) {
    if (!c || data.alert.asset_ids?.length || !["web_probe", "web_login_failure", "web_error_burst"].includes(data.alert.kind)) return null;
    return <section className="evidence-summary"><h3>监听端口待确认</h3><p>这条访问日志没有唯一匹配的监听资产。要关联具体漏洞，可在设置中核对日志与监听资产的映射。</p></section>;
  }
  const exempt = data.alert.action === "protected" || data.source_protection?.protected === true;
  const status: Record<string, string> = {
    affected: "受影响",
    suspected: "疑似受影响",
    unknown: "待核验",
  };
  return (
    <section className="evidence-summary">
      <h3>来源 → 服务 → 版本风险</h3>
      <p className="mono">
        {sourceName(data.alert.source)}
      </p>
      {c.assets.map((a) => (
        <div className="receipt" key={a.id}>
          <strong>
            {listenerName(a.listener_identity,a.type)} · {a.protocol?.toUpperCase()} / {a.port}
          </strong>
          <p className="mono">{a.address}</p>
          {a.current === false && (
            <small>事件时资产 · 当前已不在监听清单</small>
          )}
          {!exempt && a.current !== false &&
            a.bind_scope !== "loopback" &&
            ["tcp", "udp"].includes(a.protocol) && (
              <button
                className="btn primary"
                onClick={() =>
                  act({
                    kind: "restrict_port",
                    asset_id: a.id,
                    alert_id: data.alert.id,
                  })
                }
              >
                预览端口来源限制
              </button>
            )}
          {!exempt && a.current !== false &&
            a.bind_scope !== "loopback" &&
            ["tcp", "udp"].includes(a.protocol) &&
            ["web_probe", "port_scan", "web_error_burst", "web_login_failure"].includes(
              data.alert.kind,
            ) && (
              <button
                className="btn subtle"
                onClick={() =>
                  act({
                    kind: "limit_rate",
                    asset_id: a.id,
                    alert_id: data.alert.id,
                  })
                }
              >
                预览按来源限速
              </button>
            )}
        </div>
      ))}
      {c.at_event?.length > 0 && (
        <>
          <h4>告警发生时的漏洞证据</h4>
          {c.at_event.map((f) => (
            <div key={f.finding_id} className="receipt">
              <strong>
                {f.vulnerability} · {f.component}
              </strong>
              <p>
                {status[f.status] || f.status} · {f.installed_version}
              </p>
              <small>
                {f.reason} · 判断于 {time(f.assessed_at)}
              </small>
            </div>
          ))}
        </>
      )}
      {c.recommendation && <p>{c.recommendation}</p>}
      <small>{c.basis}</small>
    </section>
  );
}
