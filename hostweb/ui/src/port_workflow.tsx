import { tr } from "./language";
import { recordText } from "./record-text";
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
        {tr("查找监听服务", "Find listening service")}
        <input
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setPage(1);
          }}
          placeholder={tr("服务名称或端口", "Service or port")}
        />
      </label>
      <label>
        {tr("目标监听资产", "Target listener")}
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
          <option value="">{tr("请选择服务", "Select a service")}</option>
          {form.asset_id && !items.some((a) => a.id === form.asset_id) && (
            <option value={form.asset_id}>
              {tr("已选告警关联资产（预览时重新核验）", "Asset linked to alert (rechecked at preview)")}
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
            {tr("上一页", "Previous")}
          </button>
          <span>{tr("第 ", "Page ")}{page}{tr(" 页", " ")}</span>
          <button
            type="button"
            className="btn subtle"
            disabled={page * 100 >= (data?.total || 0)}
            onClick={() => setPage(page + 1)}
          >
            {tr("下一页", "Next")}
          </button>
        </div>
      )}
      <label>
        {form.kind === "limit_rate"
          ? tr("豁免来源（不受限速，IP / CIDR，一行一项）", "Exempt from rate limit (IP / CIDR per line)")
          : tr("额外允许来源（IP / CIDR，一行一项）", "Additional allowed sources (IP / CIDR per line)")}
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
              ? tr("留空则只有管理来源与回环连接不受限速", "Leave blank to exempt only management and loopback sources")
              : tr("留空则只保留管理来源与回环连接", "Leave blank to allow only management and loopback sources")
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
        <strong>{tr("目标：", "Target: ")}</strong>
        {p.protocol?.toUpperCase()} / {p.port}
      </p>
      <p>
        <strong>{tr("优先放行：", "Always allowed: ")}</strong>{tr("本机回环，以及管理白名单中的来源：", "Loopback and management allowlist: ")}
        {p.protected_sources?.join(tr("、", ", ")) || tr("无额外管理地址", "No additional management addresses")}{tr("。即使从公网连接，命中管理白名单也不会被这条策略拦截。", ". Allowlisted management sources are exempt even over the Internet.")}
      </p>
      <p>{tr("范围仅限进入宿主机这个协议和端口的流量；其他端口、Docker 转发和云安全组不在这条规则内。", "Only incoming host traffic for this protocol and port. Other ports, Docker forwarding and cloud security groups are unchanged.")}</p>
      {p.rate_per_second ? (
        <p>
          <strong>{tr("限速：", "Rate limit: ")}</strong>{tr("每个来源新连接 ", "New connections per source: ")}{p.rate_per_second}{tr(" 次/秒", "/s")}
        </p>
      ) : null}
      <p>
        <strong>{p.rate_per_second ? tr("豁免来源：", "Exempt: ") : tr("额外允许：", "Also allowed: ")}</strong>
        {p.allowed_sources?.join(tr("、", ", ")) || tr("无", "None")}
      </p>
      <p>
        <strong>{p.permanent ? tr("有效期：", "Duration: ") : tr("自动恢复：", "Automatic recovery: ")}</strong>
        {p.kind === "release_port" ? tr("立即解除当前策略", "Remove policy now") : p.permanent ? tr("直到管理员手动解除，不自动到期", "Until removed by an administrator") : tr("{0} 秒后", "After {0}s", p.ttl_seconds)}
      </p>
      <h4>{tr("最近访问与当前连接", "Recent access and current connections")}</h4>
      {p.recent_clients?.length ? (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{tr("来源", "Source")}</th>
                <th>{tr("访问 / 连接", "Access / connections")}</th>
                <th>{tr("预计影响", "Expected impact")}</th>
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
                        ? tr("管理保护", "Management exemption")
                        : c.allowed
                          ? tr("允许", "Allowed")
                          : tr("将被限制", "Will be restricted")}
                    </Pill>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="muted">
          {tr("当前没有可展示的来源记录；仍可能影响未观测到的客户端。", "No sources to display. Unobserved clients may still be affected.")}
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
                  ? tr("限速 {0} 次/秒", "Limit {0}/s", p.rate_per_second)
                  : tr("仅允许指定来源", "Specified sources only")}
              </Pill>
            </strong>
            <small>
              {p.mode === "rate_limit" ? tr("豁免", "Exempt") : tr("额外允许", "Also allowed")}{tr("：", ": ")}
              {p.allowed_sources.join(tr("、", ", ")) || tr("无", "None")}
            </small>
            <small>{tr("本机回环和管理白名单优先放行；白名单电脑从公网也能连接。", "Loopback and management addresses have priority, including over the Internet.")}</small>
            <details>
              <summary>{p.mode === "rate_limit" ? tr("哪些来源免于限速？", "Which sources are exempt?") : tr("哪些来源可以连接？", "Which sources can connect?")}</summary>
              <p>{tr("管理白名单：", "Management allowlist: ")}{p.management_sources ? p.management_sources.join(tr("、", ", ")) || tr("未配置", "Not configured") : tr("此快照未记录", "Absent from snapshot")}{tr("。按服务器实际看到的来源地址匹配。", ". Matches the source address seen by the server.")}<a className="link-btn" href="#allowlist">{tr("管理 IP 白名单 →", "Manage IP allowlist →")}</a></p>
              <p>{tr("这条策略只管宿主机 ", "This policy covers only host ")}{p.protocol.toUpperCase()} / {p.port}{tr("，不改变其他端口、SSH 隧道内的本机连接、Docker 转发或云安全组。规则已登记不等于已从外网复测。", ". Other ports, local SSH tunnel traffic, Docker forwarding and cloud security groups are unchanged. Registration does not confirm external enforcement.")}</p>
            </details>
          </div>
          {p.permanent ? <span className="mono">{tr("直到手动解除", "Until manually removed")}</span> : <Countdown expires={p.expires} now={now} />}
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
            {tr("解除策略", "Remove policy")}
          </button>
        </div>
      ))}
    </div>
  ) : (
    <Empty
      title={tr("没有生效中的端口策略", "No active port policies")}
      detail={tr("选择服务、核对访问影响后，可限制允许访问的来源并选择有效期，或临时限制每个来源的新连接速率。", "Select a service and review impact, then choose allowed sources and duration or temporarily limit new connections per source.")}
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
    return <section className="evidence-summary"><h3>{tr("监听端口待确认", "Listener uncertain")}</h3><p>{tr("这条访问日志没有唯一匹配的监听资产。要关联具体漏洞，可在设置中核对日志与监听资产的映射。", "Access log does not map to a unique listener. Check listener mappings in settings to link specific vulnerabilities.")}</p></section>;
  }
  const exempt = data.alert.action === "protected" || data.source_protection?.protected === true;
  const status: Record<string, string> = {
    affected: tr("受影响", "Affected"),
    suspected: tr("疑似受影响", "Possibly affected"),
    unknown: tr("待核验", "Pending verification"),
  };
  return (
    <section className="evidence-summary">
      <h3>{tr("来源 → 服务 → 版本风险", "Source → Service → Version risk")}</h3>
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
            <small>{tr("事件时资产 · 当前已不在监听清单", "Historical asset · No longer listening")}</small>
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
                {tr("预览端口来源限制", "Preview port access")}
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
                {tr("预览按来源限速", "Preview per-source rate limit")}
              </button>
            )}
        </div>
      ))}
      {c.at_event?.length > 0 && (
        <>
          <h4>{tr("告警发生时的漏洞证据", "Vulnerability evidence at alert time")}</h4>
          {c.at_event.map((f) => (
            <div key={f.finding_id} className="receipt">
              <strong>
                {f.vulnerability} · {f.component}
              </strong>
              <p>
                {status[f.status] || f.status} · {f.installed_version}
              </p>
              <small>
                {recordText(f.reason)}{tr(" · 判断于 ", " · Assessed ")}{time(f.assessed_at)}
              </small>
            </div>
          ))}
        </>
      )}
      {c.recommendation && <p>{recordText(c.recommendation)}</p>}
      <small>{recordText(c.basis)}</small>
    </section>
  );
}
