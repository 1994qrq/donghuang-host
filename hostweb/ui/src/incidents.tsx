import { tr, labelsForUI } from "./language";
import { recordText } from "./record-text";
import { useEffect, useState } from "react";
import {
  ArrowRightIcon,
  ArrowClockwiseIcon,
  WarningCircleIcon,
  PlusIcon,
  MagnifyingGlassIcon,
  FileTextIcon,
} from "@phosphor-icons/react";
import type { API } from "./api";
import { APIError, useResource } from "./api";
import { SourceProtectionCard, SourceProtectionList, useProtectionRefresh } from "./source_protection";
import { StrategyContext, useCatalog } from "./strategy";
import {
  Empty,
  ErrorBox,
  Modal,
  PageTitle,
  Pager,
  Panel,
  Pill,
  actionNames,
  kindNames,
  reviewNames,
  sourceName,
  time,
} from "./components";
import type {
  Action,
  ActionRequest,
  Alert,
  Block,
  Detail,
  Event,
  Page,
  Preview,
  PortRestriction,
  Summary,
  SourceProtection,
} from "./types";
import {
  PortInputs,
  PortImpact,
  RestrictionRows,
  CorrelationEvidence,
} from "./port_workflow";
import {
  BulkReviewDialog,
  SuppressDialog,
  SuppressionList,
  canSuppress,
} from "./triage";
import { AnalyzeButton } from "./chat";
import { IncidentFacts, ShellVisitors } from "./incident_facts";
import { placesOf } from "./changed-places";
import { Remedies, StoppedServices } from "./guard";
export type Props = {
  api: API;
  revision: number;
  refresh: () => void;
  openAlert: (id: string) => void;
  act: (r: Partial<ActionRequest>) => void;
  now: number;
};
export function AlertsPage({ api, revision, openAlert, refresh }: Props) {
  const [tab, setTab] = useState("alerts");
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [page, setPage] = useState(1);
  const [watermark, setWatermark] = useState(0);
  const [picked, setPicked] = useState<string[]>([]);
  const [bulk, setBulk] = useState("");
  useEffect(() => {
    if (q === query) return;
    const t = setTimeout(() => {
      setQuery(q);
      setPage(1);
      setWatermark(0);
    }, 250);
    return () => clearTimeout(t);
  }, [q, query]);
  const path = `/api/v1/${tab}?page=${page}&limit=25&q=${encodeURIComponent(query)}&severity=${severity}&status=${status}${tab === "events" && page > 1 && watermark ? `&watermark=${watermark}` : ""}`;
  const { data, error, loading } = useResource<Page<Alert | Event>>(
    api,
    path,
    page === 1 ? revision : 0,
  );
  useEffect(() => {
    if (data && page === 1) setWatermark(data.watermark);
  }, [data, page]);
  useEffect(() => setPicked([]), [path]);
  const pageIDs = tab === "alerts" ? (data?.items || []).map((r) => r.id) : [];
  const allPicked =
    pageIDs.length > 0 && pageIDs.every((id) => picked.includes(id));
  const toggle = (id: string) =>
    setPicked(
      picked.includes(id) ? picked.filter((v) => v !== id) : [...picked, id],
    );
  return (
    <>
      <PageTitle
        title={tr("原始告警", "Raw alerts")}
        subtitle={tr("按来源、等级和状态筛选；同站点、同来源的连续接口错误合并展示，原始事件仍保留。", "Filter by source, severity and status. Repeated API errors from the same source and site are grouped. Original events remain available.")}
      >
        <button
          className="btn subtle"
          onClick={() => {
            setPage(1);
            setWatermark(0);
            refresh();
          }}
        >
          <ArrowClockwiseIcon />
          {tr("刷新当前记录", "Refresh records")}
        </button>
      </PageTitle>
      <Panel>
        <div className="toolbar">
          <div className="tabs">
            {[
              ["alerts", tr("告警", "Alert")],
              ["sources", tr("按来源", "By source")],
              ["events", tr("原始事件", "Raw events")],
              ["suppressions", tr("忽略规则", "Suppression rules")],
            ].map(([id, label]) => (
              <button
                key={id}
                className={tab === id ? "selected" : ""}
                onClick={() => {
                  setTab(id);
                  setPage(1);
                  setWatermark(0);
                }}
              >
                {label}
              </button>
            ))}
          </div>
          <form className="search" onSubmit={(e) => e.preventDefault()}>
            <MagnifyingGlassIcon />
            <input
              aria-label={tr("搜索来源、事件或端口", "Search source, event or port")}
              placeholder={tr("搜索来源、事件或端口", "Search source, event or port")}
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </form>
          {tab === "alerts" && (
            <>
              <select
                aria-label={tr("风险等级", "Severity")}
                value={severity}
                onChange={(e) => {
                  setSeverity(e.target.value);
                  setPage(1);
                }}
              >
                <option value="">{tr("全部等级", "All levels")}</option>
                <option value="critical">{tr("严重", "Critical")}</option>
                <option value="high">{tr("高风险", "High")}</option>
                <option value="medium">{tr("中风险", "Medium")}</option>
                <option value="low">{tr("低风险", "Low")}</option>
                <option value="info">{tr("信息", "Info")}</option>
              </select>
              <select
                aria-label={tr("处理状态", "Review status")}
                value={status}
                onChange={(e) => {
                  setStatus(e.target.value);
                  setPage(1);
                }}
              >
                <option value="">{tr("全部状态", "All states")}</option>
                <option value="open">{tr("待处理", "Inbox")}</option>
                <option value="resolved">{tr("已处理", "Resolved")}</option>
                <option value="false_positive">{tr("误报", "False positive")}</option>
                <option value="suppressed">{tr("已忽略", "Suppressed")}</option>
              </select>
            </>
          )}
        </div>
        {tab !== "suppressions" && <ErrorBox message={error} />}
        {tab === "alerts" && picked.length > 0 && (
          <div className="bulk-bar" role="region" aria-label={tr("批量处理", "Bulk actions")}>
            <strong>{tr("已选择 ", "Selected ")}{tr("{0} 条告警", "{0} alerts", picked.length)}</strong>
            <div>
              <button className="btn subtle" onClick={() => setBulk("resolve")}>
                {tr("标记已处理", "Mark resolved")}
              </button>
              <button
                className="btn subtle"
                onClick={() => setBulk("false_positive")}
              >
                {tr("标记误报", "Mark false positive")}
              </button>
              <button className="btn subtle" onClick={() => setPicked([])}>
                {tr("清除选择", "Clear selection")}
              </button>
            </div>
          </div>
        )}
        {tab === "suppressions" ? (
          <SuppressionList api={api} revision={revision} onDone={refresh} />
        ) : tab === "sources" ? (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{tr("来源", "Source")}</th>
                  <th>{tr("告警 / 待处理", "Alerts / Pending")}</th>
                  <th>{tr("最高等级", "Highest severity")}</th>
                  <th>{tr("最近出现", "Last seen")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {(
                  data?.items as unknown as
                    | {
                        source: string;
                        count: number;
                        open_alerts: number;
                        severity: string;
                        last_time: string;
                      }[]
                    | undefined
                )?.map((s) => (
                  <tr key={s.source}>
                    <td className="mono">{sourceName(s.source)}</td>
                    <td>
                      {s.count} / {s.open_alerts}
                    </td>
                    <td>
                      <Pill level={s.severity} />
                    </td>
                    <td>{time(s.last_time)}</td>
                    <td>
                      <button
                        className="btn subtle"
                        onClick={() => {
                          setTab("alerts");
                          setQ(s.source);
                          setQuery(s.source);
                          setPage(1);
                        }}
                      >
                        {tr("查看来源", "View source")}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="table-wrap" aria-busy={loading}>
            <table>
              <thead>
                <tr>
                  {tab === "alerts" && (
                    <th className="select-col">
                      <input
                        type="checkbox"
                        aria-label={tr("选择本页全部告警", "Select all alerts on this page")}
                        checked={allPicked}
                        onChange={() =>
                          setPicked(
                            allPicked
                              ? picked.filter((id) => !pageIDs.includes(id))
                              : [...new Set([...picked, ...pageIDs])],
                          )
                        }
                      />
                    </th>
                  )}
                  <th>{tr("时间", "Time")}</th>
                  <th>{tr("来源", "Source")}</th>
                  <th>{tr("行为摘要", "Activity summary")}</th>
                  <th>{tab === "alerts" ? tr("等级 / 状态", "Severity / status") : tr("端口 / 协议", "Port / protocol")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {data?.items.map((row) => (
                  <tr key={row.id}>
                    {tab === "alerts" && (
                      <td className="select-col">
                        <input
                          type="checkbox"
                          aria-label={tr("选择该告警", "Select alert")}
                          checked={picked.includes(row.id)}
                          onChange={() => toggle(row.id)}
                        />
                      </td>
                    )}
                    <td className="nowrap muted">{time(row.time)}</td>
                    <td className="mono">
                      {row.source === "local" ? tr("本机", "Local host") : sourceName(row.source)}
                    </td>
                    <td>
                      <strong>{row.kind === "service_connect" ? tr("同一来源反复连接服务", "Repeated connections to a service") : row.pattern === "server_error_burst" ? tr("网站或上游服务错误", "Website or upstream error") : row.pattern === "auth_error_burst" || row.pattern === "auth_response_pattern" ? tr("接口认证或权限拒绝", "API authentication or access denied") : kindNames[row.kind] || recordText(row.summary)}</strong>
                      <small>{row.kind === "service_connect" && !row.summary.includes("采样") ? tr("内核记录了重复连接流量；请在详情核对服务身份和证据。", "Repeated connections recorded by the kernel. Verify the service identity and evidence in details.") : recordText(row.summary)}</small>
                      {tab === "alerts" && ((row as Alert).count || 1) > 1 && (
                        <small>{tr("同类观察合并 ", "Grouped observations ")}{tr("{0} 次 · 首次 ", "{0} times · First ", (row as Alert).count)}{time((row as Alert).first_seen || row.time)}{tr(" · 最近 ", " · Last ")}{time(row.time)}</small>
                      )}
                    </td>
                    {tab === "alerts" ? (
                      <>
                        <td>
                          <Pill level={(row as Alert).severity} />
                          <small>
                            {reviewNames[(row as Alert).review.status]}
                          </small>
                          {(row as Alert).source_response && <small>{tr("同来源封禁回执 · ", "Block receipt for this source · ")}{time((row as Alert).source_response!.time)}<br/>{tr("当前是否生效请看详情", "See details for current status")}</small>}
                        </td>
                        <td>
                          <button
                            className="btn subtle"
                            onClick={() => openAlert(row.id)}
                          >
                            {tr("查看", "View")}
                            <ArrowRightIcon size={15} />
                          </button>
                        </td>
                      </>
                    ) : (
                      <>
                        <td className="mono">
                          {(row as Event).port || "—"} /{" "}
                          {(row as Event).protocol || "—"}
                        </td>
                        <td>
                          <details className="event-details">
                            <summary>{tr("证据", "Evidence")}</summary>
                            <pre>{JSON.stringify(row, null, 2)}</pre>
                          </details>
                        </td>
                      </>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {tab !== "suppressions" && !data?.items.length && !loading && (
          <Empty
            title={tr("没有匹配记录", "No matching records")}
            detail={tr("调整搜索条件，或等待主机产生新的采集事件。", "Adjust your search or wait for new host events.")}
          />
        )}
        {tab !== "suppressions" && (
          <Pager page={page} total={data?.total || 0} onPage={setPage} />
        )}
      </Panel>
      {bulk && (
        <BulkReviewDialog
          ids={picked}
          status={bulk}
          api={api}
          close={() => setBulk("")}
          onDone={() => {
            setPicked([]);
            refresh();
          }}
        />
      )}
    </>
  );
}
export function AlertDrawer({
  id,
  close,
  api,
  revision,
  act,
  refresh,
}: {
  id: string;
  close: () => void;
  api: API;
  revision: number;
  act: Props["act"];
  refresh: () => void;
}) {
  return (
    <Modal
      open={!!id}
      onOpenChange={(v) => {
        if (!v) close();
      }}
      title={tr("事件详情", "Event details")}
      description={tr("先看发生了什么，再决定怎么处理。", "Review what happened before choosing an action.")}
      drawer
    >
      {id && (
        <AlertDetail
          key={id}
          id={id}
          api={api}
          revision={revision}
          act={act}
          refresh={refresh}
          close={close}
        />
      )}
    </Modal>
  );
}
function AlertDetail({
  id,
  api,
  revision,
  act,
  refresh,
  close,
}: {
  id: string;
  api: API;
  revision: number;
  act: Props["act"];
  refresh: () => void;
  close: () => void;
}) {
  const [suppressing, setSuppressing] = useState(false);
  const { data, error, loading, retry } = useResource<Detail>(
    api,
    `/api/v1/alerts/${encodeURIComponent(id)}`,
    revision,
    2000,
  );
  useProtectionRefresh([data?.source_protection], retry);
  if (!data) return <ErrorBox message={error || tr("正在读取证据…", "Loading evidence…")} />;
  const a = data.alert;
  const automaticallyBlocked = a.action === "blocked";
  const reusedRestriction = automaticallyBlocked && a.action_reused === true;
  const automaticAttemptFailed = a.action === "failed";
  const expiresAt = a.expires && !a.expires.startsWith("0001") ? Date.parse(a.expires) : NaN;
  // The historical attempt and the current source rules are different facts.
  // Use the current read's server time when available; do not infer that an
  // old successful attempt is still blocking, or that a clear source is safe.
  const checkedAt = data.source_protection?.checked_at ? Date.parse(data.source_protection.checked_at) : Date.now();
  const automaticExpired = automaticallyBlocked && Number.isFinite(expiresAt) && expiresAt <= checkedAt;
  const ports = [...new Set(data.evidence.map((e) => e.port).filter(Boolean))];
  // Only offer 隔离 for files the host will actually accept, and say why the
  // rest are not on the list instead of showing a button that can only fail.
  // A file that stands alone comes before the many written by an installation.
  const recordedPaths = new Set(data.evidence.filter((e) => droppedKinds.includes(e.kind) && e.path).map((e) => e.path!));
  const alone = placesOf(a).filter((p) => !p.scope && recordedPaths.has(p.path)).map((p) => p.path);
  const droppedPaths = [...new Set([...alone, ...recordedPaths])];
  const quarantineReady = droppedPaths.filter((p) => !quarantineRefusal(p)).slice(0, 3);
  const quarantineBlocked = [...new Set(droppedPaths.map(quarantineRefusal).filter(Boolean))];
  return (
    <div className="drawer-body">
      <ErrorBox message={error} />
      <div className="detail-title">
        <Pill level={a.severity} />
        <span className="muted">{a.review.status === "open" && automaticallyBlocked ? reusedRestriction ? tr("发现时已有限制 · 待复核", "Already restricted at detection · Review") : tr("曾自动封禁 · 待复核", "Previously auto-blocked · Review") : reviewNames[a.review.status]}</span>
        <h2>{a.kind === "service_connect" ? tr("同一来源反复连接服务", "Repeated connections to a service") : kindNames[a.kind] || recordText(a.summary)}</h2>
        <p>{a.kind === "service_connect" && !a.summary.includes("采样") && !a.summary.includes("连接尝试") ? tr("保留了 {0} 条历史连接采样；服务身份与协议核验见下方。", "{0} historical connection samples retained. See below for service and protocol checks.", data.evidence.length) : recordText(a.summary)}</p>
      </div>
      {!!data.automatic_followups?.length && <section className="evidence-summary" aria-label={tr("后续自动处置", "Subsequent automatic response")}>
        <h3>{tr("后续已触发自动处置", "Automatic response triggered later")}</h3>
        {data.automatic_followups.map(r => <div className="receipt" key={r.id}>
          <strong>{r.status === "applied" ? tr("同一来源已被自动封禁", "Same source automatically blocked") : tr("同一来源自动封禁未成功", "Automatic block failed for this source")}</strong>
          <p>{recordText(r.detail)}</p>
          <small>{time(r.time)} · {r.expires && !r.expires.startsWith("0001") ? tr("原定到期 {0}{1}", "Scheduled expiry {0}{1}", time(r.expires), Date.parse(r.expires) <= checkedAt ? tr("（已到期）", " (expired)") : "") : tr("期限见原处置记录", "See original action for expiry")}</small>
          <p className="muted">{tr("本条探测之后，同一来源的扫描触发了这次处理。当前是否仍受限，以下方来源防护状态为准。", "A subsequent scan from the same source triggered this action. Check source protection below for current status.")}</p>
        </div>)}
      </section>}
      <IncidentFacts data={data} />
      <ShellVisitors data={data} act={act} />
      <dl className="detail-facts">
        <div>
          <dt>{tr("来源", "Source")}</dt>
          <dd className="mono">{sourceName(a.source)}</dd>
        </div>
        <div>
          <dt>{tr("发生时间", "Event time")}</dt>
          <dd>{time(a.time)}</dd>
        </div>
        <div>
          <dt>{tr("相关记录", "Related records")}</dt>
          <dd>
            {tr("{0} 条", "{0} records", data.evidence.length)}
            {data.missing_evidence > 0
              ? tr(" · {0} 条已轮转", " · {0} rotated out", data.missing_evidence)
              : ""}
          </dd>
        </div>
        <div>
          <dt>{tr("发现时处置", "Response at detection")}</dt>
          <dd>{reusedRestriction ? tr("发现时已有限制，未重复封禁", "Already restricted. No duplicate block.") : automaticallyBlocked ? tr("已自动临时封禁该来源", "Source temporarily blocked automatically") : recordText(a.action_detail) || tr("未记录当时的处置结果", "Original outcome missing")}</dd>
        </div>
        {automaticallyBlocked && <div>
          <dt>{reusedRestriction ? tr("原有限制期限", "Previous expiry") : tr("本次封禁期限", "Block expiry")}</dt>
          <dd>{Number.isFinite(expiresAt) ? <>{time(a.expires)}{automaticExpired ? tr(" · 已到期", " · Expired") : tr("（原定到期时间）", " (original expiry)")}</> : reusedRestriction ? tr("未记录固定到期时间", "No fixed expiry recorded") : tr("期限未记录", "Expiry unknown")}{tr("；当前是否仍受限以下方状态为准。", ". Check the current status below.")}</dd>
        </div>}
      </dl>
      {data.alert.source_response && <p className="muted">{tr("同来源在 ", "A block receipt for this source at ")}{time(data.alert.source_response.time)}{tr(" 已有封禁执行回执；不代表本条告警已解决，当前是否生效以下方来源保护核验为准。", " does not resolve this alert. Verify current enforcement below.")}</p>}
      {data.source_protection && <SourceProtectionCard value={data.source_protection} stale={!!error} refreshing={loading} retry={retry} choose={(r) => act({ ...r, alert_id: id })} />}
      {ports.length > 0 && (
        <div className="evidence-summary">
          <strong>{tr("观察到 ", "Observed ")}{tr("{0} 个不同目标端口", "{0} distinct destination ports", data.port_count)}</strong>
          <p>{ports.join(tr("、", ", "))}</p>
          <small>{tr("根据保留的实际日志与监听资产映射。", "Based on retained logs and listener inventory.")}</small>
        </div>
      )}
      <CorrelationEvidence data={data} act={act} />
      <h3 className="section-title">{tr("建议动作", "Recommended action")}</h3>
      {!!data.strategy_suggestions?.length && (
        <div className="strategy-suggestions">
          {data.strategy_suggestions.map((s) => (
            <div key={s.id}>
              <strong>
                {recordText(s.name)} · {recordText(s.purpose)}
              </strong>
              <small>{recordText(s.recovery)}</small>
            </div>
          ))}
        </div>
      )}
      <div className="action-buttons">
        <button
          className="btn subtle"
          onClick={() => {
            sessionStorage.setItem("dh-graph-alert", id);
            close();
            location.hash = "chain";
            dispatchEvent(new CustomEvent("dh-graph-focus", { detail: id }));
          }}
        >
          {tr("在关系图中查看", "View graph")}
        </button>
        <AnalyzeButton
          api={api}
          subject={{ kind: "alert", id }}
          onStarted={close}
          className="btn primary"
        />
        {quarantineReady.map((p) => (
          <button
            key={p}
            className="btn subtle"
            title={p}
            onClick={() =>
              act({ kind: "quarantine_file", path: p, alert_id: id })
            }
          >
            {tr("隔离 ", "Quarantine ")}{p.split("/").pop()}
          </button>
        ))}
        <button
          className="btn subtle"
          onClick={() => act({ kind: "false_positive", alert_id: id })}
        >
          {tr("标记误报", "Mark false positive")}
        </button>
        <button
          className="btn subtle"
          onClick={() =>
            act({
              kind: a.review.status === "open" ? "resolve" : "reopen",
              alert_id: id,
            })
          }
        >
          {a.review.status === "open" ? tr("标记已处理", "Mark resolved") : tr("重新打开", "Reopen")}
        </button>
        {canSuppress(data) && (
          <button className="btn subtle" onClick={() => setSuppressing(true)}>
            {tr("以后忽略同类…", "Suppress similar alerts…")}
          </button>
        )}
      </div>
      {quarantineBlocked.map((why) => (
        <p key={why} className="action-note">
          {why}{tr("。", ".")}
        </p>
      ))}
      {!canSuppress(data) && (
        <p className="muted">
          {tr("该告警可能涉及失陷、关联漏洞或为严重级别，需要逐条处理，不能设置忽略规则。", "Potential compromise, linked vulnerabilities or critical severity require individual review. Suppression unavailable.")}
        </p>
      )}
      <SuppressDialog
        alert={suppressing ? a : null}
        api={api}
        close={() => setSuppressing(false)}
        onDone={refresh}
      />
      <h3 className="section-title">{tr("发生经过", "Timeline")}</h3>
      <ol className="timeline">
        {groupTimeline(data.evidence.slice(0, 30)).map(({ key, row: e, count, lastTime }) => (
          <li key={key}>
            <span className="timeline-dot" />
            <time>{time(e.time)}{lastTime !== e.time && ` — ${time(lastTime)}`}</time>
            <strong>{evidenceTitle(e)}</strong>
            <p>
              {e.port
                ? tr("{0} · 目标端口 {1}", "{0} · Destination port {1}", e.protocol, e.port)
                : e.path || tr(e.detail || e.summary, recordText(e.summary) || e.detail || "")}
            </p>
            {count > 1 && (
              <small className="muted">{e.kind === "network_probe" ? tr("同一目标合并展示 {0} 条采样，原始记录仍保留在证据中", "{0} samples grouped for this target. Original records remain available.", count) : tr("同一时刻有 {0} 个这样的进程", "{0} such processes at this time", count)}</small>
            )}
          </li>
        ))}
      </ol>
      {data.evidence.length > 30 && (
        <p className="muted">{tr("其余证据可在原始证据中查看。", "See raw evidence for additional records.")}</p>
      )}
      <h3 className="section-title">{tr("已经做过的处理", "Actions taken")}</h3>
      {(automaticallyBlocked || automaticAttemptFailed) && <div className="receipt" aria-label={tr("发现时自动处置记录", "Automatic response at detection")}>
        <strong>{reusedRestriction ? tr("已有来源限制 · 本次未重复封禁", "Existing source restriction · No duplicate block") : automaticallyBlocked ? tr("自动封禁 · {0}", "Automatic block · {0}", automaticExpired ? tr("原定期限已到", "Original duration elapsed") : tr("发现时已执行", "Executed at detection")) : tr("自动处置尝试 · 未成功", "Automatic action unsuccessful")}</strong>
        <p>{recordText(a.action_detail) || (reusedRestriction ? tr("发现时该来源已受现有限制，本次没有提交新的封禁规则。", "An existing restriction covered this source. No new block was submitted.") : automaticallyBlocked ? tr("当时已接受临时封禁规则。", "Temporary rule accepted at that time.") : tr("未取得执行成功记录，请核对当前防护与执行器状态。", "Success unconfirmed. Check protection and executor status."))}</p>
        {automaticallyBlocked && <p>{Number.isFinite(expiresAt) ? tr("原定到期 {0}。", "Original expiry {0}.", time(a.expires)) : tr("未记录固定到期时间。", "No fixed expiry recorded. ")}{tr("这是当时的", " Historical ")}{reusedRestriction ? tr("防护状态", "protection status") : tr("自动处置", "Automatic response")}{tr("记录，当前规则以上方来源防护卡片为准。后续封禁依据新攻击证据和当前自动拦截设置判断。", ". Check the source panel above for active rules. Future blocks depend on new evidence and current settings.")}</p>}
        <small>{tr("告警记录时间 ", "Alert recorded ")}{time(a.time)}{tr(" · 自动检测记录", " · Automatic detection")}</small>
      </div>}
      {data.actions.length ? (
        data.actions.map((action) => (
          <div className="receipt" key={action.id}>
            <strong>
              {actionNames[action.kind]} ·{" "}
              {action.status === "applied"
                ? tr("已执行", "Executed")
                : action.status === "pending"
                  ? tr("等待执行", "Awaiting execution")
                  : tr("需核对", "Check required")}
            </strong>
            <p>{recordText(action.reason)}</p>
            <small>{time(action.time)}</small>
          </div>
        ))
      ) : !automaticallyBlocked && !automaticAttemptFailed ? (
        <p className="muted">{tr("尚无已执行的处置记录", "No executed actions")}</p>
      ) : null}
      <details className="raw-evidence">
        <summary>
          <FileTextIcon />
          {tr("原始记录（技术细节）", "Raw record (technical details)")}
        </summary>
        <pre>{JSON.stringify(data, null, 2)}</pre>
      </details>
    </div>
  );
}
export function ActionDialog({
  request,
  close,
  api,
  onDone,
}: {
  request: Partial<ActionRequest> | null;
  close: () => void;
  api: API;
  onDone: () => void;
}) {
  const [choice, setChoice] = useState<{ original: Partial<ActionRequest>; value: Partial<ActionRequest>; sequence: number }>();
  const current = request && (choice?.original === request ? choice.value : request);
  return (
    <Modal
      open={!!request}
      onOpenChange={(v) => {
        if (!v) close();
      }}
      title={actionNames[current?.kind || "block"] || tr("确认处置", "Confirm action")}
      description={tr("先预览影响，再由管理员明确确认执行。", "Preview impact, then explicitly confirm as administrator.")}
    >
      {current && (
        <ActionForm
          key={`${JSON.stringify(current)}:${choice?.original === request ? choice.sequence : 0}`}
          request={current}
          choose={(value) => setChoice((old) => ({ original: request!, value, sequence: (old?.sequence || 0) + 1 }))}
          close={close}
          api={api}
          onDone={onDone}
        />
      )}
    </Modal>
  );
}
// Go omits a zero ttl_seconds from JSON. An explicit permanent choice must
// override the form's temporary default in every entry point and submission.
function normalizePermanentDuration(form: ActionRequest): ActionRequest {
  return form.permanent && (form.kind === "block" || form.kind === "restrict_port")
    ? { ...form, ttl_seconds: 0 }
    : form;
}

function ActionForm({
  request,
  close,
  api,
  onDone,
  choose,
}: {
  request: Partial<ActionRequest>;
  close: () => void;
  api: API;
  onDone: () => void;
  choose: Props["act"];
}) {
  const [form, setForm] = useState<ActionRequest>(() => normalizePermanentDuration({
    kind: "block",
    source: "",
    alert_id: "",
    reason: "",
    ttl_seconds: 600,
    confirmed: false,
    link_related: true,
    ...(request.kind === "limit_rate" ? { rate_per_second: 20 } : {}),
    ...request,
  }));
  const [preview, setPreview] = useState<Preview>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [uncertain, setUncertain] = useState(false);
  const update = (patch: Partial<ActionRequest>) => {
    setForm(normalizePermanentDuration({ ...form, ...patch, ...(patch.source !== undefined && patch.source !== form.source ? {source_state_hash: undefined, recovery_of: undefined} : {}) }));
    setPreview(undefined);
  };
  const recheck = async () => {
    setBusy(true);
    setError("");
    try {
      if (["block", "release", "allowlist", "resolve_covered"].includes(form.kind) && (form.source || preview?.source)) {
        const state = await api<SourceProtection>(`/api/v1/source-protection?source=${encodeURIComponent(form.source || preview!.source)}`);
        // A new choice from this snapshot must receive a new preview token.
        setPreview({ revision: 0, allowed: false, outcome: state.state === "unknown" ? "unavailable" : "changed", reason: tr("已重新读取当前状态，请从下方选择下一步。", "Current state refreshed. Choose the next step below."), source_protection: state, source: state.source, kind: form.kind, scope: "", ttl_seconds: 0, observed_ports: [], warnings: [] });
        onDone();
      } else { onDone(); close(); }
    } catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  };
  return (
    <form
      className="dialog-body form-stack"
      onSubmit={async (e) => {
        e.preventDefault();
        if (busy || uncertain || preview?.allowed === false) return;
        setBusy(true);
        setError("");
        const submitted = normalizePermanentDuration(form);
        try {
          if (!preview) {
            setPreview(
              await api<Preview>("/api/v1/actions/preview", {
                method: "POST",
                body: JSON.stringify(submitted),
              }),
            );
          } else {
            await api("/api/v1/actions", {
              method: "POST",
              headers: { "If-Match": String(preview.revision) },
              body: JSON.stringify({
                ...submitted,
                confirmed: true,
                preview_token: preview.preview_token,
              }),
            });
            onDone();
            close();
          }
        } catch (e) {
          if (e instanceof APIError && e.status === 409 && e.payload.preview) {
            setPreview(e.payload.preview as Preview);
          } else {
            setError((e as Error).message);
            // Once a write was sent, a missing response is not proof it failed.
            if (preview) setUncertain(true);
            else setPreview(undefined);
          }
        } finally {
          setBusy(false);
        }
      }}
    >
      <StrategyContext api={api} revision={0} kind={form.kind} />
      {["block", "release", "allowlist"].includes(form.kind) && (
        <label>
          {tr("来源 IP", "Source IP")}
          <input
            value={form.source}
            readOnly={!!form.recovery_of || !!request.conversation_id || uncertain}
            onChange={(e) => update({ source: e.target.value })}
            placeholder={tr("IPv4 或 IPv6 单地址", "Single IPv4 or IPv6 address")}
            required
          />
        </label>
      )}
      {["restrict_port", "limit_rate"].includes(form.kind) && (
        <PortInputs api={api} form={form} update={update} />
      )}
      {form.kind === "stop_service" && (
        <ServicePicker
          api={api}
          form={form}
          update={update}
          locked={!!request.asset_id}
        />
      )}
      {form.kind === "start_service" && (
        <p>
          {tr("恢复服务 ", "Restore service ")}<strong className="mono">{form.unit}</strong>
        </p>
      )}
      {form.kind === "quarantine_file" && (
        <label>
          {tr("要隔离的文件", "File to quarantine")}
          <input
            className="mono"
            value={form.path || ""}
            readOnly={!!request.path}
            onChange={(e) => update({ path: e.target.value })}
            placeholder={tr("完整路径，例如 /tmp/x.sh", "Absolute path, e.g. /tmp/x.sh")}
            required
          />
          <small className="help">
            {tr("文件会被移到隔离区，不会删除；恢复前须校验隔离文件和原路径。系统文件、软件包自带的文件和登录密钥不能隔离。", "Moves the file into quarantine. Restore verifies the saved file and original path. System files, package files and login keys cannot be quarantined.")}
          </small>
        </label>
      )}
      {form.kind === "kill_process" && (
        <label>
          {tr("要结束的进程（PID）", "Process to terminate (PID)")}
          <input
            type="number"
            min={2}
            value={form.pid ?? ""}
            readOnly={!!request.pid}
            onChange={(e) =>
              update({
                pid: e.target.value ? Number(e.target.value) : undefined,
              })
            }
            required
          />
          <small className="help">
            {tr("只结束这一个进程。属于某个服务的进程会被服务重新拉起，那种情况请停止服务。", "Terminates this process only. A service manager may restart it. Consider stopping the service instead.")}
          </small>
        </label>
      )}
      {form.kind === "disable_unit" && (
        <label>
          {tr("要禁用的自启项", "Startup item to disable")}
          <input
            className="mono"
            value={form.unit || ""}
            readOnly={!!request.unit}
            onChange={(e) => update({ unit: e.target.value })}
            placeholder={tr("例如 miner.service", "e.g. miner.service")}
            required
          />
          <small className="help">
            {tr("只能禁用后来添加的服务或定时器；它会立即停止并不再开机启动，可以恢复。", "Only added service or timer units are eligible. Stops immediately and disables automatic startup. Re-enabling is possible.")}
          </small>
        </label>
      )}
      {form.kind === "enable_unit" && (
        <p>
          {tr("恢复自启项 ", "Restore startup item ")}<strong className="mono">{form.unit}</strong>
        </p>
      )}
      {form.kind === "restore_file" && <p>{tr("把隔离的文件放回原来的位置。", "Restore the file to its original location.")}</p>}
      {form.kind === "limit_rate" && (
        <label>
          {tr("每个来源的新连接速率（次/秒）", "New connections per source per second")}
          <input
            type="number"
            min={1}
            max={1000}
            required
            value={form.rate_per_second ?? ""}
            onChange={(e) =>
              update({
                rate_per_second: e.target.value
                  ? Number(e.target.value)
                  : undefined,
              })
            }
          />
          <small className="muted">
            {tr("只限制新建连接，允许短时突发；不限制已建立连接，也无法抵御来自大量不同地址的分布式攻击。", "Applies only to new connections and allows short bursts. Existing connections continue. Distributed traffic from many sources may evade this limit.")}
          </small>
        </label>
      )}
      {["block", "restrict_port", "limit_rate"].includes(form.kind) && (
        <label>
          {form.kind === "block" ? tr("封禁有效期", "Block duration") : tr("端口策略有效期", "Port policy duration")}
          <select
            value={form.permanent ? "permanent" : form.ttl_seconds}
            onChange={(e) =>
              update({
                permanent: e.target.value === "permanent",
                ttl_seconds:
                  e.target.value === "permanent" ? 0 : Number(e.target.value),
              })
            }
          >
            <option value={60}>{tr("1 分钟", "1 minute")}</option>
            <option value={300}>{tr("5 分钟", "5 minutes")}</option>
            <option value={600}>{tr("10 分钟", "10 minutes")}</option>
            <option value={1800}>{tr("30 分钟", "30 minutes")}</option>
            <option value={3600}>{tr("1 小时", "1 hour")}</option>
            {["block", "restrict_port"].includes(form.kind) && (
              <option value="permanent">{tr("直到手动解除", "Until manually removed")}</option>
            )}
          </select>
        </label>
      )}
      <label>
        {tr("操作原因", "Reason")}
        <textarea
          value={form.reason}
          maxLength={500}
          onChange={(e) => update({ reason: e.target.value })}
          placeholder={
            form.kind === "stop_service"
              ? tr("例如：确认被入侵，先停掉止损", "e.g. Contain a confirmed incident")
              : form.kind === "start_service"
                ? tr("例如：漏洞已修复，后门已清理", "e.g. Vulnerability fixed and backdoor removed")
                : remedyKinds.includes(form.kind)
                  ? tr("例如：不是我们放的文件，AI 判断是后门", "e.g. Unknown file flagged as a possible backdoor")
                  : tr("例如：已核对该来源持续扫描本机端口", "e.g. Confirmed repeated scanning")
          }
        />
      </label>
      {preview && (
        <div className={`impact-preview ${preview.allowed || preview.outcome === "already_active" || preview.outcome === "changed" ? "" : "denied"}`}>
          <h3>{preview.allowed ? tr("影响预览", "Impact preview") : preview.outcome === "already_active" ? tr("已有防护，无需重复执行", "Existing protection covers this action") : preview.outcome === "changed" ? tr("状态已更新，请选择下一步", "State refreshed. Choose the next step.") : tr("暂不能执行", "Currently unavailable")}</h3>
          {!preview.allowed ? (
            <p>{recordText(preview.reason)}</p>
          ) : (
            <>
              <p>
                <strong>{tr("范围：", "Scope: ")}</strong>
                {recordText(preview.scope)}
              </p>
              {preview.source && (
                <p>
                  <strong>
                    {remedyKinds.includes(form.kind) ? tr("目标：", "Target: ") : tr("来源：", "Source: ")}
                  </strong>
                  <span className="mono">{preview.source}</span>
                </p>
              )}
              {preview.details?.map((d) => (
                <p key={d} className="preview-detail">
                  {recordText(d)}
                </p>
              ))}
              {form.link_related && (
                <div>
                  <p>{tr("执行成功后关联处理 ", "After successful execution, mark ")}{tr("{0} 条旧探测记录，保留全部证据。漏洞、入侵迹象和新增记录不会一并归档。", "{0} older probe records resolved and keep all evidence. Vulnerabilities, intrusion signals and new records stay open.", preview.related_alerts?.length || 0)}</p>
                  {!!preview.related_alerts?.length && <details><summary>{tr("查看关联记录", "Related records")}</summary><ul>{preview.related_alerts.map((item) => <li key={item.id}>{recordText(item.summary) || item.id}</li>)}</ul></details>}
                </div>
              )}
              {preview.observed_ports.length > 0 && (
                <p>
                  {form.kind === "stop_service"
                    ? tr("它正在监听的端口：", "Listening ports: ")
                    : tr("近期目标端口：", "Recent destination ports: ")}
                  {preview.observed_ports.join(tr("、", ", "))}
                </p>
              )}
              {["restrict_port", "release_port", "limit_rate"].includes(
                form.kind,
              ) && <PortImpact preview={preview} />}
              {preview.warnings.map((w) => (
                <p key={w}>
                  <WarningCircleIcon size={16} />
                  {recordText(w)}
                </p>
              ))}
            </>
          )}
          {preview.source_protection && <SourceProtectionCard value={preview.source_protection} stale={!!error} choose={!preview.allowed ? choose : undefined} retry={recheck} />}
        </div>
      )}
      <ErrorBox message={error} />
      {uncertain && <p role="status">{tr("执行结果需要核验。请先读取最新状态与回执，不重复提交。", "Execution unverified. Read the latest state and receipt before retrying.")}</p>}
      <div className="dialog-actions">
        <button className="btn subtle" type="button" onClick={close}>
          {tr("取消", "Cancel")}
        </button>
        {!uncertain && preview?.allowed !== false && <button
          className={`btn ${(form.kind === "stop_service" || confirmWords[form.kind]) && preview ? "danger" : "primary"}`}
          disabled={busy}
        >
          {busy
            ? tr("处理中…", "Working…")
            : preview
              ? form.kind === "stop_service"
                ? tr("确认停止服务", "Confirm service stop")
                : confirmWords[form.kind] || tr("确认执行", "Confirm execution")
              : tr("预览影响", "Preview impact")}
        </button>}
        {(uncertain || preview?.allowed === false) && <button type="button" className="btn primary" disabled={busy} onClick={recheck}>{busy ? tr("核验中…", "Verifying…") : tr("重新读取当前状态", "Refresh current state")}</button>}
      </div>
    </form>
  );
}
const remedyKinds = [
  "quarantine_file",
  "restore_file",
  "kill_process",
  "disable_unit",
  "enable_unit",
];
const confirmWords: Record<string, string> = labelsForUI(() => ({
  quarantine_file: tr("确认隔离文件", "Confirm quarantine"),
  kill_process: tr("确认结束进程", "Confirm process termination"),
  disable_unit: tr("确认禁用", "Confirm disabling"),
}));
// Kinds of evidence that name a file an intruder may have left.
const droppedKinds = [
  "temporary_script",
  "suspicious_process",
  "web_script_write",
];

// The host refuses to quarantine anything under these trees (see
// internal/hostagent/remedy.go and deploy/linux/service-control.py). Offering
// the button anyway produced a request that could only fail, and the file it
// named is usually what keeps the machine running. Shared memory is the one
// writable exception.
const systemTrees = [
  "/usr/", "/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/",
  "/boot/", "/proc/", "/sys/", "/dev/", "/run/", "/snap/",
  "/var/lib/", "/var/log/", "/var/cache/",
];
const etcQuarantinable = [
  "/etc/cron.d/", "/etc/cron.hourly/", "/etc/cron.daily/",
  "/etc/cron.weekly/", "/etc/cron.monthly/", "/etc/systemd/system/",
];

// Why this file cannot (or should not) be quarantined, in the customer's words.
// Empty means the action is safe to offer.
function quarantineRefusal(path: string): string {
  if (path.includes("/donghuang-update-"))
    return tr("这是东皇钟更新时解压出来的临时文件，更新结束会自动删除，不是可疑程序", "Temporary Donghuang update file. Removed when the upgrade finishes.");
  if (/ \(deleted\)$/.test(path))
    return tr("这个程序的文件已经不在磁盘上了，没有文件可隔离", "File no longer on disk. Nothing to quarantine.");
  if (systemTrees.some((t) => path.startsWith(t)) && !path.startsWith("/dev/shm/"))
    return tr("这是系统或已安装软件的文件，隔离会让这台机器无法正常工作", "System or package file. Quarantine could disrupt the host.");
  if (path.startsWith("/etc/")) {
    const inside = etcQuarantinable.find(
      (t) => path.startsWith(t) && !path.slice(t.length).includes("/"),
    );
    if (!inside) return tr("这里只能隔离定时任务文件和后来加的开机自启单元", "Only scheduled job files and added startup units can be quarantined here.");
  }
  if (path.split("/").pop() === "authorized_keys" || path.includes("/.ssh/"))
    return tr("登录密钥文件不能整个隔离，否则会把自己锁在服务器外面", "Quarantining all login keys could lock you out.");
  return "";
}

// The scanner flags a process for two unrelated reasons, and older records
// stored the same summary for both. Read the path so the title is true whether
// the record is new or old.
function evidenceTitle(e: Event): string {
  if (e.kind === "suspicious_process" && e.path) {
    if (/ \(deleted\)$/.test(e.path)) return tr("程序的文件已被删除，但进程仍在运行", "File deleted but process still running");
    if (/^\/(tmp|var\/tmp|dev\/shm)\//i.test(e.path)) return tr("程序放在临时目录里运行", "Program running from a temporary directory");
  }
  return kindNames[e.kind] || recordText(e.summary);
}

// Identical evidence (same kind, second, path) is one situation seen several
// times, e.g. every systemd worker after an upgrade. Show it once with a count
// instead of repeating the same line.
function groupTimeline(rows: Event[]) {
  const out: { key: string; row: Event; count: number; lastTime: string }[] = [];
  for (const e of rows) {
    const key = e.kind === "network_probe" ? [e.kind,e.source,e.destination,e.protocol,e.port].join("|") : [e.kind, e.time, e.path || "", e.port || "", e.summary].join("|");
    const last = out[out.length - 1];
    if (last && last.key === key) { last.count += 1; last.lastTime = e.time; }
    else out.push({ key, row: e, count: 1, lastTime:e.time });
  }
  return out;
}

function ServicePicker({
  api,
  form,
  update,
  locked,
}: {
  api: API;
  form: ActionRequest;
  update: (v: Partial<ActionRequest>) => void;
  locked: boolean;
}) {
  const { data } = useResource<
    Page<{
      id: string;
      observed_type: string;
      protocol: string;
      port: number;
      bind_scope: string;
    }>
  >(api, "/api/v1/assets?limit=100", 0);
  const items = (data?.items || []).filter(
    (a) => a.port > 0 && a.bind_scope !== "loopback",
  );
  return (
    <label>
      {tr("要停止的服务", "Service to stop")}
      <select
        required
        disabled={locked}
        value={form.asset_id || ""}
        onChange={(e) => update({ asset_id: e.target.value })}
      >
        <option value="">{tr("请选择服务", "Select a service")}</option>
        {form.asset_id && !items.some((a) => a.id === form.asset_id) && (
          <option value={form.asset_id}>{tr("已选中的服务（预览时重新核对）", "Selected service (checked again at preview)")}</option>
        )}
        {items.map((a) => (
          <option key={a.id} value={a.id}>
            {a.observed_type} · {a.protocol.toUpperCase()} {a.port}
          </option>
        ))}
      </select>
      <small className="help">
        {tr("停止后所有人都无法访问它，直到你恢复。SSH、网络等关键服务不能停止。", "Access stops for everyone until restored. Critical services such as SSH and networking are protected.")}
      </small>
    </label>
  );
}
export function ActionsPage({ api, revision, act, now, summary, summarySnapshotAt }: Props & { summary?: Summary; summarySnapshotAt?: string }) {
  const catalog = useCatalog(api, revision);
  const [page, setPage] = useState(1);
  const { data, error } = useResource<
    Page<Action> & {
      active_blocks: Block[];
      active_port_restrictions?: PortRestriction[];
    }
  >(api, `/api/v1/actions?page=${page}`, revision);
  return (
    <>
      <PageTitle
        title={tr("处置中心", "Response centre")}
        subtitle={tr("封禁地址、限制端口。先预览影响；临时规则到期解除，永久封禁由管理员解除。", "Preview IP blocks and port restrictions. Temporary rules expire. Permanent blocks need manual removal.")}
      >
        {(!summary || summary.emergency?.available || summarySnapshotAt) && (
          <button
            className="btn subtle"
            onClick={() => act({ kind: "stop_service" })}
          >
            {tr("停止服务", "Stop service")}
          </button>
        )}
        <button
          className="btn subtle"
          onClick={() => act({ kind: "restrict_port" })}
        >
          {tr("限制端口来源", "Restrict port access")}
        </button>
        <button
          className="btn subtle"
          onClick={() => act({ kind: "limit_rate" })}
        >
          {tr("按来源限速", "Rate-limit source")}
        </button>
        <button className="btn primary" onClick={() => act({ kind: "block" })}>
          <PlusIcon />
          {tr("手动封禁", "Block manually")}
        </button>
      </PageTitle>
      <ErrorBox message={error} />
      <div className="cols row">
        {!!summary?.stopped_services?.length && (
          <Panel title={tr("快照中的已停止服务", "Stopped services in snapshot")}>
            <p className="quiet">{tr("截至 ", "As of ")}{summary.generated_at ? time(summary.generated_at) : tr("未知时间", "unknown time")}{tr(" 的总览快照；操作前会重新预览当前状态。", " snapshot. Current state is previewed before any action.")}</p>
            <StoppedServices items={summary.stopped_services} act={act} />
          </Panel>
        )}
        {!!(
          summary?.remedies?.quarantined.length ||
          summary?.remedies?.disabled_units.length
        ) && (
          <Panel title={tr("快照中的已隔离文件和已禁用自启项", "Quarantined files and disabled startup items in snapshot")} className="spaced">
            <p className="quiet">{tr("截至 ", "As of ")}{summary?.generated_at ? time(summary.generated_at) : tr("未知时间", "unknown time")}{tr(" 的总览快照；恢复条件以即时预览为准。", " snapshot. Live preview determines recovery eligibility.")}</p>
            <Remedies data={summary.remedies!} act={act} />
          </Panel>
        )}
        <Panel title={tr("生效中的端口限制", "Active port restrictions")} className="spaced">
          <RestrictionRows
            items={data?.active_port_restrictions || []}
            act={act}
            now={now}
          />
        </Panel>
        <Panel title={tr("生效中的来源限制", "Active source restrictions")} action={<a href="#allowlist" className="link-btn">{tr("管理 IP 白名单 →", "Manage IP allowlist →")}</a>}>
          <SourceProtectionList api={api} revision={revision} choose={act} />
        </Panel>
      </div>
      <Panel title={tr("处置回执", "Action receipts")} className="spaced" action={<a href="#changes" className="link-btn">{tr("查看变更记录 →", "View changes →")}</a>}>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{tr("操作时间", "Action time")}</th>
                <th>{tr("动作", "Action")}</th>
                <th>{tr("对象", "Target")}</th>
                <th>{tr("结果", "Result")}</th>
                <th>{tr("原因 / 回执", "Reason / receipt")}</th>
              </tr>
            </thead>
            <tbody>
              {data?.items.map((a) => (
                <tr key={a.id}>
                  <td className="nowrap">{time(a.time)}</td>
                  <td>
                    {actionNames[a.kind]}
                    <small>
                      {
                        catalog.data?.items.find((s) =>
                          s.action_kinds.includes(a.kind),
                        )?.name
                      }
                    </small>
                  </td>
                  <td className="mono">
                    {a.port
                      ? `${a.protocol?.toUpperCase()} / ${a.port}`
                      : a.source || tr("告警 / 维护状态", "Alert / maintenance")}
                  </td>
                  <td>
                    <Pill
                      level={
                        a.status === "applied"
                          ? "success"
                          : a.status === "failed"
                            ? "high"
                            : "medium"
                      }
                    >
                      {a.status === "applied"
                        ? tr("已执行", "Executed")
                        : a.status === "pending"
                          ? tr("待执行", "Pending execution")
                          : a.status === "uncertain"
                            ? tr("待核实", "Unverified")
                            : tr("失败", "Failed")}
                    </Pill>
                  </td>
                  <td>
                    <strong>{recordText(a.reason)}</strong>
                    <small>{recordText(a.detail)}</small>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!data?.items.length && (
          <Empty
            title={tr("暂无人工操作", "No manual actions yet")}
            detail={tr("这里会记录成功、失败和需要核对的操作结果。", "Successes, failures and unverified actions appear here.")}
          />
        )}
        <Pager page={page} total={data?.total || 0} onPage={setPage} />
      </Panel>
    </>
  );
}
