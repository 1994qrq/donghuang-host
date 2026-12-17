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
import { IncidentFacts } from "./incident_facts";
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
        title="原始告警"
        subtitle="按来源、等级和状态筛选；同站点、同来源的连续接口错误合并展示，原始事件仍保留。"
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
          刷新当前记录
        </button>
      </PageTitle>
      <Panel>
        <div className="toolbar">
          <div className="tabs">
            {[
              ["alerts", "告警"],
              ["sources", "按来源"],
              ["events", "原始事件"],
              ["suppressions", "忽略规则"],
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
              aria-label="搜索来源、事件或端口"
              placeholder="搜索来源、事件或端口"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </form>
          {tab === "alerts" && (
            <>
              <select
                aria-label="风险等级"
                value={severity}
                onChange={(e) => {
                  setSeverity(e.target.value);
                  setPage(1);
                }}
              >
                <option value="">全部等级</option>
                <option value="critical">严重</option>
                <option value="high">高风险</option>
                <option value="medium">中风险</option>
                <option value="low">低风险</option>
                <option value="info">信息</option>
              </select>
              <select
                aria-label="处理状态"
                value={status}
                onChange={(e) => {
                  setStatus(e.target.value);
                  setPage(1);
                }}
              >
                <option value="">全部状态</option>
                <option value="open">待处理</option>
                <option value="resolved">已处理</option>
                <option value="false_positive">误报</option>
                <option value="suppressed">已忽略</option>
              </select>
            </>
          )}
        </div>
        {tab !== "suppressions" && <ErrorBox message={error} />}
        {tab === "alerts" && picked.length > 0 && (
          <div className="bulk-bar" role="region" aria-label="批量处理">
            <strong>已选择 {picked.length} 条告警</strong>
            <div>
              <button className="btn subtle" onClick={() => setBulk("resolve")}>
                标记已处理
              </button>
              <button
                className="btn subtle"
                onClick={() => setBulk("false_positive")}
              >
                标记误报
              </button>
              <button className="btn subtle" onClick={() => setPicked([])}>
                清除选择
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
                  <th>来源</th>
                  <th>告警 / 待处理</th>
                  <th>最高等级</th>
                  <th>最近出现</th>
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
                        查看来源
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
                        aria-label="选择本页全部告警"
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
                  <th>时间</th>
                  <th>来源</th>
                  <th>行为摘要</th>
                  <th>{tab === "alerts" ? "等级 / 状态" : "端口 / 协议"}</th>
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
                          aria-label="选择该告警"
                          checked={picked.includes(row.id)}
                          onChange={() => toggle(row.id)}
                        />
                      </td>
                    )}
                    <td className="nowrap muted">{time(row.time)}</td>
                    <td className="mono">
                      {row.source === "local" ? "本机" : sourceName(row.source)}
                    </td>
                    <td>
                      <strong>{row.kind === "service_connect" ? "同一来源反复连接服务" : row.pattern === "server_error_burst" ? "网站或上游服务错误" : row.pattern === "auth_error_burst" || row.pattern === "auth_response_pattern" ? "接口认证或权限拒绝" : kindNames[row.kind] || row.summary}</strong>
                      <small>{row.kind === "service_connect" && !row.summary.includes("采样") ? "内核记录了重复连接流量；请在详情核对服务身份和证据。" : row.summary}</small>
                      {tab === "alerts" && ((row as Alert).count || 1) > 1 && (
                        <small>同类观察合并 {(row as Alert).count} 次 · 首次 {time((row as Alert).first_seen || row.time)} · 最近 {time(row.time)}</small>
                      )}
                    </td>
                    {tab === "alerts" ? (
                      <>
                        <td>
                          <Pill level={(row as Alert).severity} />
                          <small>
                            {reviewNames[(row as Alert).review.status]}
                          </small>
                          {(row as Alert).source_response && <small>同来源封禁回执 · {time((row as Alert).source_response!.time)}<br/>当前是否生效请看详情</small>}
                        </td>
                        <td>
                          <button
                            className="btn subtle"
                            onClick={() => openAlert(row.id)}
                          >
                            查看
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
                            <summary>证据</summary>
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
            title="没有匹配记录"
            detail="调整搜索条件，或等待主机产生新的采集事件。"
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
      title="事件详情"
      description="先看发生了什么，再决定怎么处理。"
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
  if (!data) return <ErrorBox message={error || "正在读取证据…"} />;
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
  const droppedPaths = [
    ...new Set(
      data.evidence
        .filter((e) => droppedKinds.includes(e.kind) && e.path)
        .map((e) => e.path!),
    ),
  ];
  const quarantineReady = droppedPaths.filter((p) => !quarantineRefusal(p)).slice(0, 3);
  const quarantineBlocked = [...new Set(droppedPaths.map(quarantineRefusal).filter(Boolean))];
  return (
    <div className="drawer-body">
      <ErrorBox message={error} />
      <div className="detail-title">
        <Pill level={a.severity} />
        <span className="muted">{a.review.status === "open" && automaticallyBlocked ? reusedRestriction ? "发现时已有限制 · 待复核" : "曾自动封禁 · 待复核" : reviewNames[a.review.status]}</span>
        <h2>{a.kind === "service_connect" ? "同一来源反复连接服务" : kindNames[a.kind] || a.summary}</h2>
        <p>{a.kind === "service_connect" && !a.summary.includes("采样") && !a.summary.includes("连接尝试") ? `保留了 ${data.evidence.length} 条历史连接采样；服务身份与协议核验见下方。` : a.summary}</p>
      </div>
      {!!data.automatic_followups?.length && <section className="evidence-summary" aria-label="后续自动处置">
        <h3>后续已触发自动处置</h3>
        {data.automatic_followups.map(r => <div className="receipt" key={r.id}>
          <strong>{r.status === "applied" ? "同一来源已被自动封禁" : "同一来源自动封禁未成功"}</strong>
          <p>{r.detail}</p>
          <small>{time(r.time)} · {r.expires && !r.expires.startsWith("0001") ? `原定到期 ${time(r.expires)}${Date.parse(r.expires) <= checkedAt ? "（已到期）" : ""}` : "期限见原处置记录"}</small>
          <p className="muted">本条探测之后，同一来源的扫描触发了这次处理。当前是否仍受限，以下方来源防护状态为准。</p>
        </div>)}
      </section>}
      <IncidentFacts data={data} />
      <dl className="detail-facts">
        <div>
          <dt>来源</dt>
          <dd className="mono">{sourceName(a.source)}</dd>
        </div>
        <div>
          <dt>发生时间</dt>
          <dd>{time(a.time)}</dd>
        </div>
        <div>
          <dt>相关记录</dt>
          <dd>
            {data.evidence.length} 条
            {data.missing_evidence > 0
              ? ` · ${data.missing_evidence} 条已轮转`
              : ""}
          </dd>
        </div>
        <div>
          <dt>发现时处置</dt>
          <dd>{reusedRestriction ? "发现时已有限制，未重复封禁" : automaticallyBlocked ? "已自动临时封禁该来源" : a.action_detail || "未记录当时的处置结果"}</dd>
        </div>
        {automaticallyBlocked && <div>
          <dt>{reusedRestriction ? "原有限制期限" : "本次封禁期限"}</dt>
          <dd>{Number.isFinite(expiresAt) ? <>{time(a.expires)}{automaticExpired ? " · 已到期" : "（原定到期时间）"}</> : reusedRestriction ? "未记录固定到期时间" : "期限未记录"}；当前是否仍受限以下方状态为准。</dd>
        </div>}
      </dl>
      {data.alert.source_response && <p className="muted">同来源在 {time(data.alert.source_response.time)} 已有封禁执行回执；不代表本条告警已解决，当前是否生效以下方来源保护核验为准。</p>}
      {data.source_protection && <SourceProtectionCard value={data.source_protection} stale={!!error} refreshing={loading} retry={retry} choose={(r) => act({ ...r, alert_id: id })} />}
      {ports.length > 0 && (
        <div className="evidence-summary">
          <strong>观察到 {data.port_count} 个不同目标端口</strong>
          <p>{ports.join("、")}</p>
          <small>根据保留的实际日志与监听资产映射。</small>
        </div>
      )}
      <CorrelationEvidence data={data} act={act} />
      <h3 className="section-title">建议动作</h3>
      {!!data.strategy_suggestions?.length && (
        <div className="strategy-suggestions">
          {data.strategy_suggestions.map((s) => (
            <div key={s.id}>
              <strong>
                {s.name} · {s.purpose}
              </strong>
              <small>{s.recovery}</small>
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
          在关系图中查看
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
            隔离 {p.split("/").pop()}
          </button>
        ))}
        <button
          className="btn subtle"
          onClick={() => act({ kind: "false_positive", alert_id: id })}
        >
          标记误报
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
          {a.review.status === "open" ? "标记已处理" : "重新打开"}
        </button>
        {canSuppress(data) && (
          <button className="btn subtle" onClick={() => setSuppressing(true)}>
            以后忽略同类…
          </button>
        )}
      </div>
      {quarantineBlocked.map((why) => (
        <p key={why} className="action-note">
          {why}。
        </p>
      ))}
      {!canSuppress(data) && (
        <p className="muted">
          该告警可能涉及失陷、关联漏洞或为严重级别，需要逐条处理，不能设置忽略规则。
        </p>
      )}
      <SuppressDialog
        alert={suppressing ? a : null}
        api={api}
        close={() => setSuppressing(false)}
        onDone={refresh}
      />
      <h3 className="section-title">发生经过</h3>
      <ol className="timeline">
        {groupTimeline(data.evidence.slice(0, 30)).map(({ key, row: e, count, lastTime }) => (
          <li key={key}>
            <span className="timeline-dot" />
            <time>{time(e.time)}{lastTime !== e.time && ` — ${time(lastTime)}`}</time>
            <strong>{evidenceTitle(e)}</strong>
            <p>
              {e.port
                ? `${e.protocol} · 目标端口 ${e.port}`
                : e.path || e.detail || e.summary}
            </p>
            {count > 1 && (
              <small className="muted">{e.kind === "network_probe" ? `同一目标合并展示 ${count} 条采样，原始记录仍保留在证据中` : `同一时刻有 ${count} 个这样的进程`}</small>
            )}
          </li>
        ))}
      </ol>
      {data.evidence.length > 30 && (
        <p className="muted">其余证据可在原始证据中查看。</p>
      )}
      <h3 className="section-title">已经做过的处理</h3>
      {(automaticallyBlocked || automaticAttemptFailed) && <div className="receipt" aria-label="发现时自动处置记录">
        <strong>{reusedRestriction ? "已有来源限制 · 本次未重复封禁" : automaticallyBlocked ? `自动封禁 · ${automaticExpired ? "原定期限已到" : "发现时已执行"}` : "自动处置尝试 · 未成功"}</strong>
        <p>{a.action_detail || (reusedRestriction ? "发现时该来源已受现有限制，本次没有提交新的封禁规则。" : automaticallyBlocked ? "当时已接受临时封禁规则。" : "未取得执行成功记录，请核对当前防护与执行器状态。")}</p>
        {automaticallyBlocked && <p>{Number.isFinite(expiresAt) ? `原定到期 ${time(a.expires)}。` : "未记录固定到期时间。"}这是当时的{reusedRestriction ? "防护状态" : "自动处置"}记录，当前规则以上方来源防护卡片为准。后续封禁依据新攻击证据和当前自动拦截设置判断。</p>}
        <small>告警记录时间 {time(a.time)} · 自动检测记录</small>
      </div>}
      {data.actions.length ? (
        data.actions.map((action) => (
          <div className="receipt" key={action.id}>
            <strong>
              {actionNames[action.kind]} ·{" "}
              {action.status === "applied"
                ? "已执行"
                : action.status === "pending"
                  ? "等待执行"
                  : "需核对"}
            </strong>
            <p>{action.reason}</p>
            <small>{time(action.time)}</small>
          </div>
        ))
      ) : !automaticallyBlocked && !automaticAttemptFailed ? (
        <p className="muted">尚无已执行的处置记录</p>
      ) : null}
      <details className="raw-evidence">
        <summary>
          <FileTextIcon />
          原始记录（技术细节）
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
      title={actionNames[current?.kind || "block"] || "确认处置"}
      description="先预览影响，再由管理员明确确认执行。"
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
        setPreview({ revision: 0, allowed: false, outcome: state.state === "unknown" ? "unavailable" : "changed", reason: "已重新读取当前状态，请从下方选择下一步。", source_protection: state, source: state.source, kind: form.kind, scope: "", ttl_seconds: 0, observed_ports: [], warnings: [] });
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
          来源 IP
          <input
            value={form.source}
            readOnly={!!form.recovery_of || !!request.conversation_id || uncertain}
            onChange={(e) => update({ source: e.target.value })}
            placeholder="IPv4 或 IPv6 单地址"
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
          恢复服务 <strong className="mono">{form.unit}</strong>
        </p>
      )}
      {form.kind === "quarantine_file" && (
        <label>
          要隔离的文件
          <input
            className="mono"
            value={form.path || ""}
            readOnly={!!request.path}
            onChange={(e) => update({ path: e.target.value })}
            placeholder="完整路径，例如 /tmp/x.sh"
            required
          />
          <small className="help">
            文件会被移到隔离区，不会删除；恢复前须校验隔离文件和原路径。系统文件、软件包自带的文件和登录密钥不能隔离。
          </small>
        </label>
      )}
      {form.kind === "kill_process" && (
        <label>
          要结束的进程（PID）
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
            只结束这一个进程。属于某个服务的进程会被服务重新拉起，那种情况请停止服务。
          </small>
        </label>
      )}
      {form.kind === "disable_unit" && (
        <label>
          要禁用的自启项
          <input
            className="mono"
            value={form.unit || ""}
            readOnly={!!request.unit}
            onChange={(e) => update({ unit: e.target.value })}
            placeholder="例如 miner.service"
            required
          />
          <small className="help">
            只能禁用后来添加的服务或定时器；它会立即停止并不再开机启动，可以恢复。
          </small>
        </label>
      )}
      {form.kind === "enable_unit" && (
        <p>
          恢复自启项 <strong className="mono">{form.unit}</strong>
        </p>
      )}
      {form.kind === "restore_file" && <p>把隔离的文件放回原来的位置。</p>}
      {form.kind === "limit_rate" && (
        <label>
          每个来源的新连接速率（次/秒）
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
            只限制新建连接，允许短时突发；不限制已建立连接，也无法抵御来自大量不同地址的分布式攻击。
          </small>
        </label>
      )}
      {["block", "restrict_port", "limit_rate"].includes(form.kind) && (
        <label>
          {form.kind === "block" ? "封禁有效期" : "端口策略有效期"}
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
            <option value={60}>1 分钟</option>
            <option value={300}>5 分钟</option>
            <option value={600}>10 分钟</option>
            <option value={1800}>30 分钟</option>
            <option value={3600}>1 小时</option>
            {["block", "restrict_port"].includes(form.kind) && (
              <option value="permanent">直到手动解除</option>
            )}
          </select>
        </label>
      )}
      <label>
        操作原因
        <textarea
          value={form.reason}
          maxLength={500}
          onChange={(e) => update({ reason: e.target.value })}
          placeholder={
            form.kind === "stop_service"
              ? "例如：确认被入侵，先停掉止损"
              : form.kind === "start_service"
                ? "例如：漏洞已修复，后门已清理"
                : remedyKinds.includes(form.kind)
                  ? "例如：不是我们放的文件，AI 判断是后门"
                  : "例如：已核对该来源持续扫描本机端口"
          }
        />
      </label>
      {preview && (
        <div className={`impact-preview ${preview.allowed || preview.outcome === "already_active" || preview.outcome === "changed" ? "" : "denied"}`}>
          <h3>{preview.allowed ? "影响预览" : preview.outcome === "already_active" ? "已有防护，无需重复执行" : preview.outcome === "changed" ? "状态已更新，请选择下一步" : "暂不能执行"}</h3>
          {!preview.allowed ? (
            <p>{preview.reason}</p>
          ) : (
            <>
              <p>
                <strong>范围：</strong>
                {preview.scope}
              </p>
              {preview.source && (
                <p>
                  <strong>
                    {remedyKinds.includes(form.kind) ? "目标：" : "来源："}
                  </strong>
                  <span className="mono">{preview.source}</span>
                </p>
              )}
              {preview.details?.map((d) => (
                <p key={d} className="preview-detail">
                  {d}
                </p>
              ))}
              {form.link_related && (
                <div>
                  <p>执行成功后关联处理 {preview.related_alerts?.length || 0} 条旧探测记录，保留全部证据。漏洞、入侵迹象和新增记录不会一并归档。</p>
                  {!!preview.related_alerts?.length && <details><summary>查看关联记录</summary><ul>{preview.related_alerts.map((item) => <li key={item.id}>{item.summary || item.id}</li>)}</ul></details>}
                </div>
              )}
              {preview.observed_ports.length > 0 && (
                <p>
                  {form.kind === "stop_service"
                    ? "它正在监听的端口："
                    : "近期目标端口："}
                  {preview.observed_ports.join("、")}
                </p>
              )}
              {["restrict_port", "release_port", "limit_rate"].includes(
                form.kind,
              ) && <PortImpact preview={preview} />}
              {preview.warnings.map((w) => (
                <p key={w}>
                  <WarningCircleIcon size={16} />
                  {w}
                </p>
              ))}
            </>
          )}
          {preview.source_protection && <SourceProtectionCard value={preview.source_protection} stale={!!error} choose={!preview.allowed ? choose : undefined} retry={recheck} />}
        </div>
      )}
      <ErrorBox message={error} />
      {uncertain && <p role="status">执行结果需要核验。请先读取最新状态与回执，不重复提交。</p>}
      <div className="dialog-actions">
        <button className="btn subtle" type="button" onClick={close}>
          取消
        </button>
        {!uncertain && preview?.allowed !== false && <button
          className={`btn ${(form.kind === "stop_service" || confirmWords[form.kind]) && preview ? "danger" : "primary"}`}
          disabled={busy}
        >
          {busy
            ? "处理中…"
            : preview
              ? form.kind === "stop_service"
                ? "确认停止服务"
                : confirmWords[form.kind] || "确认执行"
              : "预览影响"}
        </button>}
        {(uncertain || preview?.allowed === false) && <button type="button" className="btn primary" disabled={busy} onClick={recheck}>{busy ? "核验中…" : "重新读取当前状态"}</button>}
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
const confirmWords: Record<string, string> = {
  quarantine_file: "确认隔离文件",
  kill_process: "确认结束进程",
  disable_unit: "确认禁用",
};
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
    return "这是东皇钟更新时解压出来的临时文件，更新结束会自动删除，不是可疑程序";
  if (/ \(deleted\)$/.test(path))
    return "这个程序的文件已经不在磁盘上了，没有文件可隔离";
  if (systemTrees.some((t) => path.startsWith(t)) && !path.startsWith("/dev/shm/"))
    return "这是系统或已安装软件的文件，隔离会让这台机器无法正常工作";
  if (path.startsWith("/etc/")) {
    const inside = etcQuarantinable.find(
      (t) => path.startsWith(t) && !path.slice(t.length).includes("/"),
    );
    if (!inside) return "这里只能隔离定时任务文件和后来加的开机自启单元";
  }
  if (path.split("/").pop() === "authorized_keys" || path.includes("/.ssh/"))
    return "登录密钥文件不能整个隔离，否则会把自己锁在服务器外面";
  return "";
}

// The scanner flags a process for two unrelated reasons, and older records
// stored the same summary for both. Read the path so the title is true whether
// the record is new or old.
function evidenceTitle(e: Event): string {
  if (e.kind === "suspicious_process" && e.path) {
    if (/ \(deleted\)$/.test(e.path)) return "程序的文件已被删除，但进程仍在运行";
    if (/^\/(tmp|var\/tmp|dev\/shm)\//i.test(e.path)) return "程序放在临时目录里运行";
  }
  return kindNames[e.kind] || e.summary;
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
      要停止的服务
      <select
        required
        disabled={locked}
        value={form.asset_id || ""}
        onChange={(e) => update({ asset_id: e.target.value })}
      >
        <option value="">请选择服务</option>
        {form.asset_id && !items.some((a) => a.id === form.asset_id) && (
          <option value={form.asset_id}>已选中的服务（预览时重新核对）</option>
        )}
        {items.map((a) => (
          <option key={a.id} value={a.id}>
            {a.observed_type} · {a.protocol.toUpperCase()} {a.port}
          </option>
        ))}
      </select>
      <small className="help">
        停止后所有人都无法访问它，直到你恢复。SSH、网络等关键服务不能停止。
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
        title="处置中心"
        subtitle="封禁地址、限制端口。先预览影响；临时规则到期解除，永久封禁由管理员解除。"
      >
        {(!summary || summary.emergency?.available || summarySnapshotAt) && (
          <button
            className="btn subtle"
            onClick={() => act({ kind: "stop_service" })}
          >
            停止服务
          </button>
        )}
        <button
          className="btn subtle"
          onClick={() => act({ kind: "restrict_port" })}
        >
          限制端口来源
        </button>
        <button
          className="btn subtle"
          onClick={() => act({ kind: "limit_rate" })}
        >
          按来源限速
        </button>
        <button className="btn primary" onClick={() => act({ kind: "block" })}>
          <PlusIcon />
          手动封禁
        </button>
      </PageTitle>
      <ErrorBox message={error} />
      <div className="cols row">
        {!!summary?.stopped_services?.length && (
          <Panel title="快照中的已停止服务">
            <p className="quiet">截至 {summary.generated_at ? time(summary.generated_at) : "未知时间"} 的总览快照；操作前会重新预览当前状态。</p>
            <StoppedServices items={summary.stopped_services} act={act} />
          </Panel>
        )}
        {!!(
          summary?.remedies?.quarantined.length ||
          summary?.remedies?.disabled_units.length
        ) && (
          <Panel title="快照中的已隔离文件和已禁用自启项" className="spaced">
            <p className="quiet">截至 {summary?.generated_at ? time(summary.generated_at) : "未知时间"} 的总览快照；恢复条件以即时预览为准。</p>
            <Remedies data={summary.remedies!} act={act} />
          </Panel>
        )}
        <Panel title="生效中的端口限制" className="spaced">
          <RestrictionRows
            items={data?.active_port_restrictions || []}
            act={act}
            now={now}
          />
        </Panel>
        <Panel title="生效中的来源限制" action={<a href="#allowlist" className="link-btn">管理 IP 白名单 →</a>}>
          <SourceProtectionList api={api} revision={revision} choose={act} />
        </Panel>
      </div>
      <Panel title="处置回执" className="spaced" action={<a href="#changes" className="link-btn">查看变更记录 →</a>}>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>操作时间</th>
                <th>动作</th>
                <th>对象</th>
                <th>结果</th>
                <th>原因 / 回执</th>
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
                      : a.source || "告警 / 维护状态"}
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
                        ? "已执行"
                        : a.status === "pending"
                          ? "待执行"
                          : a.status === "uncertain"
                            ? "待核实"
                            : "失败"}
                    </Pill>
                  </td>
                  <td>
                    <strong>{a.reason}</strong>
                    <small>{a.detail}</small>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!data?.items.length && (
          <Empty
            title="暂无人工操作"
            detail="这里会记录成功、失败和需要核对的操作结果。"
          />
        )}
        <Pager page={page} total={data?.total || 0} onPage={setPage} />
      </Panel>
    </>
  );
}
