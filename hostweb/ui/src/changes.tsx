import { tr, labelsForUI } from "./language";
import { recordText } from "./record-text";
import { useState } from "react";
import { useResource } from "./api";
import {
  actionNames,
  Empty,
  ErrorBox,
  PageTitle,
  Pager,
  Pill,
  time,
} from "./components";
import type { Props } from "./incidents";
import type { Action, ActionRequest, Page } from "./types";
import "./changes.css";

type Change = {
  id: string;
  kind: string;
  time?: string;
  target: string;
  origin: string;
  result: string;
  current?: string;
  related_receipt?: string;
  receipt?: Action;
  recovery?: Partial<ActionRequest>;
  detail?: string;
  conversation_id?: string;
  alert_id?: string;
  backup_id?: string;
};
const sources: Record<string, string> = labelsForUI(() => ({
  autonomous: tr("AI 自主执行", "Autonomous AI"),
  confirmed_ai: tr("AI 建议 · 管理员确认", "AI proposal · Admin confirmation"),
  manual: tr("管理员操作", "Administrator"),
  rule: tr("自动防护规则", "Automatic rule"),
  unknown: tr("来源未记录", "Origin unknown"),
}));
const outcomes: Record<string, string> = labelsForUI(() => ({
  applied: tr("已执行", "Executed"),
  succeeded: tr("执行器报告成功", "Executor reported success"),
  pending: tr("已提交 · 结果待确认", "Submitted · Outcome pending"),
  failed: tr("执行失败", "Execution failed"),
  preflight_rejected: tr("预检未通过 · 未执行", "Preflight failed · No action"),
  no_candidate: tr("当前软件源无可升级候选", "No upgrade candidate in configured repositories"),
  not_started: tr("执行失败 · 未写入", "Failed · Nothing written"),
  failed_unknown: tr("执行失败 · 影响待核对", "Failed · Check impact"),
  partial: tr("未完整恢复", "Partial recovery"),
  restored: tr("执行器报告已自动恢复", "Executor reports automatic recovery"),
  uncertain: tr("结果待核对", "Result unverified"),
}));
const current: Record<string, string> = labelsForUI(() => ({
  configured: tr("原规则仍在策略中", "Original rule still configured"),
  released: tr("原规则已解除", "Original rule removed"),
  expired: tr("原规则期限已到", "Original rule expired"),
}));
const tabs = labelsForUI(() => ([
  ["host", tr("主机处置", "Host actions")],
  ["repairs", tr("修复执行", "Repair jobs")],
  ["archive", tr("修复归档", "Repair archive")],
] as const));

export function ChangesPage({
  api,
  act,
  openAlert,
  revision,
  initialSection,
}: Props & { initialSection?: string }) {
  const section =
    initialSection === "archive" || initialSection === "repairs"
      ? initialSection
      : "host";
  const [origin, setOrigin] = useState("");
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(1);
  const [refresh, setRefresh] = useState(0);
  const host = section === "host";
  const { data, error, loading } = useResource<
    Page<Change> & { captured_at: string }
  >(
    api,
    `/api/v1/changes?section=${section}&origin=${host ? origin : ""}&q=${encodeURIComponent(host ? query : "")}&page=${page}&limit=15`,
    host ? revision + refresh : refresh,
    15000,
  );
  return (
    <div className="fluid-page changes-page">
      <PageTitle
        title={tr("变更记录", "Changes")}
        subtitle={tr("查看 AI、管理员和防护规则对这台主机做过什么，以及执行之后发生了什么。", "Review changes made by AI, administrators and rules, and what happened afterwards.")}
      >
        <button
          className="btn subtle"
          onClick={() => setRefresh((value) => value + 1)}
        >
          {tr("刷新记录", "Refresh records")}
        </button>
      </PageTitle>
      <div className="changes-toolbar">
        <nav aria-label={tr("变更记录分类", "Change categories")}>
          {tabs.map(([id, name]) => (
            <button
              key={id}
              className={`btn ${section === id ? "primary" : "subtle"}`}
              aria-pressed={section === id}
              onClick={() => {
                location.hash = id === "host" ? "changes" : `changes/${id}`;
              }}
            >
              {name}
            </button>
          ))}
        </nav>
        {host && (
          <label>
            {tr("操作来源", "Origin")}{" "}
            <select
              value={origin}
              onChange={(event) => {
                setOrigin(event.target.value);
                setPage(1);
              }}
            >
              <option value="">{tr("全部来源", "All sources")}</option>
              <option value="ai">{tr("全部 AI 相关", "All AI activity")}</option>
              {Object.entries(sources).map(([id, name]) => (
                <option key={id} value={id}>
                  {name}
                </option>
              ))}
            </select>
          </label>
        )}
      </div>
      {host && (
        <form
          className="changes-search"
          onSubmit={(event) => {
            event.preventDefault();
            setQuery(search.trim());
            setPage(1);
          }}
        >
          <label>
            {tr("查找处置", "Find action")}{" "}
            <input
              type="search"
              maxLength={100}
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder={tr("端口、IP、文件路径或回执编号", "Port, IP, path or receipt ID")}
            />
          </label>
          <button className="btn subtle" type="submit">
            {tr("查找", "Search")}
          </button>
          {query && (
            <button
              type="button"
              className="link-btn"
              onClick={() => {
                setSearch("");
                setQuery("");
                setPage(1);
              }}
            >
              {tr("清除筛选", "Reset filters")}
            </button>
          )}
        </form>
      )}
      <p className="quiet">
        {host
          ? tr("列出最近 500 条处置回执中的系统操作，以及保留告警中的规则封禁。只采纳建议、标记告警或沿用旧规则，不算新变更。", "System actions in the last 500 receipts and rule blocks in retained alerts. Recommendations, labels and reused rules are excluded.")
          : section === "archive"
            ? tr("按作业编号分批浏览已归档记录；每页只列执行请求。预检和只读观察不列入。", "Browse archived requests by job ID. Preflights and read-only observations are excluded.")
            : tr("按最近登记分批浏览修复作业。失败和未确认的执行也保留；移出近期队列后，可在修复归档中查找。", "Recent jobs include failed and unconfirmed actions. Older jobs move to the archive.")}
      </p>
      <ErrorBox message={error} />
      {data && (
        <p className="quiet">
          {tr("记录读取于 ", "Read at ")}{time(data.captured_at)}
          {tr("。此页不探测服务，也不包含在系统终端或其他工具所做的改动。", ". No service probes or changes from other tools are included.")}
        </p>
      )}
      {!data && !error && loading && <p role="status">{tr("正在读取变更记录…", "Loading changes…")}</p>}
      {data && !data.items.length && (
        <Empty
          title={
            host ? tr("没有符合条件的主机处置记录", "No matching host actions") : tr("这一批中没有修复执行记录", "No repair executions in this batch")
          }
          detail={
            host
              ? tr("可切换操作来源，或查看修复执行。", "Change the origin filter or view repair jobs.")
              : tr("预检不会改变系统。如果还有其他批次，可以继续翻页。", "Preflights make no changes. Continue to the next batch if available.")
          }
        />
      )}
      <div className="changes-list">
        {data?.items.map((item) => {
          const repair = !host;
          const success = ["applied", "succeeded"].includes(item.result);
          return (
            <article className="change-card" key={`${section}:${item.id}`}>
              <div className="change-heading">
                <div>
                  <small>
                    {item.origin === "rule"
                      ? tr("告警记录 ", "Alert record ")
                      : repair
                        ? tr("作业登记 ", "Job record ")
                        : tr("处置登记 ", "Action record ")}
                    {time(item.time)} ·{" "}
                    {sources[item.origin] || sources.unknown}
                  </small>
                  <h2>
                    {repair
                      ? item.kind === "unreadable"
                        ? tr("作业待核对", "Job pending review")
                        : tr("修复执行", "Repair jobs")
                      : actionNames[item.kind] || item.kind}{" "}
                    <span>{item.target}</span>
                  </h2>
                </div>
                <Pill
                  level={
                    success
                      ? "success"
                      : item.result === "pending"
                        ? "info"
                        : "medium"
                  }
                >
                  {outcomes[item.result] || tr("结果待核对", "Result unverified")}
                </Pill>
              </div>
              {item.current ? (
                <p>
                  <strong>{tr("当前记录：", "Current record: ")}</strong>
                  {current[item.current] || tr("待核对", "Review needed")}
                  {item.current === "configured" &&
                    tr("；未据此验证公网拦截效果。", ". External blocking effectiveness unverified.")}
                </p>
              ) : (
                success && (
                  <p className="quiet">
                    {tr("这是当时的执行结果，未复核对象的当前状态。", "Historical result only. Current state has not been verified.")}
                  </p>
                )
              )}
              {item.detail && <p>{recordText(item.detail)}</p>}
              <details>
                <summary>{tr("查看依据与回执", "View evidence and receipt")}</summary>
                <dl>
                  <dt>{repair ? tr("作业编号", "Job ID") : tr("记录编号", "Record ID")}</dt>
                  <dd>
                    <code>{item.id}</code>
                  </dd>
                  {item.receipt?.reason && (
                    <>
                      <dt>{tr("处置原因", "Reason")}</dt>
                      <dd>{recordText(item.receipt.reason)}</dd>
                    </>
                  )}
                  {item.related_receipt && (
                    <>
                      <dt>{tr("关联回执", "Related receipt")}</dt>
                      <dd>
                        <code>{item.related_receipt}</code>
                      </dd>
                    </>
                  )}
                  {item.backup_id && (
                    <>
                      <dt>{tr("备份编号", "Backup ID")}</dt>
                      <dd>
                        <code>{item.backup_id}</code>
                      </dd>
                    </>
                  )}
                </dl>
                {item.receipt && (
                  <details>
                    <summary>{tr("原始处置回执", "Raw action receipt")}</summary>
                    <pre>{JSON.stringify(item.receipt, null, 2)}</pre>
                  </details>
                )}
              </details>
              <div className="change-links">
                {item.conversation_id && (
                  <a
                    className="link-btn"
                    href={`#chat/${encodeURIComponent(item.conversation_id)}`}
                  >
                    {tr("原 AI 对话 →", "Original AI chat →")}
                  </a>
                )}
                {item.alert_id && (
                  <button
                    className="link-btn"
                    onClick={() => openAlert(item.alert_id!)}
                  >
                    {tr("关联告警 →", "Related alert →")}
                  </button>
                )}
                {repair && (
                  <a
                    className="link-btn"
                    href={`#repairs/${encodeURIComponent(item.id)}?from=${section}`}
                  >
                    {tr("查看作业、备份与恢复条件 →", "View job, backup and recovery requirements →")}
                  </a>
                )}
                {item.recovery && !error && (
                  <button
                    className="btn subtle"
                    onClick={() => act(item.recovery!)}
                  >
                    {tr("预览解除原规则", "Preview removal of original rule")}
                  </button>
                )}
              </div>
            </article>
          );
        })}
      </div>
      {data &&
        (host ? (
          <Pager
            page={page}
            limit={data.limit}
            total={data.total}
            onPage={setPage}
          />
        ) : (
          <div className="pager">
            <span>
              {tr("作业批次 ", "Job batch ")}{page} /{" "}
              {Math.max(1, Math.ceil(data.total / data.limit))}{tr(" · 本批", " · This batch: ")}{" "}
              {tr("{0} 条执行或待核对记录", "{0} actions or pending checks", data.items.length)}
            </span>
            <div>
              <button
                className="btn subtle"
                disabled={page <= 1}
                onClick={() => setPage(page - 1)}
              >
                {tr("上一批", "Previous batch")}
              </button>
              <button
                className="btn subtle"
                disabled={page * data.limit >= data.total}
                onClick={() => setPage(page + 1)}
              >
                {tr("下一批", "Next batch")}
              </button>
            </div>
          </div>
        ))}
    </div>
  );
}
