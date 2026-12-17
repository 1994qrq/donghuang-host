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
const sources: Record<string, string> = {
  autonomous: "AI 自主执行",
  confirmed_ai: "AI 建议 · 管理员确认",
  manual: "管理员操作",
  rule: "自动防护规则",
  unknown: "来源未记录",
};
const outcomes: Record<string, string> = {
  applied: "已执行",
  succeeded: "执行器报告成功",
  pending: "已提交 · 结果待确认",
  failed: "执行失败",
  preflight_rejected: "预检未通过 · 未执行",
  no_candidate: "当前软件源无可升级候选",
  not_started: "执行失败 · 未写入",
  failed_unknown: "执行失败 · 影响待核对",
  partial: "未完整恢复",
  restored: "执行器报告已自动恢复",
  uncertain: "结果待核对",
};
const current: Record<string, string> = {
  configured: "原规则仍在策略中",
  released: "原规则已解除",
  expired: "原规则期限已到",
};
const tabs = [
  ["host", "主机处置"],
  ["repairs", "修复执行"],
  ["archive", "修复归档"],
] as const;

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
        title="变更记录"
        subtitle="查看 AI、管理员和防护规则对这台主机做过什么，以及执行之后发生了什么。"
      >
        <button
          className="btn subtle"
          onClick={() => setRefresh((value) => value + 1)}
        >
          刷新记录
        </button>
      </PageTitle>
      <div className="changes-toolbar">
        <nav aria-label="变更记录分类">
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
            操作来源{" "}
            <select
              value={origin}
              onChange={(event) => {
                setOrigin(event.target.value);
                setPage(1);
              }}
            >
              <option value="">全部来源</option>
              <option value="ai">全部 AI 相关</option>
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
            查找处置{" "}
            <input
              type="search"
              maxLength={100}
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="端口、IP、文件路径或回执编号"
            />
          </label>
          <button className="btn subtle" type="submit">
            查找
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
              清除筛选
            </button>
          )}
        </form>
      )}
      <p className="quiet">
        {host
          ? "列出最近 500 条处置回执中的系统操作，以及保留告警中的规则封禁。只采纳建议、标记告警或沿用旧规则，不算新变更。"
          : section === "archive"
            ? "按作业编号分批浏览已归档记录；每页只列执行请求。预检和只读观察不列入。"
            : "按最近登记分批浏览修复作业。失败和未确认的执行也保留；移出近期队列后，可在修复归档中查找。"}
      </p>
      <ErrorBox message={error} />
      {data && (
        <p className="quiet">
          记录读取于 {time(data.captured_at)}
          。此页不探测服务，也不包含在系统终端或其他工具所做的改动。
        </p>
      )}
      {!data && !error && loading && <p role="status">正在读取变更记录…</p>}
      {data && !data.items.length && (
        <Empty
          title={
            host ? "没有符合条件的主机处置记录" : "这一批中没有修复执行记录"
          }
          detail={
            host
              ? "可切换操作来源，或查看修复执行。"
              : "预检不会改变系统。如果还有其他批次，可以继续翻页。"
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
                      ? "告警记录 "
                      : repair
                        ? "作业登记 "
                        : "处置登记 "}
                    {time(item.time)} ·{" "}
                    {sources[item.origin] || sources.unknown}
                  </small>
                  <h2>
                    {repair
                      ? item.kind === "unreadable"
                        ? "作业待核对"
                        : "修复执行"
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
                  {outcomes[item.result] || "结果待核对"}
                </Pill>
              </div>
              {item.current ? (
                <p>
                  <strong>当前记录：</strong>
                  {current[item.current] || "待核对"}
                  {item.current === "configured" &&
                    "；未据此验证公网拦截效果。"}
                </p>
              ) : (
                success && (
                  <p className="quiet">
                    这是当时的执行结果，未复核对象的当前状态。
                  </p>
                )
              )}
              {item.detail && <p>{item.detail}</p>}
              <details>
                <summary>查看依据与回执</summary>
                <dl>
                  <dt>{repair ? "作业编号" : "记录编号"}</dt>
                  <dd>
                    <code>{item.id}</code>
                  </dd>
                  {item.receipt?.reason && (
                    <>
                      <dt>处置原因</dt>
                      <dd>{item.receipt.reason}</dd>
                    </>
                  )}
                  {item.related_receipt && (
                    <>
                      <dt>关联回执</dt>
                      <dd>
                        <code>{item.related_receipt}</code>
                      </dd>
                    </>
                  )}
                  {item.backup_id && (
                    <>
                      <dt>备份编号</dt>
                      <dd>
                        <code>{item.backup_id}</code>
                      </dd>
                    </>
                  )}
                </dl>
                {item.receipt && (
                  <details>
                    <summary>原始处置回执</summary>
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
                    原 AI 对话 →
                  </a>
                )}
                {item.alert_id && (
                  <button
                    className="link-btn"
                    onClick={() => openAlert(item.alert_id!)}
                  >
                    关联告警 →
                  </button>
                )}
                {repair && (
                  <a
                    className="link-btn"
                    href={`#repairs/${encodeURIComponent(item.id)}?from=${section}`}
                  >
                    查看作业、备份与恢复条件 →
                  </a>
                )}
                {item.recovery && !error && (
                  <button
                    className="btn subtle"
                    onClick={() => act(item.recovery!)}
                  >
                    预览解除原规则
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
              作业批次 {page} /{" "}
              {Math.max(1, Math.ceil(data.total / data.limit))} · 本批{" "}
              {data.items.length} 条执行或待核对记录
            </span>
            <div>
              <button
                className="btn subtle"
                disabled={page <= 1}
                onClick={() => setPage(page - 1)}
              >
                上一批
              </button>
              <button
                className="btn subtle"
                disabled={page * data.limit >= data.total}
                onClick={() => setPage(page + 1)}
              >
                下一批
              </button>
            </div>
          </div>
        ))}
    </div>
  );
}
