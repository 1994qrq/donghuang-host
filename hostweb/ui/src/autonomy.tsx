import { tr, labelsForUI } from "./language";
import { recordText } from "./record-text";
import { useEffect, useState } from "react";
import type { API } from "./api";
import { useResource } from "./api";
import { ErrorBox, Modal, time } from "./components";
import "./autonomy.css";
import { AuthorityWizard, type AuthorizationForm } from "./authority";
import {
  AuthorityActivationStatus,
  AuthorityCapabilities,
  HostCoveragePanel,
  hostActivationPending,
  type AuthorityActivation,
  type AuthorityManagement,
  type HostCoverage,
} from "./authority-all-in";

import { ExecutionBudgetNotice, type ExecutionBudget } from "./execution_status";

type Scope = {
  id: string;
  workspace: string;
  run_as?: string;
  verify_as?: string;
  allow_root_commands?: boolean;
  edit_paths?: string[];
  restart_units?: string[];
  command_rules?: { argv: string[]; run_as?: string }[];
  validators?: { argv: string[] }[];
  health_checks?: { argv: string[] }[];
  containers?: { id: string; image: string }[];
};
type Control = {
  mode?: "host_all_in" | "scoped";
  enabled: boolean;
  revision: string;
  scopes: string[];
  interval_seconds: number;
};
type Case = {
  mode?: string;
  task_id?: string;
  target?: { kind: string; id: string; label: string };
  operation_kind?: "repair" | "action";
  action?: Record<string, unknown>;
  receipt?: Record<string, unknown>;
  id: string;
  scope_id: string;
  created: string;
  updated?: string;
  state: string;
  detail: string;
  conversation_id?: string;
  job_id?: string;
  acknowledged?: string;
  verified: boolean;
  can_close_unknown?: boolean;
  late_receipt_state?: string;
  late_receipt_at?: string;
};
type View = {
  execution_budget?: ExecutionBudget;
  effective_enabled: boolean;
  control: Control;
  authorization: {
    form?: AuthorizationForm;
    management?: AuthorityManagement;
    available: boolean;
    error?: string;
    warning?: string;
    policy_sha256: string;
    policy: {
      mode?: string;
      ttl_mode?: string;
      revision: string;
      expires_at: number | null;
      scopes?: Scope[];
      max_per_hour: number;
      max_per_day: number;
      max_failures: number;
    };
  };
  status: string;
  unknown_observation_count?: number;
  unknown_observation_detail?: string;
  error: string;
  executor_available: boolean;
  activation?: AuthorityActivation;
  coverage?: HostCoverage;
  cases: Case[];
  total: number;
};
const labels: Record<string, string> = labelsForUI(() => ({
  investigating: tr("调查中", "Investigating"),
  submitting: tr("提交执行", "Submit action"),
  submitted: tr("执行器处理中", "Executor busy"),
  succeeded: tr("计划验证通过", "Plan verified"),
  failed: tr("未成功", "Unsuccessful"),
  uncertain: tr("实际状态待核对", "Verify actual state"),
  needs_review: tr("需要处理能力或人工核对", "Needs a capability or manual review"),
  no_action: tr("本轮未执行动作", "No action taken this round"),
  sampled: tr("已抽查（未完整覆盖）", "Sampled only"),
  stopped: tr("已停止", "Stopped"),
  not_submitted: tr("未提交执行", "Not submitted"),
  closed_unknown: tr("按未知结案", "Close as unknown"),
}));

/* The agent's reasons come with and without a full stop. */
function sentence(text: string) {
  return text && text.replace(/[。.]$/, "") + tr("。", ". ");
}

export function AutonomyPanel({
  api,
  revision,
  openReceipt,
}: {
  api: API;
  revision: number;
  openReceipt: (id: string) => void;
}) {
  const [localRevision, setLocalRevision] = useState(0);
  const { data, error, loading } = useResource<View>(
    api,
    "/api/v1/autonomy",
    revision + localRevision,
  );
  const [scopes, setScopes] = useState<string[]>([]);
  const [interval, setIntervalMinutes] = useState(30);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const [confirm, setConfirm] = useState(false);
  const [consentKey, setConsentKey] = useState("");
  const [accepted, setAccepted] = useState(false);
  const [history, setHistory] = useState(false);
  const [authorizationOpen, setAuthorizationOpen] = useState(false);
  const [unknownCase, setUnknownCase] = useState<Case>();
  const [unknownAccepted, setUnknownAccepted] = useState(false);
  const [unknownProblem, setUnknownProblem] = useState("");
  const [unknownBusy, setUnknownBusy] = useState(false);
  const currentUnknown = data?.cases.find(
    (entry) => entry.id === unknownCase?.id,
  );
  const unknownCurrent = !!(
    unknownCase &&
    currentUnknown?.can_close_unknown &&
    currentUnknown.state === "uncertain" &&
    currentUnknown.updated &&
    currentUnknown.updated === unknownCase.updated &&
    currentUnknown.job_id === unknownCase.job_id
  );
  useEffect(() => {
    if (data) {
      setScopes(data.control.scopes || []);
      setIntervalMinutes(
        Math.max(5, Math.round((data.control.interval_seconds || 1800) / 60)),
      );
    }
  }, [data?.control.revision]);
  const policy = data?.authorization.policy;
  const hostMode =
    policy?.mode === "host_all_in" || data?.control.mode === "host_all_in";
  const finishing =
    !data?.control.enabled &&
    data?.cases.some((entry) =>
      ["investigating", "submitting", "submitted"].includes(entry.state),
    );
  useEffect(() => {
    if (loading || !hostActivationPending(data?.activation)) return;
    const timer = setTimeout(
      () => setLocalRevision((value) => value + 1),
      2000,
    );
    return () => clearTimeout(timer);
  }, [data?.activation, localRevision, loading]);
  const available =
    data?.authorization.available && data?.executor_available && !data?.error && !error && !!data.authorization.policy_sha256;
  const currentKey = JSON.stringify([data?.control.revision, data?.authorization.policy_sha256, hostMode, interval, scopes]);
  const canConfirm = available && consentKey === currentKey && !data?.control.enabled && !hostActivationPending(data?.activation);
  const rootCommands = (policy?.scopes || [])
    .filter((s) => scopes.includes(s.id))
    .flatMap((s) => s.command_rules || [])
    .filter((c) => c.run_as === "root").length;
  const save = async (enabled: boolean) => {
    if (!data || (enabled && (!accepted || !canConfirm))) return;
    setBusy(true);
    setProblem("");
    try {
      await api("/api/v1/autonomy", {
        method: "POST",
        body: JSON.stringify({
          enabled,
          confirmed: enabled && accepted,
          policy_sha256: enabled ? data.authorization.policy_sha256 : undefined,
          ...(hostMode ? { mode: "host_all_in" } : { scopes }),
          interval_seconds: interval * 60,
          revision: data.control.revision,
        }),
      });
      setConfirm(false);
      setAccepted(false);
      setLocalRevision((n) => n + 1);
    } catch (e) {
      setProblem(e instanceof Error ? e.message : tr("设置失败", "Settings failed"));
    } finally {
      setBusy(false);
    }
  };
  const acknowledge = async (id: string) => {
    setBusy(true);
    setProblem("");
    try {
      await api(`/api/v1/autonomy/${id}/acknowledge`, {
        method: "POST",
        body: "{}",
      });
      setLocalRevision((n) => n + 1);
    } catch (e) {
      setProblem(e instanceof Error ? e.message : tr("记录失败", "Record failed"));
    } finally {
      setBusy(false);
    }
  };
  const closeUnknown = async () => {
    if (
      !unknownCase ||
      !unknownAccepted ||
      !unknownCurrent ||
      loading ||
      error ||
      unknownBusy
    )
      return;
    setUnknownBusy(true);
    setUnknownProblem("");
    try {
      await api(`/api/v1/autonomy/${unknownCase.id}/close-unknown`, {
        method: "POST",
        body: JSON.stringify({
          confirmed: true,
          job_id: unknownCase.job_id || "",
          updated_at: unknownCase.updated,
        }),
      });
      setUnknownCase(undefined);
      setUnknownAccepted(false);
      setLocalRevision((value) => value + 1);
    } catch (failure) {
      setUnknownProblem(
        failure instanceof Error
          ? failure.message
          : tr("结案结果尚未确认，请核对最新记录。", "Closure unconfirmed. Check the latest record."),
      );
      setUnknownAccepted(false);
      // Refresh the authoritative record; never replay an uncertain POST.
      setLocalRevision((value) => value + 1);
    } finally {
      setUnknownBusy(false);
    }
  };
  // The heading already says that autonomy is off.
  const sameAsHeading = !!data && !data.control.enabled && !finishing && data.status === "自主运行未开启";
  return (
    <section className="section-card form-stack">
      <div className="section-heading">
        <div>
          <h2>{tr("AI 自主防护", "Autonomous AI protection")}</h2>
          <p>{tr("按授权范围调查。执行前核对能力和证据，操作结果以回执为准；暂停不会关闭独立紧急停服。", "Investigate within authorised scopes. Verify capabilities and evidence before acting. Review receipts. Pausing does not disable independent emergency stops.")}</p>
        </div>
        <strong>
          {!data || error || data.error ? tr("自主状态待核实", "Autonomy status unknown") : data.control.enabled && data.execution_budget?.allowed === false ? tr("已授权 · 新自主处置暂缓", "Authorised · New actions paused") : data.effective_enabled
            ? hostMode
              ? tr("整机自主运行已开启", "Host-wide autonomy enabled")
              : tr("自主运行已开启", "Autonomy enabled")
            : data?.control.enabled
              ? tr("已暂停：授权或执行器需核对", "Paused: review grant or executor")
              : finishing
                ? tr("已暂停新任务；已有作业等待收尾回执", "New tasks paused. Waiting for existing receipts.")
                : tr("自主运行未开启", "Autonomy off")}
        </strong>
      </div>
      <ErrorBox message={problem || error || data?.error || ""} />
      {data?.control.enabled && <ExecutionBudgetNotice value={data.execution_budget} />}
      {data?.authorization.warning && (
        <p role="status">{recordText(data.authorization.warning)}</p>
      )}
      <p role="status" aria-live="polite">
        {error ? tr("自主状态读取失败，请重新读取。", "Cannot read autonomy status. Retry.") : data ? sameAsHeading ? "" : recordText(data.status) || tr("尚无调度记录", "No scheduling history") : tr("读取自主运行状态…", "Reading autonomy status…")}
      </p>
      {typeof data?.unknown_observation_count === "number" &&
        data.unknown_observation_count > 0 && (
          <p role="status">
            {tr("历史未知作业后台核对 ", "Background review of unresolved jobs ")}{tr("{0} 条", "{0} records", data.unknown_observation_count)}
            {data.unknown_observation_detail
              ? ` · ${recordText(data.unknown_observation_detail)}`
              : ""}
          </p>
        )}
      <AuthorityActivationStatus
        activation={data?.activation}
        effectiveEnabled={data?.effective_enabled}
      />
      <div className="dialog-actions">
        <button
          className="btn primary"
          disabled={
            !data?.executor_available ||
            data?.authorization.management?.version !== 1
          }
          onClick={() => setAuthorizationOpen(true)}
        >
          {data?.authorization.available
            ? tr("管理 / 续期自主授权", "Manage or renew access")
            : tr("配置授权并开启…", "Configure and enable…")}
        </button>
        <button
          className="btn subtle"
          onClick={() => setLocalRevision((value) => value + 1)}
        >
          {tr("刷新自主状态", "Refresh autonomy")}
        </button>
      </div>
      {data && data.authorization.management?.version !== 1 && (
        <p>{tr("控制台授权需要新版执行器，请先完成主机升级。", "Console authorisation requires an updated executor. Upgrade first.")}</p>
      )}
      {!data ? null : !data.authorization.available ? (
        <p>
          {sentence(recordText(data.authorization.error))}{tr("请先设置并核对授权。整机授权或包含 root 命令的授权只能由服务器管理员在可信终端安装。", "Check grants first. Host-wide grants and grants with root commands require a server administrator at a trusted terminal.")}
        </p>
      ) : (
        <>
          <p>
            {tr("root 授权 ", "Root grant ")}{policy?.revision}{tr(" · 有效至", " · Valid until ")}{" "}
            {policy?.mode === "host_all_in" &&
            policy.ttl_mode === "until_revoked" &&
            policy.expires_at === null
              ? tr("撤销时", "revocation")
              : policy?.expires_at
                ? time(new Date(policy.expires_at * 1000).toISOString())
                : "—"}{" "}
            {tr("· 每小时最多 ", "· At most ")}{policy?.max_per_hour ?? tr("待核实", "Unverified")}{tr(" 次 / 每天最多", " per hour, up to ")}{" "}
            {policy?.max_per_day ?? tr("待核实", "Unverified")}{tr(" 次执行", " actions per day")}
          </p>
          {!!rootCommands && (
            <p>
              <strong>{tr("所选范围包含 ", "Selected scopes contain ")}{rootCommands}{tr(" 条固定 root 命令。", " fixed root commands.")}</strong>
              {tr("开启后会自动执行这些已锁定程序与参数的命令，可能涉及软件升级或业务中断；恢复边界按具体计划记录。", "These locked programs and arguments run automatically once enabled. They can upgrade software or disrupt services. Check each plan’s recovery limits.")}
            </p>
          )}
          {hostMode ? (
            <section className="section-card form-stack">
              <strong>{tr("调查范围：整台主机，包括以后新增的目标", "Scope: entire host, including future targets")}</strong>
              <p>
                {tr("后台持续发现并纳入任务，不需要逐项再授权。不能执行、采集不完整或仍未检查的目标会分别保留状态。", "Discovery and queueing continue automatically. Unavailable, partially collected and unchecked targets are tracked separately.")}
              </p>
              <AuthorityCapabilities
                items={data.authorization.management?.capabilities}
              />
            </section>
          ) : (
            <fieldset
              className="autonomy-scopes"
              disabled={busy || data.control.enabled}
            >
              <legend>{tr("允许自主处理的业务范围", "Authorised application scopes")}</legend>
              {policy?.scopes?.map((scope) => (
                <div className="section-card" key={scope.id}>
                  <label className="check autonomy-scope-label">
                    <input
                      type="checkbox"
                      checked={scopes.includes(scope.id)}
                      onChange={(e) =>
                        setScopes((s) =>
                          e.target.checked
                            ? [...s, scope.id]
                            : s.filter((id) => id !== scope.id),
                        )
                      }
                    />
                    <span>
                      <strong>{scope.id}</strong>
                      <code>{scope.workspace}</code>
                    </span>
                  </label>
                  <p>
                    {tr("文件：", "Files: ")}{scope.edit_paths?.join(tr("、", ", ")) || tr("未授权文件修改", "File edits not granted")}
                    {tr("；重启：", ". Restart: ")}{scope.restart_units?.join(tr("、", ", ")) || tr("无", "None")}
                    {tr("；容器停止：", ". Stop containers: ")}
                    {tr("{0} 个", "{0} items", scope.containers?.length || 0)}
                  </p>
                  <details>
                    <summary>{tr("查看命令、验证与业务对照", "Compare commands, checks and service state")}</summary>
                    <pre className="wrap-anywhere">
                      {JSON.stringify(
                        {
                          commands: scope.command_rules,
                          validators: scope.validators,
                          health_checks: scope.health_checks,
                          containers: scope.containers,
                        },
                        null,
                        2,
                      )}
                    </pre>
                  </details>
                </div>
              ))}
            </fieldset>
          )}
          <label>
            {tr("定期巡查间隔（分钟）", "Scheduled interval (minutes)")}
            <input
              type="number"
              min={5}
              max={1440}
              value={interval}
              disabled={busy || data.control.enabled}
              onChange={(e) => setIntervalMinutes(Number(e.target.value))}
            />
          </label>
          <small>
            {tr("新高风险事件会提前触发调查；同时只运行一件自主任务，模型和执行器各自遵守资源预算。", "High-risk events can trigger early investigation. One autonomous job runs at a time, subject to separate model and executor budgets.")}
          </small>
        </>
      )}
      {hostMode && <HostCoveragePanel api={api} coverage={data?.coverage} paused={data?.control.enabled === false} />}
      <div className="dialog-actions">
        {data?.control.enabled || hostActivationPending(data?.activation) ? (
          <button
            className="btn danger"
            disabled={busy}
            onClick={() => save(false)}
          >
            {!data?.control.enabled && hostActivationPending(data?.activation)
              ? tr("取消本次开启", "Cancel activation")
              : hostMode
                ? tr("暂停整机自主运行", "Pause host-wide autonomy")
                : tr("停止自主运行", "Stop autonomous work")}
          </button>
        ) : (
          <button
            className="btn primary"
            disabled={
              busy ||
              !available ||
              (!hostMode && scopes.length === 0) ||
              hostActivationPending(data?.activation) ||
              interval < 5 ||
              interval > 1440
            }
            onClick={() => {
              setConsentKey(currentKey);
              setAccepted(false);
              setConfirm(true);
            }}
          >
            {hostMode ? tr("核对并恢复整机自主运行…", "Verify and resume host-wide autonomy…") : tr("开启自主运行…", "Enable autonomy…")}
          </button>
        )}
      </div>
      <small>
        {tr("停止后不启动新的修复步骤；已运行命令会完成或超时，当前作业完成验证或恢复。本次修改的文件及已重启的原服务会按恢复条件处理。文件恢复、容器恢复运行和软件降级具有不同边界，按真实回执提供入口。", "No new repair steps start. Running commands finish or time out. Active jobs finish verification or recovery. Changed files and restarted services follow recovery conditions. File, container and package recovery have different limits. Check each receipt.")}
      </small>
      {(hostMode || data?.activation?.mode === "host_all_in") && (
        <small>
          {tr("暂停或取消开启不会撤销已安装的授权；撤销需在“管理 / 续期自主授权”中提交并查看完成回执。", "Pausing or cancelling activation leaves grants installed. Use Manage or renew access to revoke and check the receipt.")}
        </small>
      )}
      <button className="link-btn" onClick={() => setHistory(true)}>
        {tr("查看已归档的自主处理记录", "View archived activity")}
      </button>
      {!!data?.cases.length && (
        <details open>
          <summary>{tr("自主处理记录（最近 ", "Autonomous activity (last ")}{tr("{0} 条）", "{0} records)", data.cases.length)}</summary>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{tr("时间 / 调查起点或范围", "Time / trigger or scope")}</th>
                  <th>{tr("状态与结果", "Status and result")}</th>
                  <th>{tr("证据及复核", "Evidence and review")}</th>
                </tr>
              </thead>
              <tbody>
                {data.cases.map((c) => (
                  <tr key={c.id}>
                    <td>
                      {time(c.created)}
                      <br />
                      {recordText(c.target?.label) || c.scope_id}
                      {c.target && (
                        <small>
                          {c.target.kind} ·{" "}
                          {c.mode === "host_all_in" ? tr("整机自主", "Host-wide") : tr("按范围自主", "Scoped")}
                        </small>
                      )}
                    </td>
                    <td>
                      <strong>{labels[c.state] || c.state}</strong>
                      <p className="wrap-anywhere">{recordText(c.detail)}</p>
                      <LateReceipt record={c} />
                    </td>
                    <td>
                      {c.conversation_id && (
                        <a
                          className="link-btn"
                          href={`#chat/${c.conversation_id}`}
                        >
                          {tr("查看 AI 调查", "View AI investigation")}
                        </a>
                      )}
                      {c.job_id && (
                        <button
                          className="link-btn"
                          onClick={() => openReceipt(c.job_id!)}
                        >
                          {tr("实际处置对象 / 执行回执", "Actual target / receipt")}
                        </button>
                      )}
                      {c.operation_kind === "action" && c.receipt && (
                        <details>
                          <summary>{tr("处置回执与恢复边界", "Action receipt and recovery limits")}</summary>
                          <pre className="wrap-anywhere">
                            {JSON.stringify(c.receipt, null, 2)}
                          </pre>
                        </details>
                      )}
                      {c.state === "uncertain" &&
                        c.can_close_unknown &&
                        c.updated && (
                          <button
                            className="btn subtle"
                            disabled={busy || unknownBusy}
                            onClick={() => {
                              setUnknownCase(c);
                              setUnknownAccepted(false);
                              setUnknownProblem("");
                            }}
                          >
                            {tr("按未知结案…", "Close as unknown…")}
                          </button>
                        )}
                      {c.acknowledged && !c.acknowledged.startsWith("0001") ? (
                        <small>{tr("已阅 ", "Reviewed ")}{time(c.acknowledged)}</small>
                      ) : (
                        <button
                          className="btn subtle"
                          disabled={busy}
                          onClick={() => acknowledge(c.id)}
                        >
                          {tr("认同并标记已阅", "Agree and mark reviewed")}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <small>{tr("“已阅”仅记录管理员复核，不更改执行或验证结果。", "Review records your decision without changing execution or verification results.")}</small>
        </details>
      )}
      {unknownCase && (
        <Modal
          title={tr("按未知结案，不重放", "Close as unknown without replay")}
          description={tr("只结束这条记录的等待；不把未知结果记为执行成功。", "Ends the wait for this record only. Unknown is not recorded as success.")}
          open
          onOpenChange={(open) => {
            if (!open && !unknownBusy) setUnknownCase(undefined);
          }}
        >
          <div className="dialog-body form-stack">
            <p>
              <strong>
                {unknownCase.target?.label || unknownCase.scope_id}
              </strong>{" "}
              · {labels[unknownCase.state] || unknownCase.state}
            </p>
            <p>{recordText(unknownCase.detail)}</p>
            {unknownCase.job_id && <small>{tr("原作业 ", "Original job ")}{unknownCase.job_id}</small>}
            <p>
              {tr("系统会使这条记录的旧执行请求失效，并保留原作业、回执和备份。此操作不会重试或撤销动作，也不代表已恢复业务。", "The old request expires. The job, receipt and backups remain. No retry or reversal occurs. Recovery is unconfirmed.")}
            </p>
            <p>
              {tr("结案仅解除这条记录的等待，不清除执行器失败账本，也不保证恢复全部执行额度。若仍因失败预算暂停，请在“管理 / 续期自主授权”中复核现有失败记录。", "Closing this record does not clear failures or restore all capacity. If paused for failures, review the failure history in Manage or renew access.")}
            </p>
            <ErrorBox
              message={
                unknownProblem ||
                error ||
                (!loading && !unknownCurrent
                  ? tr("记录状态已经变化，请关闭此窗口并核对最新记录；本次确认不会继续提交。", "Record changed. Close and check again. Nothing will be submitted.")
                  : "")
              }
            />
            <label className="check">
              <input
                type="checkbox"
                checked={unknownAccepted}
                disabled={unknownBusy || loading || !unknownCurrent || !!error}
                onChange={(event) => setUnknownAccepted(event.target.checked)}
              />
              {tr("我已核对现有证据，按未知状态结案，不重放此动作。", "I reviewed the evidence. Close as unknown without replaying the action.")}
            </label>
            <div className="dialog-actions">
              <button
                className="btn subtle"
                disabled={unknownBusy}
                onClick={() => setUnknownCase(undefined)}
              >
                {tr("保留等待", "Keep waiting")}
              </button>
              <button
                className="btn primary"
                disabled={
                  unknownBusy ||
                  busy ||
                  loading ||
                  !!error ||
                  !unknownCurrent ||
                  !unknownAccepted
                }
                onClick={() => void closeUnknown()}
              >
                {unknownBusy ? tr("正在记录结案…", "Recording closure…") : tr("确认按未知结案", "Confirm closure as unknown")}
              </button>
            </div>
          </div>
        </Modal>
      )}
      {confirm && (
        <Modal
          title={tr("开启授权范围内的自主防护", "Enable autonomous protection within granted scopes")}
          description={tr("核对本次生效的范围、可能中断的业务和无法撤销的影响。", "Check the scope, possible service disruption and irreversible effects.")}
          open
          onOpenChange={setConfirm}
        >
          <div className="dialog-body form-stack">
            <p>
              {tr("开启范围：", "Enable for: ")}<strong>{hostMode ? tr("整机及新发现的调查目标", "Entire host and newly discovered targets") : scopes.join(tr("、", ", "))}</strong>{tr(" · 巡查间隔 ", " · Interval ")}{tr("{0} 分钟", "{0} minutes", interval)}
            </p>
            {hostMode ? <>
              <p>{tr("授权版本 ", "Grant revision ")}{policy?.revision}{tr("。仅可依据证据临时封禁来源、维护已安装的软件包。服务重启和容器处置须单独确认。升级脚本仍可能中断业务，不保证降级。", ". Temporary source blocks and installed package upgrades only. Service restarts and container actions require separate approval. Package scripts may interrupt service. Downgrades are not guaranteed.")}</p>
              <p>{tr("整机自主不会自动改写文件、撤防、隔离文件或结束进程。独立紧急停服仍以设置页的授权为准。", "Host-wide autonomy cannot automatically edit files, lift protections, quarantine files or terminate processes. Emergency stops have separate settings.")}</p>
            </> : <p>
              {tr("AI 可以修改这些范围内的文件、运行已授权命令及重启指定服务；命令和重启可能中断业务。可恢复的文件计划在验证失败时尝试恢复；软件升级、数据库操作或外部命令不承诺通用回滚。容器停止是遏制措施。", "AI may edit authorised files, run approved commands and restart listed services. These actions can interrupt service. Eligible files may be restored on failed verification. Upgrades, database and external operations offer no general rollback. Container stops are for containment.")}
            </p>}
            {!canConfirm && <p role="alert">{tr("授权或运行状态已变化，请取消后重新核对。", "Grant or runtime status changed. Cancel and verify again.")}</p>}
            {problem && <ErrorBox message={problem}/>}
            <label>
              <input
                type="checkbox"
                checked={accepted}
                onChange={(e) => setAccepted(e.target.checked)}
              />
              {tr("我已核对 root 授权范围和恢复边界，同意开启后持续自主执行，并查看处理记录。", "I reviewed root permissions and recovery limits. I consent to ongoing autonomous execution and will review the records.")}
            </label>
            <div className="dialog-actions">
              <button className="btn subtle" onClick={() => setConfirm(false)}>
                {tr("取消", "Cancel")}
              </button>
              <button
                className="btn danger"
                disabled={!accepted || busy || !canConfirm}
                onClick={() => save(true)}
              >
                {tr("确认开启自主运行", "Confirm activation")}
              </button>
            </div>
          </div>
        </Modal>
      )}
      {authorizationOpen && (
        <AuthorityWizard
          api={api}
          initial={data?.authorization.form}
          toml={data?.authorization.management?.toml}
          management={data?.authorization.management}
          controlRevision={data?.control.revision}
          activation={data?.activation}
          effectiveEnabled={data?.effective_enabled}
          onClose={() => {
            setAuthorizationOpen(false);
            setLocalRevision((n) => n + 1);
          }}
          onChanged={() => setLocalRevision((n) => n + 1)}
        />
      )}
      {history && (
        <AutonomyHistory
          api={api}
          close={() => setHistory(false)}
          openReceipt={(id) => {
            setHistory(false);
            openReceipt(id);
          }}
        />
      )}
    </section>
  );
}

function LateReceipt({ record }: { record: Case }) {
  if (record.state !== "closed_unknown" || !record.late_receipt_state) return null;
  const states: Record<string, string> = {
    succeeded: tr("成功回执", "Success receipt"),
    failed: tr("失败回执", "Failure receipt"),
    applied: tr("已执行回执", "Execution receipt"),
  };
  return (
    <p className="authority-boundary" role="status">
      {tr("结案后收到迟到回执：", "Late receipt after closure: ")}
      {states[record.late_receipt_state] || tr("状态待核对", "Status unverified")}
      {record.late_receipt_at ? ` · ${time(record.late_receipt_at)}` : ""}{tr("。 保留“按未知结案”状态，请结合执行回执复核实际效果。", ". Closed as unknown. Review the receipt to confirm the actual effect.")}
    </p>
  );
}

function AutonomyHistory({
  api,
  close,
  openReceipt,
}: {
  api: API;
  close: () => void;
  openReceipt: (id: string) => void;
}) {
  const [page, setPage] = useState(1);
  const { data, error } = useResource<{ items: Case[]; total: number }>(
    api,
    `/api/v1/autonomy/history?page=${page}&limit=20`,
    0,
  );
  return (
    <Modal
      title={tr("自主处理历史", "Autonomous history")}
      description={tr("归档保留原执行结果；按归档时间倒序展示。", "Archived results retain their original status, newest archive first.")}
      open
      wide
      onOpenChange={(value) => {
        if (!value) close();
      }}
    >
      <div className="dialog-body form-stack">
        <ErrorBox message={error} />
        {data?.items.map((c) => (
          <section key={c.id} className="section-card">
            <h3>
              {recordText(c.target?.label) || c.scope_id} · {labels[c.state] || c.state}
            </h3>
            <small>{time(c.created)}</small>
            <p>{recordText(c.detail)}</p>
            <LateReceipt record={c} />
            {c.job_id && (
              <button
                className="link-btn"
                onClick={() => openReceipt(c.job_id!)}
              >
                {tr("实际处置对象 / 执行回执", "Actual target / receipt")}
              </button>
            )}
            {c.operation_kind === "action" && c.receipt && (
              <details>
                <summary>{tr("处置回执与恢复边界", "Action receipt and recovery limits")}</summary>
                <pre className="wrap-anywhere">
                  {JSON.stringify(c.receipt, null, 2)}
                </pre>
              </details>
            )}
          </section>
        ))}
        {data?.total === 0 && <p>{tr("尚无归档记录，最近的任务显示在主列表中。", "No archives yet. Recent tasks are in the main list.")}</p>}
        <div className="dialog-actions">
          <button
            className="btn subtle"
            disabled={page <= 1}
            onClick={() => setPage((p) => p - 1)}
          >
            {tr("上一页", "Previous")}
          </button>
          <span>
            {tr("第 ", "Page ")}{page}{tr(" 页 · ", " · ")}{tr("{0} 条", "{0} records", data?.total || 0)}
          </span>
          <button
            className="btn subtle"
            disabled={!data || page * 20 >= data.total}
            onClick={() => setPage((p) => p + 1)}
          >
            {tr("下一页", "Next")}
          </button>
        </div>
      </div>
    </Modal>
  );
}
