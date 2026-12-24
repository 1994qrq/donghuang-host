import { tr, labelsForUI } from "./language";
import { recordText } from "./record-text";
import { useState } from "react";
import type { API } from "./api";
import { useResource } from "./api";
import { ErrorBox, Modal, time } from "./components";

export type AuthorityCapability = {
  id: string;
  label: string;
  available: boolean;
  reason?: string;
  recovery?: string;
  executor?: "go_agent" | "root_helper" | "go" | "root" | "none";
};
export type AuthorityManagement = {
  version: number;
  toml: boolean;
  supported_modes?: string[];
  capabilities?: AuthorityCapability[];
  max_days?: number;
};
export type HostGrantForm = {
  mode: "host_all_in";
  ttl_mode: "until_revoked" | "days";
  days?: number;
  max_per_hour: number;
  max_per_day: number;
  max_failures: number;
  max_backup_bytes: number;
  retained_backup_bytes: number;
};
export type AuthorityActivation = {
  state:
    | "queued"
    | "installing"
    | "activating"
    | "active"
    | "failed"
    | "superseded";
  job_id: string;
  mode: string;
  expected_control_revision: string;
  policy_sha256?: string;
  created_at: string;
  updated_at: string;
  detail: string;
};
export type HostCoverage = {
  inventory_generation: number;
  updated_at: string;
  total: number;
  queued: number;
  investigating: number;
  checked: number;
  sampled?: number;
  uninspected: number;
  unsupported: number;
  incomplete: number;
  truncated: number;
  collection_incomplete: boolean;
  detail: string;
};
type HostTask = {
  id: string;
  kind: string;
  label: string;
  state: string;
  priority: number;
  first_seen: string;
  last_seen: string;
  last_checked?: string;
  next_due?: string;
  detail: string;
  last_case_id?: string;
};

export const defaultHostGrantForm = (): HostGrantForm => ({
  mode: "host_all_in",
  ttl_mode: "until_revoked",
  max_per_hour: 2,
  max_per_day: 6,
  max_failures: 2,
  max_backup_bytes: 2 * 2 ** 30,
  retained_backup_bytes: 8 * 2 ** 30,
});

export const hostActivationPending = (value?: AuthorityActivation) =>
  !!value && ["queued", "installing", "activating"].includes(value.state);

export function hostGrantIssue(
  form: HostGrantForm,
  maxDays?: number,
): string | undefined {
  if (form.ttl_mode !== "until_revoked" && form.ttl_mode !== "days")
    return tr("请选择全权授权的有效期。", "Choose a duration for host-wide access.");
  if (
    form.ttl_mode === "days" &&
    (!Number.isInteger(form.days) ||
      !form.days ||
      form.days < 1 ||
      (maxDays !== undefined && form.days > maxDays))
  )
    return maxDays
      ? tr("有效天数须为 1～{0} 的整数。", "Enter a whole number of days from 1 to {0}.", maxDays)
      : tr("请填写有效的授权天数。", "Enter a valid grant duration.");
  for (const [key, maximum, label] of [
    ["max_per_hour", 20, tr("每小时执行上限", "Executions per hour")],
    ["max_per_day", 100, tr("每天执行上限", "Executions per day")],
    ["max_failures", 10, tr("未复核失败熔断次数", "Unreviewed failures before suspension")],
    ["max_backup_bytes", 8 * 2 ** 30, tr("单次备份预算", "Backup per action")],
    ["retained_backup_bytes", 64 * 2 ** 30, tr("保留备份预算", "Retained backups")],
  ] as const) {
    if (
      !Number.isSafeInteger(form[key]) ||
      form[key] < 1 ||
      form[key] > maximum
    )
      return tr("{0}超出允许范围。", "{0} is out of range.", label);
  }
}

export function AuthorityCapabilities({
  items,
}: {
  items?: AuthorityCapability[];
}) {
  return (
    <details className="authority-capabilities">
      <summary>{tr("当前执行能力与恢复边界", "Executor capabilities and recovery limits")}</summary>
      {!items?.length ? (
        <p role="status">
          {tr("执行器尚未返回能力清单，不能据此认定所有动作均可执行。", "No capability list yet. Do not assume all actions are available.")}
        </p>
      ) : (
        <ul>
          {items.map((item) => (
            <li key={item.id}>
              <strong>{item.label || item.id}</strong> ·{" "}
              {item.available ? tr("已接通", "Connected") : tr("暂不可执行", "Unavailable")}
              {item.executor && (
                <small>
                  {" "}
                  ·{" "}
                  {item.executor === "go" || item.executor === "go_agent"
                    ? tr("Go 网络执行器", "Go network executor")
                    : item.executor === "root" ||
                        item.executor === "root_helper"
                      ? tr("root 执行助手", "Privileged helper")
                      : tr("无可用执行器", "No executor")}
                </small>
              )}
              {item.reason && <p>{recordText(item.reason)}</p>}
              {item.recovery && <p>{tr("恢复边界：", "Recovery limits: ")}{recordText(item.recovery)}</p>}
            </li>
          ))}
        </ul>
      )}
      <p className="authority-boundary">
        {tr("包维护：DNF4 / Alinux3 已完成原生验证；APT 原生升级尚未完成验收。", "Package maintenance: native DNF4 on Alinux 3 tested. Native APT upgrades still need verification.")}
      </p>
    </details>
  );
}

export function HostAuthorityDraft({
  form,
  onChange,
  management,
}: {
  form: HostGrantForm;
  onChange: (form: HostGrantForm) => void;
  management?: AuthorityManagement;
}) {
  return (
    <section className="section-card form-stack authority-all-in">
      <h3>{tr("全部交给 AI · 整机自主", "Host-wide AI autonomy")}</h3>
      <p>
        {tr("调查覆盖本机现在和以后新增的业务、运行服务、安装组件及风险目标。整机授权须由 root 交互终端安装；重启服务、停止或恢复容器、文件改写、撤防、隔离和结束进程仍须管理员逐次确认。", "Investigate current and future services, applications, components and risks on this host. Install the grant at a root terminal. Service restarts, container stops or restores, file edits, reversing protections, quarantine and process termination still require individual administrator approval.")}
      </p>
      <p>
        {tr("实际处置取决于当前执行器能力。采集失败、尚未检查或不支持的目标会单独显示，不会算作已经安全。", "Actual actions depend on executor capabilities. Failed, unchecked and unsupported targets are tracked separately and never counted as safe.")}
      </p>
      <label>
        {tr("全权授权有效期", "Host-wide grant duration")}
        <select
          aria-label={tr("全权授权有效期", "Host-wide grant duration")}
          value={form.ttl_mode}
          onChange={(event) => {
            const { days: _days, ...rest } = form;
            onChange(
              event.target.value === "days"
                ? { ...rest, ttl_mode: "days", days: 30 }
                : { ...rest, ttl_mode: "until_revoked" },
            );
          }}
        >
          <option value="until_revoked">{tr("持续有效，直到撤销", "Until revoked")}</option>
          <option value="days">{tr("指定天数", "Set duration")}</option>
        </select>
      </label>
      {form.ttl_mode === "days" && (
        <label>
          {tr("全权授权天数", "Days of host-wide access")}
          <input
            type="number"
            min={1}
            max={management?.max_days}
            value={form.days ?? ""}
            onChange={(event) =>
              onChange({ ...form, days: Number(event.target.value) })
            }
          />
        </label>
      )}
      <AuthorityCapabilities items={management?.capabilities} />
      <details className="authority-options">
        <summary>{tr("执行频率与备份预算", "Execution rate and backup budget")}</summary>
        <p>
          {tr("每小时最多 ", "Up to ")}{form.max_per_hour}{tr(" 次、每天最多 ", " per hour and ")}{form.max_per_day}{" "}
          {tr("次；每项处置仍记录检查、备份和实际结果。", " per day. Each action records checks, backups and the actual outcome.")}
        </p>
        <div className="authority-budget">
          {(
            [
              ["max_per_hour", tr("全权每小时最多执行", "Host-wide hourly limit"), 20, 1],
              ["max_per_day", tr("全权每天最多执行", "Host-wide daily limit"), 100, 1],
              ["max_failures", tr("全权未复核失败熔断次数", "Unreviewed failures before host-wide suspension"), 10, 1],
              ["max_backup_bytes", tr("全权单次备份上限（GiB）", "Host-wide backup per action (GiB)"), 8, 2 ** 30],
              ["retained_backup_bytes", tr("全权保留备份上限（GiB）", "Host-wide retained backups (GiB)"), 64, 2 ** 30],
            ] as const
          ).map(([key, label, maximum, factor]) => (
            <label key={key}>
              {label}
              <input
                type="number"
                min={factor === 1 ? 1 : 0.001}
                step={factor === 1 ? 1 : "any"}
                max={maximum}
                value={form[key] / factor}
                onChange={(event) =>
                  onChange({
                    ...form,
                    [key]: Math.round(Number(event.target.value) * factor),
                  })
                }
              />
            </label>
          ))}
        </div>
      </details>
      <p className="authority-boundary">
        {tr("预览只核对授权控制面和执行条件，不运行业务命令，也不安装授权。控制台确认不能代替 root 终端安装。文件、网络规则、进程终止和软件更新的恢复能力不同，以具体回执为准。", "Preview checks the grant and prerequisites without running application commands or installing the grant. Console confirmation cannot replace root terminal approval. Recovery varies by action. Check the receipt.")}
      </p>
    </section>
  );
}

export function AuthorityActivationStatus({
  activation,
  effectiveEnabled,
}: {
  activation?: AuthorityActivation;
  effectiveEnabled?: boolean;
}) {
  if (!activation || activation.mode !== "host_all_in") return null;
  const labels: Record<string, string> = {
    queued: tr("授权已受理，等待安装", "Grant accepted, awaiting installation"),
    installing: tr("正在安装整机授权", "Installing host-wide grant"),
    activating: tr("授权已安装，正在开启自主运行", "Grant installed, enabling autonomy"),
    active: effectiveEnabled
      ? tr("整机自主运行已开启", "Host-wide autonomy enabled")
      : tr("授权开启步骤已完成，当前运行状态以主页面为准", "Activation complete. Check the main view for current status."),
    failed: tr("授权安装或开启未完成", "Grant or activation incomplete"),
    superseded: tr("本次开启意图已失效，未重新开启自主运行", "Request expired. Autonomy remains off."),
  };
  return (
    <section
      className="section-card form-stack authority-activation"
      role="status"
      aria-live="polite"
      aria-atomic="true"
    >
      <strong>{labels[activation.state] || tr("授权状态待核对", "Check grant status")}</strong>
      <p>{recordText(activation.detail)}</p>
      <small>
        {tr("作业 ", "Job ")}{activation.job_id} · {time(activation.updated_at)}
      </small>
      {hostActivationPending(activation) && (
        <small>
          {tr("关闭页面不会取消已受理的作业；暂停或撤销后不会由旧回执重新开启。", "Closing the page does not cancel accepted jobs. Old receipts cannot reactivate a paused or revoked grant.")}
        </small>
      )}
    </section>
  );
}

const taskLabels: Record<string, string> = labelsForUI(() => ({
  queued: tr("等待调查", "Awaiting investigation"),
  investigating: tr("调查中", "Investigating"),
  checked: tr("已检查", "Checked"),
  sampled: tr("已抽查（未完整覆盖）", "Sampled only"),
  incomplete: tr("检查不完整", "Check incomplete"),
  waiting_evidence: tr("等待证据恢复（不调用模型）", "Waiting for evidence, no model calls"),
  unsupported: tr("暂不支持", "Unsupported"),
  absent: tr("目标已不在当前清单", "No longer in inventory"),
}));
const countLabel = (value: unknown) =>
  typeof value === "number" && Number.isFinite(value) && value >= 0
    ? String(value)
    : tr("待核对", "Review needed");

export function HostCoveragePanel({
  api,
  coverage,
  paused,
}: {
  api: API;
  coverage?: HostCoverage;
  paused: boolean;
}) {
  const [open, setOpen] = useState(false);
  return (
    <section className="section-card form-stack authority-coverage">
      <div className="section-heading">
        <h3>{paused ? tr("暂停前的调查范围", "Scope before pause") : tr("整机动态覆盖", "Host-wide coverage")}</h3>
        <button className="btn subtle" onClick={() => setOpen(true)}>
          {tr("查看调查目标", "View targets")}
        </button>
      </div>
      <p>
        {paused ? tr("自主调查已暂停。仅核对已受理作业的回执，恢复后重新发现调查目标。", "Autonomous investigation paused. Only accepted receipts are checked. Discovery resumes when reactivated.") : tr("新发现的调查目标自动纳入。", "New targets are included automatically. ")}{tr("已抽查不代表完整覆盖，已检查不等于无风险。", " Sampling is partial. A completed check does not establish safety.")}
        {coverage?.updated_at && !coverage.updated_at.startsWith("0001") && tr(" 范围上次变化：{0}。", " Scope changed at {0}.", time(coverage.updated_at))}
      </p>
      {coverage ? (
        <>
          <dl className="authority-coverage-counts">
            {(
              [
                ["total", paused ? tr("上次目标", "Previous targets") : tr("当前目标", "Current targets")],
                ["queued", tr("等待调查", "Awaiting investigation")],
                ["investigating", tr("调查中", "Investigating")],
                ["checked", tr("已检查", "Checked")],
                ["sampled", tr("已抽查（未完整覆盖）", "Sampled only")],
                ["uninspected", tr("尚未检查", "Not checked yet")],
                ["unsupported", tr("暂不支持", "Unsupported")],
                ["incomplete", tr("检查不完整", "Check incomplete")],
              ] as const
            ).map(([key, label]) => (
              <div key={key}>
                <dt>{label}</dt>
                <dd>{countLabel(coverage[key])}</dd>
              </div>
            ))}
          </dl>
          {(coverage.collection_incomplete || coverage.truncated > 0) && (
            <p className="authority-boundary" role="status">
              {coverage.collection_incomplete ? tr("资产采集尚不完整。", "Asset collection incomplete.") : ""}
              {coverage.truncated > 0
                ? tr("任务容量已达上限，{0} 个未纳入的目标仍需核对。", "Capacity reached. Review {0} excluded targets.", coverage.truncated)
                : ""}
            </p>
          )}
          {coverage.detail && <p>{recordText(coverage.detail)}</p>}
          <small>
            {tr("更新于 ", "Updated ")}{time(coverage.updated_at)}{tr(" · 资产代次", " · Inventory revision ")}{" "}
            {countLabel(coverage.inventory_generation)}
          </small>
        </>
      ) : (
        <p role="status">{tr("动态覆盖信息尚未返回，不能认定整机已检查。", "Dynamic coverage unavailable. Full-host checks are unconfirmed.")}</p>
      )}
      {open && <HostTasks api={api} onClose={() => setOpen(false)} />}
    </section>
  );
}

function HostTasks({ api, onClose }: { api: API; onClose: () => void }) {
  const [page, setPage] = useState(1);
  const [state, setState] = useState("");
  const { data, error, loading, retry } = useResource<{
    items: HostTask[];
    total: number;
    page: number;
    limit: number;
    coverage: HostCoverage;
  }>(
    api,
    `/api/v1/autonomy/tasks?page=${page}&limit=25${state ? `&state=${encodeURIComponent(state)}` : ""}`,
  );
  return (
    <Modal
      open
      wide
      title={tr("整机调查目标", "Host-wide targets")}
      description={tr("后台持续发现和调查；目标已检查不等于风险已经消除。", "Discovery and investigation continue in the background. Checked targets may still be at risk.")}
      onOpenChange={(value) => {
        if (!value) onClose();
      }}
    >
      <div className="dialog-body form-stack">
        <label>
          {tr("调查状态", "Investigation status")}
          <select
            aria-label={tr("调查状态", "Investigation status")}
            value={state}
            onChange={(event) => {
              setState(event.target.value);
              setPage(1);
            }}
          >
            <option value="">{tr("全部状态", "All states")}</option>
            {Object.entries(taskLabels).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
        </label>
        <ErrorBox message={error} />
        {error && (
          <button className="btn subtle" onClick={retry}>
            {tr("重试读取调查目标", "Retry target list")}
          </button>
        )}
        {loading && !data && <p role="status">{tr("正在读取调查目标…", "Reading targets…")}</p>}
        {data?.items.map((item) => (
          <section className="section-card form-stack" key={item.id}>
            <strong>{item.label || item.id}</strong>
            <p>
              {taskLabels[item.state] || item.state} · {item.kind}
            </p>
            <p>{recordText(item.detail)}</p>
            <small>
              {tr("最近发现 ", "Last discovered ")}{time(item.last_seen)}
              {item.last_checked
                ? ` · ${item.state === "sampled" ? tr("最近抽查", "Last sampled") : tr("最近检查", "Last checked")} ${time(item.last_checked)}`
                : tr(" · 尚未完成检查", " · Check pending")}
              {item.next_due ? tr(" · 下次计划 {0}", " · Next scheduled check {0}", time(item.next_due)) : ""}
            </small>
          </section>
        ))}
        {data?.total === 0 && <p>{tr("当前筛选下没有任务；这不代表整机没有风险。", "No matching tasks. This does not rule out risks elsewhere.")}</p>}
        <div className="dialog-actions">
          <button
            className="btn subtle"
            disabled={page <= 1 || loading}
            onClick={() => setPage((value) => value - 1)}
          >
            {tr("上一页", "Previous")}
          </button>
          <span>
            {tr("第 ", "Page ")}{page}{tr(" 页 · ", " · ")}{data ? data.total : tr("待核对", "Review needed")}{tr(" 个目标", " targets")}
          </span>
          <button
            className="btn subtle"
            disabled={!data || loading || page * 25 >= data.total}
            onClick={() => setPage((value) => value + 1)}
          >
            {tr("下一页", "Next")}
          </button>
        </div>
      </div>
    </Modal>
  );
}
