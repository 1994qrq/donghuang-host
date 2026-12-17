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
    return "请选择全权授权的有效期。";
  if (
    form.ttl_mode === "days" &&
    (!Number.isInteger(form.days) ||
      !form.days ||
      form.days < 1 ||
      (maxDays !== undefined && form.days > maxDays))
  )
    return maxDays
      ? `有效天数须为 1～${maxDays} 的整数。`
      : "请填写有效的授权天数。";
  for (const [key, maximum, label] of [
    ["max_per_hour", 20, "每小时执行上限"],
    ["max_per_day", 100, "每天执行上限"],
    ["max_failures", 10, "未复核失败熔断次数"],
    ["max_backup_bytes", 8 * 2 ** 30, "单次备份预算"],
    ["retained_backup_bytes", 64 * 2 ** 30, "保留备份预算"],
  ] as const) {
    if (
      !Number.isSafeInteger(form[key]) ||
      form[key] < 1 ||
      form[key] > maximum
    )
      return `${label}超出允许范围。`;
  }
}

export function AuthorityCapabilities({
  items,
}: {
  items?: AuthorityCapability[];
}) {
  return (
    <details className="authority-capabilities">
      <summary>当前执行能力与恢复边界</summary>
      {!items?.length ? (
        <p role="status">
          执行器尚未返回能力清单，不能据此认定所有动作均可执行。
        </p>
      ) : (
        <ul>
          {items.map((item) => (
            <li key={item.id}>
              <strong>{item.label || item.id}</strong> ·{" "}
              {item.available ? "已接通" : "暂不可执行"}
              {item.executor && (
                <small>
                  {" "}
                  ·{" "}
                  {item.executor === "go" || item.executor === "go_agent"
                    ? "Go 网络执行器"
                    : item.executor === "root" ||
                        item.executor === "root_helper"
                      ? "root 执行助手"
                      : "无可用执行器"}
                </small>
              )}
              {item.reason && <p>{item.reason}</p>}
              {item.recovery && <p>恢复边界：{item.recovery}</p>}
            </li>
          ))}
        </ul>
      )}
      <p className="authority-boundary">
        包维护：DNF4 / Alinux3 已完成原生验证；APT 原生升级尚未完成验收。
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
      <h3>全部交给 AI · 整机自主</h3>
      <p>
        调查覆盖本机现在和以后新增的业务、运行服务、安装组件及风险目标。整机授权须由 root 交互终端安装；文件改写、撤防、隔离和结束进程仍须管理员逐次确认。
      </p>
      <p>
        实际处置取决于当前执行器能力。采集失败、尚未检查或不支持的目标会单独显示，不会算作已经安全。
      </p>
      <label>
        全权授权有效期
        <select
          aria-label="全权授权有效期"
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
          <option value="until_revoked">持续有效，直到撤销</option>
          <option value="days">指定天数</option>
        </select>
      </label>
      {form.ttl_mode === "days" && (
        <label>
          全权授权天数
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
        <summary>执行频率与备份预算</summary>
        <p>
          每小时最多 {form.max_per_hour} 次、每天最多 {form.max_per_day}{" "}
          次；每项处置仍记录检查、备份和实际结果。
        </p>
        <div className="authority-budget">
          {(
            [
              ["max_per_hour", "全权每小时最多执行", 20, 1],
              ["max_per_day", "全权每天最多执行", 100, 1],
              ["max_failures", "全权未复核失败熔断次数", 10, 1],
              ["max_backup_bytes", "全权单次备份上限（GiB）", 8, 2 ** 30],
              ["retained_backup_bytes", "全权保留备份上限（GiB）", 64, 2 ** 30],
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
        预览只核对授权控制面和执行条件，不运行业务命令，也不安装授权。控制台确认不能代替 root 终端安装。文件、网络规则、进程终止和软件更新的恢复能力不同，以具体回执为准。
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
    queued: "授权已受理，等待安装",
    installing: "正在安装整机授权",
    activating: "授权已安装，正在开启自主运行",
    active: effectiveEnabled
      ? "整机自主运行已开启"
      : "授权开启步骤已完成，当前运行状态以主页面为准",
    failed: "授权安装或开启未完成",
    superseded: "本次开启意图已失效，未重新开启自主运行",
  };
  return (
    <section
      className="section-card form-stack authority-activation"
      role="status"
      aria-live="polite"
      aria-atomic="true"
    >
      <strong>{labels[activation.state] || "授权状态待核对"}</strong>
      <p>{activation.detail}</p>
      <small>
        作业 {activation.job_id} · {time(activation.updated_at)}
      </small>
      {hostActivationPending(activation) && (
        <small>
          关闭页面不会取消已受理的作业；暂停或撤销后不会由旧回执重新开启。
        </small>
      )}
    </section>
  );
}

const taskLabels: Record<string, string> = {
  queued: "等待调查",
  investigating: "调查中",
  checked: "已检查",
  sampled: "已抽查（未完整覆盖）",
  incomplete: "检查不完整",
  waiting_evidence: "等待证据恢复（不调用模型）",
  unsupported: "暂不支持",
  absent: "目标已不在当前清单",
};
const countLabel = (value: unknown) =>
  typeof value === "number" && Number.isFinite(value) && value >= 0
    ? String(value)
    : "待核对";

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
        <h3>{paused ? "暂停前的调查范围" : "整机动态覆盖"}</h3>
        <button className="btn subtle" onClick={() => setOpen(true)}>
          查看调查目标
        </button>
      </div>
      <p>
        {paused ? "自主调查已暂停。仅核对已受理作业的回执，恢复后重新发现调查目标。" : "新发现的调查目标自动纳入。"}已抽查不代表完整覆盖，已检查不等于无风险。
        {coverage?.updated_at && !coverage.updated_at.startsWith("0001") && ` 范围上次变化：${time(coverage.updated_at)}。`}
      </p>
      {coverage ? (
        <>
          <dl className="authority-coverage-counts">
            {(
              [
                ["total", paused ? "上次目标" : "当前目标"],
                ["queued", "等待调查"],
                ["investigating", "调查中"],
                ["checked", "已检查"],
                ["sampled", "已抽查（未完整覆盖）"],
                ["uninspected", "尚未检查"],
                ["unsupported", "暂不支持"],
                ["incomplete", "检查不完整"],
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
              {coverage.collection_incomplete ? "资产采集尚不完整。" : ""}
              {coverage.truncated > 0
                ? `任务容量已达上限，${coverage.truncated} 个未纳入的目标仍需核对。`
                : ""}
            </p>
          )}
          {coverage.detail && <p>{coverage.detail}</p>}
          <small>
            更新于 {time(coverage.updated_at)} · 资产代次{" "}
            {countLabel(coverage.inventory_generation)}
          </small>
        </>
      ) : (
        <p role="status">动态覆盖信息尚未返回，不能认定整机已检查。</p>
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
      title="整机调查目标"
      description="后台持续发现和调查；目标已检查不等于风险已经消除。"
      onOpenChange={(value) => {
        if (!value) onClose();
      }}
    >
      <div className="dialog-body form-stack">
        <label>
          调查状态
          <select
            aria-label="调查状态"
            value={state}
            onChange={(event) => {
              setState(event.target.value);
              setPage(1);
            }}
          >
            <option value="">全部状态</option>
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
            重试读取调查目标
          </button>
        )}
        {loading && !data && <p role="status">正在读取调查目标…</p>}
        {data?.items.map((item) => (
          <section className="section-card form-stack" key={item.id}>
            <strong>{item.label || item.id}</strong>
            <p>
              {taskLabels[item.state] || item.state} · {item.kind}
            </p>
            <p>{item.detail}</p>
            <small>
              最近发现 {time(item.last_seen)}
              {item.last_checked
                ? ` · ${item.state === "sampled" ? "最近抽查" : "最近检查"} ${time(item.last_checked)}`
                : " · 尚未完成检查"}
              {item.next_due ? ` · 下次计划 ${time(item.next_due)}` : ""}
            </small>
          </section>
        ))}
        {data?.total === 0 && <p>当前筛选下没有任务；这不代表整机没有风险。</p>}
        <div className="dialog-actions">
          <button
            className="btn subtle"
            disabled={page <= 1 || loading}
            onClick={() => setPage((value) => value - 1)}
          >
            上一页
          </button>
          <span>
            第 {page} 页 · {data ? data.total : "待核对"} 个目标
          </span>
          <button
            className="btn subtle"
            disabled={!data || loading || page * 25 >= data.total}
            onClick={() => setPage((value) => value + 1)}
          >
            下一页
          </button>
        </div>
      </div>
    </Modal>
  );
}
