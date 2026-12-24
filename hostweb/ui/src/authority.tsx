import { tr } from "./language";
import { recordText } from "./record-text";
import { useEffect, useRef, useState } from "react";
import type { API } from "./api";
import { ErrorBox, Modal, time } from "./components";
import { GuidedAuthority, type GuidedSelection } from "./authority-guided";
import {
  AuthorityActivationStatus,
  AuthorityCapabilities,
  HostAuthorityDraft,
  defaultHostGrantForm,
  hostActivationPending,
  hostGrantIssue,
  type AuthorityActivation,
  type AuthorityManagement,
  type HostGrantForm,
} from "./authority-all-in";

type Command = {
  argv: string[];
  cwd: string;
  timeout_seconds: number;
  expect_stdout?: string;
  run_as?: string;
};
export type Check = {
  kind: string;
  path?: string;
  address?: string;
  port?: number;
  url?: string;
  status?: number;
  contains?: string;
  unit?: string;
  timeout_seconds?: number;
  workspace?: string;
  executable?: string;
  module_type?: "commonjs" | "module";
};
export type GrantScope = {
  id: string;
  label: string;
  workspace: string;
  edit_paths: string[];
  backup_paths: string[];
  restart_units: string[];
  run_as: string;
  verify_as: string;
  allow_root_commands: boolean;
  command_rules: Command[];
  validator_commands: Command[];
  health_commands: Command[];
  pinned_inputs: string[];
  checks: Check[];
  health_checks: Check[];
  container_ids: string[];
  containers?: { id: string; image: string }[];
};
export type GrantForm = {
  scopes: GrantScope[];
  days: number;
  max_per_hour: number;
  max_per_day: number;
  max_failures: number;
  max_backup_bytes: number;
  retained_backup_bytes: number;
};
export type AuthorizationForm = GrantForm | HostGrantForm;
const isHostForm = (form?: AuthorizationForm): form is HostGrantForm =>
  !!form && "mode" in form && form.mode === "host_all_in";
type Failure = {
  job_id: string;
  scope_id: string;
  state: string;
  time: number;
};
type Receipt = {
  state: string;
  error?: string;
  warning?: string;
  detail?: string;
  preview_id?: string;
  preview_sha256?: string;
  expires_at?: number;
  mode?: string;
  declaration?: { version: string; sha256: string; text: string };
  policy?: {
    mode?: string;
    ttl_mode?: string;
    scopes?: GrantScope[];
    expires_at: number | null;
    max_per_hour: number;
    max_per_day: number;
  };
  reports?: {
    scope_id: string;
    trial_results: { passed: boolean; category: string; run_as: string }[];
  }[];
  unresolved_failures?: Failure[];
  recovery_boundary?: string;
  installed?: boolean;
  revoked?: boolean;
  policy_sha256?: string;
  scopes?: string[];
};
type Job = {
  id: string;
  operation: string;
  receipt: Receipt;
  activation?: AuthorityActivation;
};
type JobView = {
  job?: Job;
  pending: boolean;
  job_error?: string;
  activation?: AuthorityActivation;
  authorization?: {
    management?: {
      unresolved_failures?: Failure[];
      transaction?: { pending?: unknown };
    };
  };
};
const lines = (s: string) =>
  s
    .split("\n")
    .map((x) => x.trim())
    .filter(Boolean);
const newScope = (n: number): GrantScope => ({
  id: `scope-${n}`,
  label: "",
  workspace: "",
  edit_paths: [],
  backup_paths: [],
  restart_units: [],
  run_as: "donghuang-repair",
  verify_as: "donghuang-verify",
  allow_root_commands: false,
  command_rules: [],
  validator_commands: [],
  health_commands: [],
  pinned_inputs: [],
  checks: [],
  health_checks: [],
  container_ids: [],
});
const defaultForm = (): GrantForm => ({
  scopes: [newScope(1)],
  days: 30,
  max_per_hour: 2,
  max_per_day: 6,
  max_failures: 2,
  max_backup_bytes: 2 * 2 ** 30,
  retained_backup_bytes: 8 * 2 ** 30,
});

type FormIssue = { message: string; target?: string };
const absolutePath = (value: string) =>
  value.startsWith("/") &&
  value.length > 1 &&
  !value.endsWith("/") &&
  !value.includes("//") &&
  !/[\\\x00]/.test(value) &&
  !value.split("/").some((part) => part === "." || part === "..");
const within = (value: string, root: string) =>
  value === root || value.startsWith(root + "/");
export function authorityFormIssue(form: GrantForm): FormIssue | undefined {
  if (!form.scopes.length)
    return { message: tr("请先选择业务，并勾选至少一个允许修改的文件。", "Choose an application and at least one editable file.") };
  if (form.scopes.length > 32) return { message: tr("最多配置 32 个业务范围。", "Up to 32 application scopes.") };
  for (let i = 0; i < form.scopes.length; i++) {
    const scope = form.scopes[i];
    const name = tr("业务范围 {0}{1}", "Application scope {0}{1}", i + 1, scope.label ? tr("「{0}」", " “{0}”", scope.label) : "");
    if (!scope.label.trim() || scope.label.length > 80)
      return {
        message: tr("{0}：请填写 1～80 字的范围名称。", "{0}: Enter a scope name of 1–80 characters.", name),
        target: `authority-label-${i}`,
      };
    if (!absolutePath(scope.workspace))
      return {
        message: tr("{0}：请填写实际业务目录的绝对路径，例如 /srv/orders；不能留空或包含 ..。", "{0}: Enter an absolute application path such as /srv/orders without .. components.", name),
        target: `authority-workspace-${i}`,
      };
    if (
      !scope.edit_paths.length &&
      !scope.command_rules.length &&
      !scope.restart_units.length &&
      !scope.container_ids.length
    )
      return {
        message: tr("{0}：还没有选择可执行的动作，请选择允许修改的文件或在高级配置中明确动作。", "{0}: Choose editable files or specify actions in advanced settings.", name),
      };
    for (const [label, paths] of [
      [tr("修改路径", "Edit paths"), scope.edit_paths],
      [tr("备份路径", "Backup paths"), scope.backup_paths],
    ] as const) {
      if (
        paths.some(
          (value) => !absolutePath(value) || !within(value, scope.workspace),
        )
      )
        return { message: tr("{0}：{1}必须是业务目录内的绝对路径。", "{0}: {1} must use absolute paths inside the application directory.", name, label) };
      if (paths.length > 32 || new Set(paths).size !== paths.length)
        return { message: tr("{0}：{1}最多 32 项，且不能重复。", "{0}: {1} accepts up to 32 distinct entries.", name, label) };
    }
    const mutates =
      scope.edit_paths.length ||
      scope.command_rules.length ||
      scope.restart_units.length;
    if (mutates && !scope.checks.length && !scope.validator_commands.length)
      return {
        message: tr("{0}：请添加配置校验，或选择可自动生成校验的已发现业务。", "{0}: Add configuration validation or choose a discovered app with automatic checks.", name),
      };
    if (mutates && !scope.health_checks.length && !scope.health_commands.length)
      return {
        message: tr("{0}：请添加正常业务检查，例如实际监听的本机端口。", "{0}: Add a service check, such as a listening local port.", name),
      };
    if (
      (scope.command_rules.length || scope.restart_units.length) &&
      !scope.backup_paths.length &&
      !scope.edit_paths.length
    )
      return { message: tr("{0}：命令或重启授权必须选择可备份的业务文件。", "{0}: Commands and restarts require application files to back up.", name) };
    for (const check of scope.checks) {
      if (
        !check.path ||
        !absolutePath(check.path) ||
        !within(check.path, scope.workspace)
      )
        return {
          message: tr("{0}：配置校验需要业务目录内的具体文件绝对路径。", "{0}: Validation needs an absolute file path inside the application directory.", name),
        };
    }
    for (const check of scope.health_checks) {
      if (
        check.kind === "tcp" &&
        (!Number.isInteger(check.port) ||
          !check.port ||
          check.port < 1 ||
          check.port > 65535)
      )
        return { message: tr("{0}：本机端口必须为 1～65535 的整数。", "{0}: Local port must be an integer from 1 to 65535.", name) };
      if (check.kind === "http" && !check.url?.trim())
        return { message: tr("{0}：请填写本机 HTTP 健康检查地址。", "{0}: Enter a local HTTP health URL.", name) };
      if (check.kind === "systemd" && !check.unit?.endsWith(".service"))
        return { message: tr("{0}：服务检查需要完整的 .service 单元名。", "{0}: Enter the full .service unit name.", name) };
    }
  }
  for (const [key, max, label] of [
    [
      "days",
      form.scopes.some((s) => s.allow_root_commands) ? 7 : 30,
      tr("有效天数", "Days valid"),
    ],
    ["max_per_hour", 20, tr("每小时执行上限", "Executions per hour")],
    ["max_per_day", 100, tr("每天执行上限", "Executions per day")],
    ["max_failures", 10, tr("失败熔断次数", "Failures before suspension")],
  ] as const) {
    if (!Number.isInteger(form[key]) || form[key] < 1 || form[key] > max)
      return { message: tr("{0}须为 1～{1} 的整数。", "{0} must be an integer from 1 to {1}.", label, max) };
  }
  return undefined;
}

function ListField({
  label,
  values,
  set,
  hint,
}: {
  label: string;
  values: string[];
  set: (v: string[]) => void;
  hint?: string;
}) {
  // Preserve trailing newlines while typing; normalize only on blur.
  const [text, setText] = useState(values.join("\n"));
  useEffect(() => {
    if (lines(text).join("\n") !== values.join("\n"))
      setText(values.join("\n"));
  }, [values.join("\n")]);
  return (
    <label>
      {label}
      <textarea
        aria-label={label}
        rows={2}
        value={text}
        onChange={(e) => {
          setText(e.target.value);
          set(lines(e.target.value));
        }}
      />
      {hint && <small>{hint}</small>}
    </label>
  );
}
function Commands({
  title,
  commands,
  set,
  mutation = false,
  rootAllowed = false,
}: {
  title: string;
  commands: Command[];
  set: (v: Command[]) => void;
  mutation?: boolean;
  rootAllowed?: boolean;
}) {
  return (
    <fieldset className="form-stack">
      <legend>{title}</legend>
      {commands.map((c, i) => {
        const change = (patch: Partial<Command>) =>
          set(commands.map((v, j) => (j === i ? { ...v, ...patch } : v)));
        return (
          <div className="section-card form-stack" key={i}>
            <ListField
              label={tr("完整程序及固定参数（每行一项）", "Program and fixed arguments, one per line")}
              values={c.argv}
              set={(argv) => change({ argv })}
              hint={tr("第一行是程序绝对路径，后续每行是一个参数。不会经过 Shell 解释。", "Enter the absolute executable path first, then each argument on its own line. No shell interpretation.")}
            />
            <label>
              {tr("独立工作目录", "Working directory")}
              <input
                value={c.cwd}
                onChange={(e) => change({ cwd: e.target.value })}
              />
            </label>
            <label>
              {tr("超时（秒）", "Timeout (seconds)")}
              <input
                type="number"
                min={1}
                max={mutation ? 1800 : 30}
                value={c.timeout_seconds}
                onChange={(e) =>
                  change({ timeout_seconds: Number(e.target.value) })
                }
              />
            </label>
            {!mutation && (
              <label>
                {tr("预期输出片段（可选）", "Expected output snippet (optional)")}
                <input
                  value={c.expect_stdout || ""}
                  onChange={(e) =>
                    change({ expect_stdout: e.target.value || undefined })
                  }
                />
              </label>
            )}
            {mutation && (
              <label>
                {tr("执行身份", "Run as")}
                <select
                  value={c.run_as || ""}
                  onChange={(e) =>
                    change({ run_as: e.target.value || undefined })
                  }
                >
                  <option value="">{tr("范围中的非 root 命令账户", "Non-root account for this scope")}</option>
                  {rootAllowed && (
                    <option value="root">{tr("root（明确授权的固定命令）", "Root (explicitly approved fixed command)")}</option>
                  )}
                </select>
              </label>
            )}
            <button
              type="button"
              className="btn subtle"
              onClick={() => set(commands.filter((_, j) => j !== i))}
            >
              {tr("删除这条命令", "Remove command")}
            </button>
          </div>
        );
      })}
      <button
        type="button"
        className="btn subtle"
        onClick={() =>
          set([
            ...commands,
            { argv: [], cwd: "", timeout_seconds: mutation ? 60 : 10 },
          ])
        }
      >
        {tr("添加", "Add ")}{title}
      </button>
    </fieldset>
  );
}
function Checks({
  title,
  checks,
  set,
  syntax,
  toml,
}: {
  title: string;
  checks: Check[];
  set: (v: Check[]) => void;
  syntax?: boolean;
  toml?: boolean;
}) {
  return (
    <fieldset className="form-stack">
      <legend>{title}</legend>
      {checks.map((c, i) => {
        const change = (patch: Partial<Check>) =>
          set(checks.map((v, j) => (j === i ? { ...v, ...patch } : v)));
        return (
          <div className="section-card form-stack" key={i}>
            <label>
              {tr("检查类型", "Check type")}
              <select
                value={c.kind}
                onChange={(e) =>
                  set(
                    checks.map((v, j) =>
                      j === i
                        ? { kind: e.target.value, timeout_seconds: 5 }
                        : v,
                    ),
                  )
                }
              >
                {syntax ? (
                  <>
                    <option value="json">{tr("JSON 语法", "JSON syntax")}</option>
                    {toml && <option value="toml">{tr("TOML 语法", "TOML syntax")}</option>}
                    {c.kind === "python_ast" && (
                      <option value="python_ast">
                        {tr("Python 语法（已发现业务）", "Python syntax (discovered app)")}
                      </option>
                    )}
                    {c.kind === "node_syntax" && (
                      <option value="node_syntax">
                        {tr("Node 语法（已发现业务）", "Node syntax (discovered app)")}
                      </option>
                    )}
                  </>
                ) : (
                  <>
                    <option value="tcp">{tr("本机 TCP 端口可连接", "Local TCP connection")}</option>
                    <option value="http">{tr("本机 HTTP 健康响应", "Local HTTP health response")}</option>
                    <option value="systemd">{tr("systemd 服务运行中", "Active systemd service")}</option>
                  </>
                )}
              </select>
            </label>
            {syntax && (
              <label>
                {tr("要校验的业务文件", "File to validate")}
                <input
                  value={c.path || ""}
                  onChange={(e) => change({ path: e.target.value })}
                  placeholder={tr("具体文件的绝对路径", "Absolute file path")}
                />
              </label>
            )}
            {(c.kind === "python_ast" || c.kind === "node_syntax") && (
              <p>
                {tr("此检查由业务识别生成，仅解析源码，不执行代码。", "Generated by discovery. Parses source without running it.")}
                {c.executable && (
                  <>
                    {" "}
                    {tr("校验程序：", "Validator: ")}<code>{c.executable}</code>{tr("。", ".")}
                  </>
                )}
                {c.module_type && <>{tr(" 模块格式：", " Module format: ")}{c.module_type}{tr("。", ".")}</>}
              </p>
            )}
            {c.kind === "tcp" && (
              <>
                <label>
                  {tr("本机地址", "Local address")}
                  <select
                    value={c.address || "127.0.0.1"}
                    onChange={(e) => change({ address: e.target.value })}
                  >
                    <option>127.0.0.1</option>
                    <option>::1</option>
                  </select>
                </label>
                <label>
                  {tr("端口", "Port")}
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={c.port || ""}
                    onChange={(e) => change({ port: Number(e.target.value) })}
                  />
                </label>
              </>
            )}
            {c.kind === "http" && (
              <>
                <label>
                  {tr("本机健康地址", "Local health URL")}
                  <input
                    value={c.url || ""}
                    onChange={(e) => change({ url: e.target.value })}
                    placeholder={tr("http://127.0.0.1:端口/health", "http://127.0.0.1:PORT/health")}
                  />
                </label>
                <label>
                  {tr("预期 2xx 状态码", "Expected 2xx status")}
                  <input
                    type="number"
                    min={200}
                    max={299}
                    value={c.status || 200}
                    onChange={(e) => change({ status: Number(e.target.value) })}
                  />
                </label>
                <label>
                  {tr("响应应包含（可选）", "Response should contain (optional)")}
                  <input
                    value={c.contains || ""}
                    onChange={(e) => change({ contains: e.target.value })}
                  />
                </label>
              </>
            )}
            {c.kind === "systemd" && (
              <label>
                {tr("服务单元", "Service unit")}
                <input
                  value={c.unit || ""}
                  onChange={(e) => change({ unit: e.target.value })}
                  placeholder="my-app.service"
                />
              </label>
            )}
            <button
              type="button"
              className="btn subtle"
              onClick={() => set(checks.filter((_, j) => j !== i))}
            >
              {tr("删除这项检查", "Remove check")}
            </button>
          </div>
        );
      })}
      <button
        type="button"
        className="btn subtle"
        onClick={() =>
          set([
            ...checks,
            { kind: syntax ? "json" : "tcp", timeout_seconds: 5 },
          ])
        }
      >
        {tr("添加", "Add ")}{title}
      </button>
    </fieldset>
  );
}

export function AuthorityWizard({
  api,
  initial,
  toml,
  management,
  controlRevision = "",
  activation: initialActivation,
  effectiveEnabled,
  onClose,
  onChanged,
}: {
  api: API;
  initial?: AuthorizationForm;
  toml?: boolean;
  management?: AuthorityManagement;
  controlRevision?: string;
  activation?: AuthorityActivation;
  effectiveEnabled?: boolean;
  onClose: () => void;
  onChanged: () => void;
}) {
  const [form, setForm] = useState<GrantForm>(() =>
    initial && !isHostForm(initial) && initial.scopes.length
      ? structuredClone(initial)
      : defaultForm(),
  );
  const [guided, setGuided] = useState(
    !(initial && !isHostForm(initial) && initial.scopes.length),
  );
  const [hostMode, setHostMode] = useState(isHostForm(initial));
  const [hostForm, setHostForm] = useState<HostGrantForm>(() =>
    isHostForm(initial) ? structuredClone(initial) : defaultHostGrantForm(),
  );
  const [hostConfirmed, setHostConfirmed] = useState(false);
  const [activation, setActivation] = useState(initialActivation);
  const hostSupported =
    management?.supported_modes?.includes("host_all_in") === true;
  const [guidedBudget, setGuidedBudget] = useState<GrantForm>(defaultForm);
  const [guidedSelection, setGuidedSelection] = useState<GuidedSelection>({
    id: "",
    paths: [],
  });
  const [guidedScope, setGuidedScope] = useState<GrantScope>();
  const [formIssue, setFormIssue] = useState<FormIssue>();
  const [job, setJob] = useState<Job>();
  const [editing, setEditing] = useState(
    !!initial && (isHostForm(initial) || initial.scopes.length > 0),
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [readError, setReadError] = useState("");
  const [unresolvedFailures, setUnresolvedFailures] = useState(0);
  const [transactionPending, setTransactionPending] = useState(false);
  // A terminal receipt returned on first open is history, not a validation of
  // this draft. Recovered in-flight jobs remain active in this modal even when
  // they finish with an error, just like jobs explicitly submitted here.
  const sessionJobs = useRef(new Set<string>());
  const [checksConfirmed, setChecksConfirmed] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const [rootConfirmed, setRootConfirmed] = useState(false);
  const [reviewed, setReviewed] = useState<string[]>([]);
  const [enable, setEnable] = useState(true);
  const [enableError, setEnableError] = useState("");
  const [activated, setActivated] = useState(false);
  const [revokeConfirm, setRevokeConfirm] = useState(false);
  const activeRef = useRef(true);
  useEffect(() => {
    setConfirmed(false);
    setHostConfirmed(false);
    setRootConfirmed(false);
    setReviewed([]);
  }, [job?.id, job?.receipt.preview_sha256, job?.receipt.declaration?.sha256]);
  const selectedForm: GrantForm = guided
    ? { ...guidedBudget, scopes: guidedScope ? [guidedScope] : [] }
    : form;
  const updateBudget = (patch: Partial<GrantForm>) =>
    (guided ? setGuidedBudget : setForm)((previous) => ({
      ...previous,
      ...patch,
    }));
  useEffect(() => {
    setChecksConfirmed(false);
    setHostConfirmed(false);
    setFormIssue(undefined);
  }, [guided, guidedScope, hostMode, hostForm]);
  useEffect(
    () => setActivation(initialActivation),
    [
      initialActivation?.job_id,
      initialActivation?.state,
      initialActivation?.updated_at,
    ],
  );
  const pending =
    job &&
    !["previewed", "succeeded", "failed", "observed"].includes(
      job.receipt.state,
    );
  useEffect(() => {
    activeRef.current = true;
    return () => {
      activeRef.current = false;
    };
  }, []);
  const enableInstalled = async (receipt: Receipt) => {
    try {
      const current = await api<{
        control: { revision: string };
        authorization: { policy_sha256: string };
      }>("/api/v1/autonomy");
      if (current.authorization.policy_sha256 !== receipt.policy_sha256)
        throw new Error(tr("安装后的授权状态尚未刷新或已变化，请核对后开启。", "Grant status has changed or not refreshed. Verify before enabling."));
      await api("/api/v1/autonomy", {
        method: "POST",
        body: JSON.stringify({
          enabled: true,
          confirmed: true,
          policy_sha256: current.authorization.policy_sha256,
          scopes: receipt.scopes,
          interval_seconds: 1800,
          revision: current.control.revision,
        }),
      });
      if (activeRef.current) {
        setActivated(true);
        setEnableError("");
      }
    } catch (e) {
      if (activeRef.current)
        setEnableError(
          tr("授权已安装，但自主运行未开启：{0}", "Grant installed, autonomy off: {0}", e instanceof Error ? e.message : tr("请检查模型和执行器状态", "Check model and executor status")),
        );
    }
    onChanged();
  };
  useEffect(() => {
    let cancelled = false,
      timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      try {
        const view = await api<JobView>("/api/v1/autonomy/authorization");
        if (cancelled) return;
        setReadError(
          view.job_error
            ? view.job_error + tr("；可以先撤销授权，历史作业仍保留供核对。", ". You can revoke the grant. Historical jobs remain available.")
            : "",
        );
        const failures =
          view.authorization?.management?.unresolved_failures ??
          view.job?.receipt.unresolved_failures ??
          [];
        setUnresolvedFailures(failures.length);
        setTransactionPending(
          !!view.authorization?.management?.transaction?.pending,
        );
        if (view.job && view.pending) sessionJobs.current.add(view.job.id);
        if (view.job) setJob(view.job);
        setActivation(view.activation);
        if (view.pending || hostActivationPending(view.activation))
          timer = setTimeout(poll, 2000);
        else {
          setBusy(false);
          onChanged();
        }
      } catch (e) {
        if (!cancelled) {
          setReadError(e instanceof Error ? e.message : tr("读取回执失败", "Cannot read receipt"));
          timer = setTimeout(poll, 5000);
        }
      }
    };
    poll();
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [api, job?.id, pending, activation?.state]);
  // Never enable from recovered/old receipts after reopening the dialog. Only a
  // successful install submitted during THIS confirmation may continue enable.
  const installIntent = useRef<string | undefined>(undefined);
  useEffect(() => {
    if (job?.receipt.installed && installIntent.current === job.id) {
      installIntent.current = undefined;
      if (enable) void enableInstalled(job.receipt);
    }
  }, [job?.receipt.state, job?.id]);
  const submit = async (operation: string, body: object) => {
    setBusy(true);
    setError("");
    setEnableError("");
    try {
      const next = await api<Job>(
        `/api/v1/autonomy/authorization/${operation}`,
        { method: "POST", body: JSON.stringify(body) },
      );
      if (operation === "install")
        installIntent.current = hostMode ? undefined : next.id;
      if (next.activation) setActivation(next.activation);
      sessionJobs.current.add(next.id);
      setJob(next);
      setEditing(false);
      setConfirmed(false);
      setRootConfirmed(false);
      setHostConfirmed(false);
      setReviewed([]);
    } catch (e) {
      setError(e instanceof Error ? e.message : tr("提交失败", "Submission failed"));
      setBusy(false);
    }
  };
  const receipt = job?.receipt;
  const historicalFailure = !!(
    job &&
    job.operation === "policy_preview" &&
    receipt?.state === "failed" &&
    receipt.error &&
    !sessionJobs.current.has(job.id)
  );
  const previousMutationFailure = !!(
    job &&
    job.operation !== "policy_preview" &&
    receipt?.state === "failed" &&
    !sessionJobs.current.has(job.id)
  );
  const failureLabel = previousMutationFailure
    ? job?.operation === "policy_install"
      ? tr("上次安装授权未完成", "Previous grant installation incomplete")
      : job?.operation === "policy_revoke"
        ? tr("上次撤销授权未完成", "Previous revocation incomplete")
        : tr("上次授权变更未完成", "Previous grant change incomplete")
    : tr("本次授权尝试未完成", "Grant attempt incomplete");
  const preview =
    !editing && receipt?.state === "previewed" ? receipt : undefined;
  const hostPreview = preview?.policy?.mode === "host_all_in";
  const hasRoot =
    !hostPreview && preview?.policy?.scopes?.some((s) => s.allow_root_commands);
  const updateScope = (i: number, patch: Partial<GrantScope>) =>
    setForm((f) => ({
      ...f,
      scopes: f.scopes.map((s, j) => (i === j ? { ...s, ...patch } : s)),
    }));
  const previewForm = () => {
    if (hostMode) {
      const problem = !hostSupported
        ? tr("执行器尚未支持整机全权授权，请先升级主机。", "This executor lacks host-wide grants. Upgrade first.")
        : hostGrantIssue(hostForm, management?.max_days ?? 30);
      setFormIssue(problem ? { message: problem } : undefined);
      if (problem) return;
      const { days, ...rest } = hostForm;
      void submit("preview", {
        form: hostForm.ttl_mode === "days" ? { ...rest, days } : rest,
      });
      return;
    }
    const issue = authorityFormIssue(selectedForm);
    setFormIssue(issue);
    if (issue) {
      if (issue.target) document.getElementById(issue.target)?.focus();
      return;
    }
    void submit("preview", {
      form: {
        ...selectedForm,
        scopes: selectedForm.scopes.map((scope) => ({
          ...scope,
          backup_paths: scope.backup_paths.length
            ? scope.backup_paths
            : scope.edit_paths,
        })),
      },
      checks_confirmed: checksConfirmed,
    });
  };
  return (
    <Modal
      open
      wide
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={tr("配置 AI 自主授权", "Configure autonomous AI")}
      description={tr("可选择整机全权或指定业务范围；核对授权预览后明确开启。", "Choose host-wide or specific applications. Review the preview before enabling.")}
    >
      <div className="form-stack authority-wizard">
        <ErrorBox message={readError} />
        <ErrorBox
          message={
            error ||
            (!historicalFailure && receipt?.error
              ? `${failureLabel}${tr("：", ": ")}${recordText(receipt.error)}${previousMutationFailure ? tr("。请先核对当前授权状态。", ". Verify current grants first.") : ""}`
              : "")
          }
        />
        <ErrorBox message={enableError} />
        <AuthorityActivationStatus
          activation={activation}
          effectiveEnabled={effectiveEnabled}
        />
        {unresolvedFailures > 0 && (
          <ErrorBox
            message={tr("仍有 {0} 条执行失败尚未复核。生成预览后须逐条核对处理结果，才能安装新授权。", "Review {0} outstanding failures after previewing and before installing a new grant.", unresolvedFailures)}
          />
        )}
        {transactionPending && (
          <ErrorBox message={tr("授权事务尚未完成，当前授权状态需要核对。请等待作业结束；若作业曾中断，可在下方撤销后重新配置。", "Grant change incomplete. Wait for the job or revoke below and reconfigure after interruption.")} />
        )}
        {historicalFailure && (
          <details className="authority-options authority-previous-attempt">
            <summary>{tr("上次授权预览未完成（查看记录）", "Previous grant preview incomplete (view record)")}</summary>
            <p>
              {tr("这是打开本窗口前的预览失败记录，不是当前草稿的校验结果。原记录仍保留供核对。", "This failed preview predates the current draft. The original record is retained.")}
            </p>
            <p>
              {tr("任务：", "Task: ")}<code>{job?.id}</code>
            </p>
            <p>{recordText(receipt?.error)}</p>
          </details>
        )}
        {receipt?.warning && <p role="status">{recordText(receipt.warning)}</p>}
        {pending && (
          <p role="status">
            {receipt?.state === "running"
              ? tr("执行器正在核对授权和检查条件…", "Validating grants and checks…")
              : tr("授权作业已入队，等待执行器。正在执行的修复会先完成或超时。", "Grant queued. Current repairs must finish or time out first.")}{" "}
            {tr("关闭窗口不会取消已接收的作业。", "Closing this window will not cancel accepted jobs.")}
          </p>
        )}
        {receipt?.installed &&
          activation?.mode !== "host_all_in" &&
          receipt.mode !== "host_all_in" && (
            <div role="status" className="section-card">
              <strong>
                {activated
                  ? tr("授权已安装，自主运行已开启", "Grant installed and autonomy enabled")
                  : tr("授权已安装，自主运行是否开启以主页面状态为准", "Grant installed. See the main view for activation status.")}
              </strong>
              <p>{tr("安装授权和开启运行分别保存；不会因第二步失败而误报已开启。", "Grant installation and activation are recorded separately.")}</p>
              {enableError && (
                <button
                  className="btn primary"
                  onClick={() => void enableInstalled(receipt)}
                >
                  {tr("重新检查并开启", "Check again and enable")}
                </button>
              )}
            </div>
          )}
        {receipt?.revoked && <p role="status">{recordText(receipt.detail)}</p>}
        {preview ? (
          <>
            <h3>{tr("核对授权预览", "Review grant")}</h3>
            <p>
              {tr("此预览有效至", "Preview valid until ")}{" "}
              {time(new Date((preview.expires_at || 0) * 1000).toISOString())}
              {tr("。重新授权会替换原有全部范围，并先停止自主运行。", ". Reauthorising stops autonomous work and replaces all existing scopes.")}
            </p>
            {hostPreview && (
              <section className="section-card form-stack authority-all-in">
                <h4>{tr("整机全权 · 包含未来新增资产", "Host-wide · Includes future assets")}</h4>
                <p>
                  {tr("不再逐业务或文件申请授权。每次执行仍会记录真实目标、检查、备份与结果；能力缺口和未检查目标单独显示。", "No additional requests per application or file. Each action records targets, checks, backups and results. Capability gaps and unchecked targets stay visible.")}
                </p>
                <AuthorityCapabilities items={management?.capabilities} />
              </section>
            )}
            {preview.policy?.scopes?.map((s) => (
              <section key={s.id} className="section-card form-stack">
                <h4>{s.label || s.id}</h4>
                <p>
                  {tr("业务目录：", "Application directory: ")}<code>{s.workspace}</code>
                </p>
                <p>{tr("允许修改：", "Editable: ")}{s.edit_paths?.join(tr("、", ", ")) || tr("无", "None")}</p>
                <p>
                  {tr("备份：", "Backup: ")}{s.backup_paths?.join(tr("、", ", ")) || tr("无", "None")}{tr("；重启：", ". Restart: ")}
                  {s.restart_units?.join(tr("、", ", ")) || tr("无", "None")}{tr("；容器停止：", ". Stop containers: ")}
                  {s.containers ? tr("见完整授权", "See full grant") : s.container_ids?.length || 0}
                </p>
                <p>
                  {tr("命令账户：", "Command account: ")}{s.run_as}{tr("；独立验证账户：", ". Independent verifier: ")}{s.verify_as}
                </p>
                {s.command_rules?.map((c, i) => (
                  <pre className="wrap-anywhere" key={i}>
                    {JSON.stringify(c, null, 2)}
                  </pre>
                ))}
              </section>
            ))}
            <p>
              {tr("每小时最多 ", "Up to ")}{preview.policy?.max_per_hour}{tr(" 次 / 每天最多", " per hour, up to ")}{" "}
              {preview.policy?.max_per_day}{tr(" 次；有效至", " per day. Valid until ")}{" "}
              {preview.policy?.ttl_mode === "until_revoked" &&
              preview.policy.expires_at === null
                ? tr("直到撤销", "Until revoked")
                : time(
                    new Date(
                      (preview.policy?.expires_at || 0) * 1000,
                    ).toISOString(),
                  )}
              {tr("。", ".")}
            </p>
            <p>{recordText(preview.recovery_boundary)}</p>
            <details>
              <summary>{tr("完整授权、锁定输入和实际检查回执", "Full grant, locked inputs and check receipts")}</summary>
              <pre className="wrap-anywhere">
                {JSON.stringify(
                  { policy: preview.policy, checks: preview.reports },
                  null,
                  2,
                )}
              </pre>
            </details>
            {(preview.unresolved_failures || []).map((f) => (
              <label className="check" key={f.job_id}>
                <input
                  type="checkbox"
                  checked={reviewed.includes(f.job_id)}
                  onChange={(e) =>
                    setReviewed((v) =>
                      e.target.checked
                        ? [...v, f.job_id]
                        : v.filter((id) => id !== f.job_id),
                    )
                  }
                />
                <span>
                  {tr("我已核对 ", "I reviewed ")}{f.job_id}{tr("（", " (")}{f.scope_id} / {f.state}
                  {tr("），确认可以重新授权。", ") and approve reauthorisation.")}<a href="#actions">{tr("查看处置中心记录", "Review action records")}</a>
                </span>
              </label>
            ))}
            {hostPreview ? (
              <label className="check authority-host-consent">
                <input
                  type="checkbox"
                  checked={hostConfirmed}
                  disabled={
                    !preview.declaration?.sha256 || !preview.declaration?.text
                  }
                  onChange={(event) => setHostConfirmed(event.target.checked)}
                />
                <span>
                  {preview.declaration?.text ||
                    tr("尚未取得执行器生成的全权授权声明，不能安装授权。", "Cannot grant access until the executor provides the host-wide declaration.")}
                </span>
              </label>
            ) : (
              <label className="check">
                <input
                  type="checkbox"
                  checked={confirmed}
                  onChange={(e) => setConfirmed(e.target.checked)}
                />
                {tr("我确认以上范围、执行频率和恢复边界，允许 AI 在范围内持续处理。", "I have reviewed the scope, rate and recovery limits. Allow continuous AI actions within this grant.")}
              </label>
            )}
            {hasRoot && (
              <label className="check">
                <input
                  type="checkbox"
                  checked={rootConfirmed}
                  onChange={(e) => setRootConfirmed(e.target.checked)}
                />
                {tr("单独确认以上固定 root 命令；程序和参数已锁定，但升级及外部状态不保证可撤销。", "I separately approve these fixed root commands. Programs and arguments are locked. Upgrades and external changes may not be reversible.")}
              </label>
            )}
            {!hostPreview && (
              <label className="check">
                <input
                  type="checkbox"
                  checked={enable}
                  onChange={(e) => setEnable(e.target.checked)}
                />
                {tr("安装后立即开启这些范围的自主运行（每 30 分钟巡查，风险事件可提前触发）", "Enable these scopes immediately after installation. Check every 30 minutes or sooner on risk events.")}
              </label>
            )}
            {hostPreview && (
              <p>
                {tr("整机授权须由管理员在 root 交互终端安装；控制台令牌不能代为授予 root 权限。安装后再回到控制台确认开启自主调查。", "A root administrator must install the host-wide grant interactively. A console token cannot grant root privileges. Return here to enable investigation after installation.")}
              </p>
            )}
            {(hostPreview || hasRoot) && <p>{tr("请在服务器 root 终端运行 ", "Run in a root terminal on the server: ")}<code>donghuang authorize --install-preview {preview.preview_id}</code>{tr("，核对打印的完整范围与修订号，再按提示补充确认参数。授权预览仅能使用一次；过期或目标变化时请重新预览。文件改写、撤防、隔离与结束进程仍须逐次由管理员决定。", ". Review the printed scope and revision before confirming. Preview is single-use. Repeat if expired or the target changes. File edits, lifting protections, quarantine and termination still require individual decisions.")}</p>}
            <div className="dialog-actions">
              <button
                className="btn subtle"
                disabled={busy}
                onClick={() => {
                  setEditing(true);
                  setConfirmed(false);
                }}
              >
                {tr("返回修改", "Back to editing")}
              </button>
              <button
                className="btn primary"
                disabled={
                  busy ||
                  !!hostPreview || !!hasRoot ||
                  (hostPreview
                    ? !hostConfirmed ||
                      !preview.declaration?.sha256 ||
                      !hostSupported
                    : !confirmed) ||
                  (!!hasRoot && !rootConfirmed) ||
                  reviewed.length !==
                    (preview.unresolved_failures?.length || 0) ||
                  Date.now() / 1000 > (preview.expires_at || 0)
                }
                onClick={() =>
                  submit("install", {
                    preview_id: preview.preview_id,
                    preview_sha256: preview.preview_sha256,
                    confirmed: hostPreview ? hostConfirmed : confirmed,
                    ...(hostPreview
                      ? {
                          host_all_in_confirmed: hostConfirmed,
                          declaration_sha256: preview.declaration?.sha256,
                          activate_after_install: true,
                          control_revision: controlRevision,
                          interval_seconds: 1800,
                        }
                      : { root_commands_confirmed: rootConfirmed }),
                    acknowledged_failures: reviewed,
                  })
                }
              >
                {hostPreview
                  ? tr("需在 root 终端安装", "Root terminal required")
                  : tr("确认授权{0}", "Confirm grant{0}", enable ? tr("并开启", " and enable") : "")}
              </button>
            </div>
          </>
        ) : (
          !pending &&
          (editing || (!receipt?.installed && !receipt?.revoked)) && (
            <>
              <div
                className="authority-mode"
                role="group"
                aria-label={tr("授权配置方式", "Grant method")}
              >
                <button
                  type="button"
                  className={`btn ${hostMode ? "primary" : "subtle"}`}
                  aria-pressed={hostMode}
                  disabled={!hostSupported}
                  onClick={() => setHostMode(true)}
                >
                  {tr("全部交给 AI（整机）", "Host-wide AI")}
                </button>
                <button
                  type="button"
                  className={`btn ${!hostMode && guided ? "primary" : "subtle"}`}
                  aria-pressed={!hostMode && guided}
                  onClick={() => {
                    setHostMode(false);
                    setGuided(true);
                  }}
                >
                  {tr("选择已发现的业务", "Discovered applications")}
                </button>
                <button
                  type="button"
                  className={`btn ${!hostMode && !guided ? "primary" : "subtle"}`}
                  aria-pressed={!hostMode && !guided}
                  onClick={() => {
                    setHostMode(false);
                    setGuided(false);
                  }}
                >
                  {tr("自定义配置", "Custom configuration")}
                </button>
              </div>
              {!hostSupported && (
                <small>
                  {tr("当前执行器未声明支持整机全权；现有按业务授权仍可使用。", "Host-wide grants unavailable on this executor. Application grants remain available.")}
                </small>
              )}
              {hostMode ? (
                <HostAuthorityDraft
                  form={hostForm}
                  onChange={setHostForm}
                  management={management}
                />
              ) : guided ? (
                <GuidedAuthority
                  api={api}
                  selection={guidedSelection}
                  onSelect={setGuidedSelection}
                  onScope={setGuidedScope}
                />
              ) : (
                <>
                  <p>
                    {tr("自定义草稿独立保存；切换配置方式不会替换此处的范围和预算。 内置检查会由独立账户执行；端口连通不代表全部业务逻辑正确。", "Custom drafts are kept separately. Switching methods will not replace this scope or budget. Independent built-in checks cannot prove all business logic works.")}
                  </p>
                  {guidedScope && (
                    <section className="section-card form-stack">
                      <p>
                        {tr("快捷草稿选择了「", "The guided draft selected “")}{guidedScope.label}
                        {tr("」。需要继续自定义它时，可明确替换下方的", "”. To customise it, replace the ")}{" "}
                        {form.scopes.length}{" "}
                        {tr("个范围及预算；已安装的授权不会因此改变。", " scopes and budgets below. Installed grants remain unchanged.")}
                      </p>
                      <button
                        type="button"
                        className="btn subtle"
                        onClick={() => {
                          setForm(
                            structuredClone({
                              ...guidedBudget,
                              scopes: [guidedScope],
                            }),
                          );
                          setChecksConfirmed(false);
                          setFormIssue(undefined);
                        }}
                      >
                        {tr("用快捷草稿替换自定义草稿", "Replace custom draft with guided draft")}
                      </button>
                    </section>
                  )}
                  {form.scopes.map((s, i) => (
                    <fieldset className="section-card form-stack" key={s.id}>
                      <legend>{tr("业务范围 ", "Application scope ")}{i + 1}</legend>
                      <label>
                        {tr("范围名称", "Scope name")}
                        <input
                          id={`authority-label-${i}`}
                          value={s.label}
                          onChange={(e) =>
                            updateScope(i, { label: e.target.value })
                          }
                          placeholder={tr("例如：订单服务", "e.g. Order service")}
                        />
                      </label>
                      <label>
                        {tr("业务目录", "Application directory")}
                        <input
                          id={`authority-workspace-${i}`}
                          value={s.workspace}
                          onChange={(e) =>
                            updateScope(i, { workspace: e.target.value })
                          }
                          placeholder={tr("实际存在的业务目录绝对路径", "Existing absolute directory path")}
                        />
                      </label>
                      <ListField
                        label={tr("允许修改的文件或子目录（每行一项）", "Editable files or subdirectories (one per line)")}
                        values={s.edit_paths}
                        set={(edit_paths) => updateScope(i, { edit_paths })}
                        hint={tr("应只选择需要维护的业务文件；不包含管理、防护及凭据目录。", "Choose only necessary application files. Exclude management, security and credential paths.")}
                      />
                      <ListField
                        label={tr("备份路径（每行一项）", "Backup paths (one per line)")}
                        values={s.backup_paths}
                        set={(backup_paths) => updateScope(i, { backup_paths })}
                        hint={tr("留空时备份所选修改路径；固定命令和服务重启也必须有业务备份。", "Leave blank to back up editable paths. Commands and restarts also require backups.")}
                      />
                      <ListField
                        label={tr("允许重启的 systemd 服务（可选）", "Allowed systemd restarts (optional)")}
                        values={s.restart_units}
                        set={(restart_units) =>
                          updateScope(i, { restart_units })
                        }
                      />
                      <Checks
                        title={tr("配置校验", "Configuration validation")}
                        checks={s.checks}
                        set={(checks) => updateScope(i, { checks })}
                        syntax
                        toml={toml}
                      />
                      <Checks
                        title={tr("正常业务检查", "Application health checks")}
                        checks={s.health_checks}
                        set={(health_checks) =>
                          updateScope(i, { health_checks })
                        }
                      />
                      <details>
                        <summary>{tr("高级：固定命令、已有校验器与容器保护", "Advanced: fixed commands, existing validators and containers")}</summary>
                        <div className="form-stack">
                          <p>
                            {tr("仅执行逐项列出的固定程序和参数。已有校验器须由管理员维护；预览会执行这些校验器，请确认其行为。容器只授权停止，恢复运行需要人工确认。", "Only listed programs and arguments may run. Preview runs your administrator-maintained validators. Check their behaviour first. Only stopping containers is authorised. Resuming them requires manual confirmation.")}
                          </p>
                          <ListField
                            label={tr("允许停止的完整容器 ID（可选）", "Full container IDs eligible to stop (optional)")}
                            values={s.container_ids}
                            set={(container_ids) =>
                              updateScope(i, { container_ids })
                            }
                          />
                          <label>
                            {tr("非 root 命令账户", "Non-root command account")}
                            <input
                              value={s.run_as}
                              onChange={(e) =>
                                updateScope(i, { run_as: e.target.value })
                              }
                            />
                            <small>
                              {tr("默认是受限维护账户，不冒充业务账户；如需业务权限请填现有账户。", "The default is a restricted maintenance account. Specify an existing account if application privileges are needed.")}
                            </small>
                          </label>
                          <label>
                            {tr("独立验证账户", "Independent verification account")}
                            <input
                              value={s.verify_as}
                              onChange={(e) =>
                                updateScope(i, { verify_as: e.target.value })
                              }
                            />
                            <small>
                              {tr("不自动更改业务文件权限。若校验无权读取，请配置合适的独立账户或已有验证器。", "File permissions are not changed automatically. If access fails, choose a suitable independent account or validator.")}
                            </small>
                          </label>
                          <ListField
                            label={tr("锁定输入文件（root 拥有且普通账户不可改写）", "Locked input files (root-owned, not writable by regular users)")}
                            values={s.pinned_inputs}
                            set={(pinned_inputs) =>
                              updateScope(i, { pinned_inputs })
                            }
                          />
                          <label className="check">
                            <input
                              type="checkbox"
                              checked={s.allow_root_commands}
                              onChange={(e) => {
                                updateScope(i, {
                                  allow_root_commands: e.target.checked,
                                  command_rules: s.command_rules.map((c) =>
                                    !e.target.checked && c.run_as === "root"
                                      ? { ...c, run_as: undefined }
                                      : c,
                                  ),
                                });
                                if (e.target.checked)
                                  setForm((f) => ({
                                    ...f,
                                    days: Math.min(7, f.days),
                                  }));
                              }}
                            />
                            {tr("允许单独列出的固定 root 命令（最多授权 7 天）", "Allow individually listed root commands for up to 7 days")}
                          </label>
                          <Commands
                            title={tr("固定处置命令", "Fixed response commands")}
                            commands={s.command_rules}
                            set={(command_rules) =>
                              updateScope(i, { command_rules })
                            }
                            mutation
                            rootAllowed={s.allow_root_commands}
                          />
                          <Commands
                            title={tr("已有独立配置校验器", "Existing configuration validator")}
                            commands={s.validator_commands}
                            set={(validator_commands) =>
                              updateScope(i, { validator_commands })
                            }
                          />
                          <Commands
                            title={tr("已有独立业务检查器", "Existing application health check")}
                            commands={s.health_commands}
                            set={(health_commands) =>
                              updateScope(i, { health_commands })
                            }
                          />
                        </div>
                      </details>
                      {form.scopes.length > 1 && (
                        <button
                          className="btn subtle"
                          onClick={() =>
                            setForm((f) => ({
                              ...f,
                              scopes: f.scopes.filter((_, j) => j !== i),
                            }))
                          }
                        >
                          {tr("删除这个范围", "Remove scope")}
                        </button>
                      )}
                    </fieldset>
                  ))}
                  <button
                    className="btn subtle"
                    disabled={form.scopes.length >= 32}
                    onClick={() =>
                      setForm((f) => ({
                        ...f,
                        scopes: [...f.scopes, newScope(Date.now())],
                      }))
                    }
                  >
                    {tr("添加业务范围", "Add application scope")}
                  </button>
                </>
              )}
              {!hostMode && (
                <details className="authority-options">
                  <summary>{tr("执行频率、有效期与备份预算", "Rate, expiry and backup budget")}</summary>
                  <p>
                    {tr("当前草稿每小时最多 ", "Draft hourly limit: ")}{selectedForm.max_per_hour}{tr(" 次、每天最多", " per hour and ")}{" "}
                    {selectedForm.max_per_day}{tr(" 次，有效期 ", ". Valid for ")}{selectedForm.days}{" "}
                    {tr("天。每次修改前仍检查空间、权限和备份。", " days. Space, permissions and backups are checked before every change.")}
                  </p>
                  <div className="authority-budget">
                    {(
                      [
                        ["days", tr("有效天数", "Days valid"), 30],
                        ["max_per_hour", tr("每小时最多执行", "Hourly execution limit"), 20],
                        ["max_per_day", tr("每天最多执行", "Daily execution limit"), 100],
                        ["max_failures", tr("未复核失败熔断次数", "Unreviewed failures before suspension"), 10],
                      ] as const
                    ).map(([key, label, max]) => (
                      <label key={key}>
                        {label}
                        <input
                          type="number"
                          min={1}
                          max={
                            key === "days" &&
                            selectedForm.scopes.some(
                              (s) => s.allow_root_commands,
                            )
                              ? 7
                              : max
                          }
                          value={selectedForm[key]}
                          onChange={(e) =>
                            updateBudget({
                              [key]: Number(e.target.value),
                            })
                          }
                        />
                      </label>
                    ))}
                  </div>
                  <div className="authority-budget">
                    {(
                      [
                        ["max_backup_bytes", tr("单次备份上限（GiB）", "Backup limit per action (GiB)"), 8],
                        ["retained_backup_bytes", tr("保留备份上限（GiB）", "Retained backup limit (GiB)"), 64],
                      ] as const
                    ).map(([key, label, max]) => (
                      <label key={key}>
                        {label}
                        <input
                          type="number"
                          min={0.001}
                          step="any"
                          max={max}
                          value={selectedForm[key] / 2 ** 30}
                          onChange={(e) =>
                            updateBudget({
                              [key]: Math.round(
                                Number(e.target.value) * 2 ** 30,
                              ),
                            })
                          }
                        />
                      </label>
                    ))}
                  </div>
                </details>
              )}
              <ErrorBox message={formIssue?.message || ""} />
              {!hostMode && (
                <label className="check">
                  <input
                    type="checkbox"
                    checked={checksConfirmed}
                    onChange={(e) => setChecksConfirmed(e.target.checked)}
                  />
                  {tr("同意预览时运行所选配置校验和业务检查；不试运行处置命令。", "Allow selected validation and health checks during preview. Do not run response commands.")}
                </label>
              )}
              <button
                className="btn primary"
                disabled={
                  busy ||
                  (hostMode
                    ? !hostSupported
                    : !checksConfirmed || (guided && !guidedScope))
                }
                onClick={previewForm}
              >
                {hostMode ? tr("查看整机授权预览", "Preview host-wide grant") : tr("生成授权预览", "Generate grant preview")}
              </button>
            </>
          )
        )}
        {!pending && !editing && (receipt?.installed || receipt?.revoked) && (
          <button className="btn primary" onClick={() => setEditing(true)}>
            {tr("重新配置授权", "Reconfigure access")}
          </button>
        )}
        <details>
          <summary>{tr("撤销全部自主授权", "Revoke all autonomous grants")}</summary>
          <p>
            {tr("停止后续自主动作，保留历史修复、备份及恢复所需检查器。不会自动撤销已完成的处置。若当前作业正在执行，撤销会排队等待；不会假称已立即中断。", "Stop future actions and retain repair history, backups and recovery validators. Completed actions remain in effect. Revocation waits for active jobs.")}
          </p>
          <label className="check">
            <input
              type="checkbox"
              checked={revokeConfirm}
              onChange={(e) => setRevokeConfirm(e.target.checked)}
            />
            {tr("确认撤销当前全部授权", "Confirm revoking all grants")}
          </label>
          <button
            className="btn danger"
            disabled={
              !revokeConfirm ||
              (job?.operation === "policy_revoke" && !!pending)
            }
            onClick={() => submit("revoke", { confirmed: true })}
          >
            {tr("停止并撤销授权", "Stop and revoke")}
          </button>
        </details>
        <button className="btn subtle" onClick={onClose}>
          {tr("返回自主运行", "Back to autonomy")}
        </button>
      </div>
    </Modal>
  );
}
