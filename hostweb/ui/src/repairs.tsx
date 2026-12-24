import { tr, labelsForUI } from "./language";
import { recordText } from "./record-text";
import { useEffect, useState } from "react";
import type { API } from "./api";
import { useResource } from "./api";
import { ErrorBox, Modal, PageTitle, time } from "./components";
import { AutonomyPanel } from "./autonomy";

export type RepairPlan = {
  package_action?: {
    operation: "upgrade";
    manager: "auto" | "apt" | "dnf";
    packages: {
      name: string;
      installed_version: string;
      target_version?: string;
    }[];
  };
  container_action?: {
    operation: "stop" | "restore";
    id: string;
    restore_job_id?: string;
  };
  conversation_id?: string;
  suggestion_id?: string;
  restore_backup_id?: string;
  title: string;
  workspace: string;
  backup_paths: string[];
  changes: {
    path: string;
    before_sha256: string;
    content?: string;
    edits?: { old: string; new: string }[];
  }[];
  commands: RepairCommand[];
  restart_units: string[];
  verify: RepairCommand[];
  rollback_boundary: string;
};
type RepairCommand = {
  argv: string[];
  cwd: string;
  timeout_seconds: number;
  purpose: string;
  expect_stdout?: string;
  run_as?: string;
};
type RepairJob = {
  outcome?: string;
  maintenance_hint?: string;
  file_recovery_available?: boolean;
  container_recovery_available?: boolean;
  id: string;
  created: string;
  operation: string;
  plan?: RepairPlan;
  plan_sha256: string;
  receipt: {
    state: string;
    allowed?: boolean;
    error?: string;
    detail?: string;
    backup_id?: string;
    verified?: boolean;
    backup_verified?: boolean;
    backup_bytes?: number;
    required_free_bytes?: number;
    available_bytes?: number;
    file_count?: number;
    run_uid?: number;
    recovery?: string;
    note?: string;
    effect?: string;
    automatically_restored?: boolean;
    recovery_error?: string;
    recovery_partial?: boolean;
    recovery_files?: {
      path: string;
      state: "restored" | "already_original" | "not_restored";
      error?: string;
    }[];
    container_already_running?: boolean;
    verification_scope?: string;
    packages?: { name: string; before: string; after: string }[];
    files_written_sha256?: Record<string, string>;
    restarted_units?: string[];
  };
};
const states: Record<string, string> = labelsForUI(() => ({
  queued: tr("等待执行器", "Waiting for executor"),
  running: tr("执行中", "Executing"),
  previewed: tr("预检完成", "Preflight complete"),
  backed_up: tr("备份校验完成，正在修复", "Backup verified. Repairing"),
  succeeded: tr("执行及计划内检查通过", "Execution and planned checks passed"),
  failed: tr("执行失败，查看回执", "Failed. Review receipt"),
  receipt_unreadable: tr("无法读取执行回执", "Receipt unreadable"),
  executor_unavailable: tr("执行器离线", "Executor offline"),
  delayed: tr("仍在排队，等待执行器接收", "Queued, waiting for acceptance"),
}));
const empty: RepairPlan = {
  title: "",
  workspace: "",
  backup_paths: [],
  changes: [],
  commands: [],
  restart_units: [],
  verify: [],
  rollback_boundary: "",
};
const mb = (v?: number) =>
  v === undefined ? "—" : `${(v / 1024 / 1024).toFixed(1)} MiB`;

const partialRecovery = (receipt?: RepairJob["receipt"]) =>
  !!receipt?.recovery_partial ||
  !!receipt?.recovery_files?.some((file) => file.state === "not_restored");

function repairStatus(job: RepairJob) {
  if (partialRecovery(job.receipt)) return tr("部分文件未恢复，需核对", "Some files not restored. Review required.");
  if (job.outcome === "preflight_rejected") return tr("预检未通过 · 未执行修复", "Preflight failed · No repair");
  if (job.outcome === "no_candidate") return tr("当前软件源无可升级候选 · 未执行升级", "No upgrade candidate · No upgrade");
  if (job.outcome === "not_started") return tr("执行器确认未开始修改", "Executor confirms no changes started");
  if (job.outcome === "failed_unknown" && (job.operation === "execute" || job.operation === "autonomous")) return tr("执行失败 · 实际影响待核对", "Failed · Verify actual impact");
  return states[job.receipt.state] || job.receipt.state;
}

const serviceOnly = (plan?: RepairPlan) =>
  !!plan?.restart_units?.length &&
  !plan.package_action &&
  !plan.container_action &&
  !plan.changes?.length &&
  !plan.commands?.length &&
  !plan.backup_paths?.length &&
  !plan.restore_backup_id;

function ReceiptDetails({ receipt }: { receipt: RepairJob["receipt"] }) {
  const failure =
    receipt.error || (receipt.state === "failed" ? receipt.detail : "");
  const files = Object.keys(receipt.files_written_sha256 || {});
  return (
    <>
      <ErrorBox message={failure || ""} />
      {receipt.detail && receipt.detail !== failure && (
        <p role="status">{recordText(receipt.detail)}</p>
      )}
      {!!files.length && <section><h4>{receipt.state === "succeeded" && receipt.verified ? tr("执行时已核验写入的文件", "Verified file writes") : tr("进入写入步骤的文件（最终内容见回执）", "Files reaching write step (see receipt for final contents)")}</h4><ul>{files.map(path => <li key={path}><code>{path}</code></li>)}</ul></section>}
      {!!receipt.restarted_units?.length && <p>{receipt.state === "succeeded" && receipt.verified ? tr("执行时已核验重启的服务", "Verified service restarts") : tr("进入重启步骤的服务（结果待核对）", "Services reaching restart step (verify outcome)")}{tr("：", ": ")}{receipt.restarted_units.join(tr("、", ", "))}</p>}
      {receipt.verification_scope === "installed_package_versions" && (
        <section
          className="section-card form-stack"
          aria-label={tr("软件包验证范围", "Package verification scope")}
        >
          <strong>{tr("只确认安装版本，业务与原漏洞仍待复测。", "Installed version only. Retest application and original vulnerability.")}</strong>
          {!!receipt.packages?.length && (
            <ul>
              {receipt.packages.map((item) => (
                <li key={item.name}>
                  <code>{item.name}</code> · {item.before} → {item.after}
                </li>
              ))}
            </ul>
          )}
          <p>{tr("本次包升级不提供自动降级。", "No automatic package downgrade.")}</p>
        </section>
      )}
    </>
  );
}

function FileRecovery({ receipt }: { receipt: RepairJob["receipt"] }) {
  if (!receipt.recovery_files && !receipt.recovery_partial) return null;
  const labels = {
    restored: tr("已恢复原文件", "Original file restored"),
    already_original: tr("已是原始内容，无需恢复", "Already original. No restore needed"),
    not_restored: tr("未恢复，需要核对", "Not restored. Review required"),
  };
  return (
    <section className="section-card form-stack" aria-label={tr("逐文件恢复结果", "Recovery by file")}>
      <h4>{tr("文件恢复结果", "File recovery results")}</h4>
      {partialRecovery(receipt) && (
        <ErrorBox message={tr("恢复尚未全部完成。请按下列文件结果人工核对，不能视为已经恢复原状。", "Partial recovery. Review each file below before assuming restoration.")} />
      )}
      <ul>
        {receipt.recovery_files?.map((file, index) => (
          <li key={`${file.path}-${index}`}>
            <code className="wrap-anywhere">{file.path}</code>
            <p>
              <strong>{labels[file.state] || tr("恢复状态待核对", "Recovery unverified")}</strong>
            </p>
            {file.error && <p className="wrap-anywhere">{tr("原因：", "Reason: ")}{recordText(file.error)}</p>}
          </li>
        ))}
      </ul>
    </section>
  );
}

function PlanSummary({ plan }: { plan: RepairPlan }) {
  return (
    <section className="section-card form-stack">
      <h3>{plan.title || tr("尚未填写修复目标", "No repair target")}</h3>
      {plan.package_action ? (
        <div>
          <strong>{tr("升级已安装软件", "Upgrade installed software")}</strong>
          <p>
            {tr("包管理器：", "Package manager: ")}
            {["apt", "dnf"].includes(plan.package_action.manager)
              ? plan.package_action.manager.toUpperCase()
              : tr("由执行器核定", "Determined by executor")}
          </p>
          <ul>
            {(plan.package_action.packages || []).map((item) => (
              <li key={item.name}>
                <code className="wrap-anywhere">{item.name}</code> ·{" "}
                {item.installed_version || tr("当前版本待核对", "Current version unverified")} →{" "}
                {item.target_version || tr("由执行器核定可升级版本", "Upgrade target determined by executor")}
              </li>
            ))}
          </ul>
        </div>
      ) : plan.container_action ? (
        <p>
          <strong>
            {plan.container_action.operation === "stop"
              ? tr("停止本地容器", "Stop local container")
              : tr("恢复容器运行", "Resume container")}
            {tr("：", ": ")}
          </strong>
          <code className="wrap-anywhere">{plan.container_action.id}</code>{tr(" · 原生检查实际运行状态并复查", " · Check actual runtime state and verify again")}
        </p>
      ) : serviceOnly(plan) ? (
        <p>
          <strong>{tr("执行范围：", "Execution scope: ")}</strong>{tr("指定服务的重启与实际状态核验", "Restart and verify specified services")}
        </p>
      ) : (
        <p>
          <strong>{tr("工作目录：", "Working directory: ")}</strong>
          <code>{plan.workspace || tr("未填写", "Not specified")}</code>
        </p>
      )}
      {!!plan.changes?.length && (
        <div>
          <strong>{tr("修改文件", "Edit files")}</strong>
          <ul>
            {plan.changes.map((c, i) => (
              <li key={i}>
                <code>{c.path}</code> ·{" "}
                {c.edits?.length ? tr("{0} 处定点修改", "{0} targeted edits", c.edits.length) : tr("替换内容", "Replacement")}
              </li>
            ))}
          </ul>
        </div>
      )}
      {!!plan.commands?.length && (
        <div>
          <strong>{tr("执行步骤", "Execution steps")}</strong>
          <ol>
            {plan.commands.map((c, i) => (
              <li key={i}>
                <p>{recordText(c.purpose)}</p>
                <p>
                  {tr("命令目录：", "Command directory: ")}<code className="wrap-anywhere">{c.cwd}</code>{tr(" · 账户：", " · Account: ")}{c.run_as || tr("按本次执行授权", "As authorised for this run")}
                </p>
                <code className="wrap-anywhere">{JSON.stringify(c.argv)}</code>
              </li>
            ))}
          </ol>
        </div>
      )}
      {!!plan.restart_units?.length && (
        <p>
          <strong>{tr("重启服务：", "Restart services: ")}</strong>
          {plan.restart_units.join(tr("、", ", "))}
        </p>
      )}
      <p>
        <strong>{tr("备份范围：", "Backup scope: ")}</strong>
        {plan.package_action
          ? tr("安装版本与包配置快照（不等于可以自动降级）", "Version and package configuration snapshot (no automatic downgrade)")
          : plan.container_action
            ? tr("容器身份与运行状态快照（不涉及文件修改）", "Container identity and state snapshot (no file edits)")
            : serviceOnly(plan)
              ? tr("服务状态核验记录（不修改文件，不创建文件备份）", "Service verification only (no file changes or backups)")
              : plan.backup_paths?.length
                ? plan.backup_paths.join(tr("、", ", "))
                : tr("未指定文件备份", "No backup files specified")}
      </p>
      {!!plan.verify?.length && (
        <div>
          <strong>{tr("验证步骤", "Verification")}</strong>
          <ul>
            {plan.verify.map((c, i) => (
              <li key={i}>
                {recordText(c.purpose)}
                <br />
                <code className="wrap-anywhere">{JSON.stringify(c.argv)}</code>
              </li>
            ))}
          </ul>
        </div>
      )}
      <p>
        <strong>{tr("恢复边界：", "Recovery limits: ")}</strong>
        {plan.package_action
          ? plan.rollback_boundary || tr("不提供自动降级，业务和原漏洞需单独复测。", "No automatic downgrade. Retest business operations and the original vulnerability.")
          : plan.rollback_boundary || tr("尚未说明", "Unspecified")}
      </p>
    </section>
  );
}

export function RepairDialog({
  api,
  plan,
  close,
  jobID,
  onExecuted,
}: {
  api: API;
  plan: RepairPlan;
  close: () => void;
  jobID?: string;
  onExecuted?: () => void;
}) {
  const [text, setText] = useState(JSON.stringify(plan, null, 2));
  const [job, setJob] = useState<RepairJob>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [consent, setConsent] = useState(false);
  useEffect(() => {
    if (jobID)
      api<RepairJob>(`/api/v1/repairs/${jobID}`)
        .then(setJob)
        .catch((e) => setError(e.message));
  }, [api, jobID]);
  useEffect(() => {
    if (
      !job ||
      ["previewed", "failed", "succeeded"].includes(job.receipt.state)
    )
      return;
    const timer = setInterval(() => {
      api<RepairJob>(`/api/v1/repairs/${job.id}`)
        .then(setJob)
        .catch((e) => setError(e.message));
    }, 2000);
    return () => clearInterval(timer);
  }, [api, job?.id, job?.receipt.state]);
  const submit = async (execute: boolean) => {
    if (jobID) return;
    setError("");
    setBusy(true);
    try {
      const result = await api<RepairJob>(
        execute
          ? `/api/v1/repairs/${job!.id}/execute`
          : "/api/v1/repairs/preview",
        {
          method: "POST",
          body: JSON.stringify(
            execute
              ? {
                  confirmed: true,
                  acknowledge_external_effects: consent,
                  plan_sha256: job!.plan_sha256,
                }
              : JSON.parse(text),
          ),
        },
      );
      setJob(result);
      if (execute) onExecuted?.();
      setConsent(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : tr("请求失败", "Request failed"));
    } finally {
      setBusy(false);
    }
  };
  const receipt = job?.receipt;
  let draft: RepairPlan | undefined;
  try {
    draft = JSON.parse(text) as RepairPlan;
  } catch {
    /* Advanced editor can be temporarily incomplete. */
  }
  const revise = async () => {
    const origin = job?.plan || plan;
    if (!origin.conversation_id) return;
    setBusy(true);
    setError("");
    try {
      await api(`/api/v1/conversations/${origin.conversation_id}/messages`, {
        method: "POST",
        body: JSON.stringify({
          text: tr("修复作业 {0} 未能继续。请读取最新修复回执，解释并修正计划：{1}。请核对执行器能力，不重复提交原来无效的计划。先给出可通过预检的新方案。", "Repair job {0} stalled. Review the latest receipt, explain and revise the plan: {1}. Verify executor capabilities and prepare a new plan for preflight without repeating the invalid request.", job?.id || tr("尚未提交", "Not submitted"), receipt?.error || receipt?.detail || error),
        }),
      });
      close();
      location.hash = "chat/" + origin.conversation_id;
    } catch (e) {
      setError(e instanceof Error ? e.message : tr("无法请求 AI 修订", "AI revision unavailable"));
    } finally {
      setBusy(false);
    }
  };
  if (jobID && !job)
    return (
      <Modal
        title={tr("修复回执", "Repair receipt")}
        description={tr("查看原作业，不重复提交执行。", "Review the original job without resubmitting.")}
        open
        onOpenChange={(value) => {
          if (!value) close();
        }}
      >
        <div className="dialog-body">
          <p>{tr("正在读取原修复作业…", "Loading original job…")}</p>
          <ErrorBox message={error} />
        </div>
      </Modal>
    );
  return (
    <Modal
      title={tr("修复计划与备份", "Repair plan and backup")}
      description={tr("查看完整操作计划，预检通过后逐次确认执行。", "Review the full plan, then confirm each execution after preflight.")}
      wide
      open
      onOpenChange={(value) => {
        if (!value) close();
      }}
    >
      <div className="dialog-body form-stack">
        <ErrorBox message={error} />
        {receipt && <ReceiptDetails receipt={receipt} />}
        <p>
          {tr("这里的计划可修改业务文件、运行命令并重启服务。先预检，再逐次确认；AI 提出计划不代表已经执行。", "Plans may modify application files, run commands and restart services. Preflight and confirmation are required. AI proposals are not execution records.")}
        </p>
        {!job ? (
          <>
            {draft && <PlanSummary plan={draft} />}
            <details open={!draft?.title}>
              <summary>{tr("高级：查看或编辑原始计划", "Advanced: inspect or edit raw plan")}</summary>
              <label>
                {tr("完整计划", "Full plan")}
                <textarea
                  className="mono"
                  rows={10}
                  value={text}
                  onChange={(e) => setText(e.target.value)}
                />
              </label>
            </details>
            <small>
              {tr("填写明确的目录、备份范围、修改内容、执行命令、重启单元、验证步骤和恢复边界。命令使用 argv，不会自动添加 shell。", "Specify directories, backup scope, edits, commands, restart units, verification and recovery limits. Commands use argv without an automatic shell.")}
            </small>
          </>
        ) : (
          <>
            <p>
              <strong>{tr("作业：", "Job: ")}</strong>
              {job.id} ·{" "}
              {repairStatus(job)}
            </p>
            {job.plan && <PlanSummary plan={job.plan} />}
            {job.maintenance_hint && <p>{tr("当前维护建议：", "Maintenance advice: ")}{recordText(job.maintenance_hint)}</p>}
            <details>
              <summary>
                {job.operation === "execute"
                  ? tr("本次执行的完整计划", "Full execution plan")
                  : tr("预检的完整计划", "Full preflight plan")}
              </summary>
              <pre className="wrap-anywhere">
                {JSON.stringify(job.plan, null, 2)}
              </pre>
            </details>
            {receipt?.state === "previewed" && (
              <>
                {job.plan?.package_action ? (
                  <p>
                    {tr("执行器会核对已安装版本和可信来源，模拟实际升级事务，再保存版本与配置快照。升级后只核对安装版本，不提供自动降级。", "The executor verifies installed versions and trusted sources, simulates the transaction and snapshots versions and settings. Only installed versions are verified afterwards. No automatic downgrade.")}
                  </p>
                ) : serviceOnly(job.plan) ? (
                  <p>
                    {tr("本计划仅重启指定服务并核对实际状态，不修改文件，也不创建文件备份。", "Only restarts and checks specified services. No file edits or backups.")}
                  </p>
                ) : job.plan?.container_action ? (
                  <p>
                    {receipt.container_already_running
                      ? tr("同一容器已经运行。确认后仅核对当前状态并更新原处置记录，不会重新启动或重建容器。", "Container already running. Confirmation only checks status and updates the receipt. No restart or recreation.")
                      : tr("已核验本地容器身份和状态；执行前再次核验，完成后检查实际运行状态。此动作记录容器状态，不要求无关的文件备份。", "Local container identity and state verified. Rechecked before execution and runtime verified afterwards. No unrelated file backup needed.")}
                  </p>
                ) : (
                  <>
                    <p>
                      {tr("执行身份 UID ", "Execution UID ")}{receipt.run_uid} · {receipt.file_count}{" "}
                      {tr("个备份文件", " backup files")}
                    </p>
                    <p>
                      {tr("备份原始大小 ", "Original backup size ")}{mb(receipt.backup_bytes)}{tr("；含余量需", ". Required with margin: ")}{" "}
                      {mb(receipt.required_free_bytes)}{tr("，可用", ", available: ")}{" "}
                      {mb(receipt.available_bytes)}{tr("。", ".")}
                    </p>
                    <p>
                      {tr("执行前会再次核对目录和文件身份，完整备份校验成功后才执行。软件升级、数据库迁移和命令的外部副作用不保证能自动回退。", ". File identity is rechecked and full backups verified before execution. Upgrades, migrations and external command effects may be irreversible.")}
                    </p>
                  </>
                )}
                <label>
                  <input
                    type="checkbox"
                    checked={consent}
                    onChange={(e) => setConsent(e.target.checked)}
                  />
                  {tr("我已查看全部文件、命令、重启影响及恢复边界，同意以显示的权限执行这一份计划。", "I reviewed all files, commands, restart impact and recovery limits. I approve this exact plan with the displayed privileges.")}
                </label>
              </>
            )}
            {receipt?.backup_id && (
              <p>
                {tr("备份编号：", "Backup ID: ")}<code>{receipt.backup_id}</code> ·{" "}
                {receipt.backup_verified ? tr("校验通过", "Verified") : tr("待核验", "Pending verification")}
              </p>
            )}
            {receipt?.verified &&
              receipt.verification_scope !== "installed_package_versions" &&
              !partialRecovery(receipt) && (
                <p>{tr("执行和计划内验证已成功。漏洞修复还需回到漏洞页复扫确认。", "Execution and planned checks passed. Rescan in Vulnerabilities to confirm the fix.")}</p>
              )}
            {receipt?.recovery && !partialRecovery(receipt) && (
              <p>{recordText(receipt.recovery)}</p>
            )}
            {receipt && <FileRecovery receipt={receipt} />}
            {receipt?.note && <p>{recordText(receipt.note)}</p>}
          </>
        )}
        <div className="dialog-actions">
          <button className="btn subtle" onClick={close}>
            {tr("关闭", "Close")}
          </button>
          {(receipt?.error ||
            (receipt?.state === "failed" && receipt?.detail) ||
            error) &&
            (job?.plan || plan).conversation_id && (
              <button className="btn primary" disabled={busy} onClick={revise}>
                {tr("让 AI 根据失败原因修订", "Ask AI to revise after failure")}
              </button>
            )}
          {!job && (
            <button
              className="btn primary"
              disabled={busy}
              onClick={() => submit(false)}
            >
              {tr("检查权限、空间与备份范围", "Check permissions, space and backups")}
            </button>
          )}
          {receipt?.state === "previewed" && (
            <button
              className="btn danger"
              disabled={busy || !consent || !receipt.allowed}
              onClick={() => submit(true)}
            >
              {receipt.container_already_running
                ? tr("确认记录当前运行状态", "Record current runtime state")
                : tr("确认执行此计划", "Confirm this plan")}
            </button>
          )}
        </div>
      </div>
    </Modal>
  );
}

export function RepairPage({ api, revision, receiptID }: { api: API; revision: number; receiptID?: string }) {
  const [tick, setTick] = useState(0);
  const [showJobs, setShowJobs] = useState(false);
  const [jobsPage, setJobsPage] = useState(0);
  const [jobsRefresh, setJobsRefresh] = useState(0);
  const { data, error } = useResource<{
    available: boolean;
    permission: string;
  }>(api, receiptID ? "" : "/api/v1/repairs/capability", revision + tick, 5000);
  const jobList = useResource<{items: RepairJob[]}>(api, !receiptID && showJobs ? "/api/v1/repairs" : "", jobsRefresh);
  const jobs = jobList.data?.items || [];
  const lastPage = Math.max(0, Math.ceil(jobs.length / 10) - 1), page = Math.min(jobsPage, lastPage);
  const historyLink = location.hash.endsWith("?from=archive") ? "#changes/archive" : "#changes/repairs";
  const [open, setOpen] = useState<RepairPlan | null>(null);
  const [selected, setSelected] = useState<RepairJob>();
  const [receiptError, setReceiptError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    setSelected(undefined);
    setReceiptError("");
    if (receiptID && /^[0-9a-f]{32}$/.test(receiptID)) {
      api<RepairJob>(`/api/v1/repairs/${receiptID}`, { signal: controller.signal }).then(
        value => { if (!controller.signal.aborted) setSelected(value); },
        error => { if (!controller.signal.aborted) setReceiptError(String(error.message || error)); },
      );
    }
    return () => controller.abort();
  }, [api, receiptID]);
  useEffect(() => {
    if (receiptID) return;
    const t = setInterval(() => setTick((n) => n + 1), 5000);
    return () => clearInterval(t);
  }, [receiptID]);
  return (
    <div className="fluid-page">
      <PageTitle
        title={tr("修复与备份", "Repairs & backups")}
        subtitle={tr("手动确认修复，或开启授权范围内的 AI 持续自主处理。", "Confirm manually or allow continuous AI response within authorised limits.")}
      />
      <ErrorBox message={error} />
      <ErrorBox message={receiptError} />
      {receiptID && <a className="link-btn" href={historyLink}>{tr("← 返回变更记录", "← Back to changes")}</a>}
      {!receiptID && <>
      <AutonomyPanel
        api={api}
        revision={revision + tick}
        openReceipt={async (id) => {
          try {
            setSelected(await api<RepairJob>(`/api/v1/repairs/${id}`));
          } catch (e) {
            alert(e instanceof Error ? e.message : tr("读取回执失败", "Cannot read receipt"));
          }
        }}
      />
      <section className="section-card form-stack">
      <div className="section-heading">
        <div>
          <h2>{tr("手动修复", "Manual repairs")}</h2>
          <p>{recordText(data?.permission)}</p>
        </div>
        <strong>
          {!data ? tr("修复执行器状态待核对", "Repair executor unverified") : data.available
            ? tr("修复执行器已就绪", "Repair executor ready")
            : tr("修复执行器未就绪；安装新版助手后可使用", "Repair executor unavailable. Install the updated helper.")}
        </strong>
      </div>
      <div className="button-row">
      <button
        className="btn primary"
        disabled={!data?.available}
        onClick={() => setOpen(empty)}
      >
        {tr("新建修复计划", "New repair plan")}
      </button>
      <button className="btn subtle" aria-expanded={showJobs} onClick={() => { setShowJobs(!showJobs); setJobsPage(0); }}> {showJobs ? tr("收起作业明细", "Hide job details") : tr("查看全部作业（含计划预检）", "All jobs including preflights")} </button>
      </div>
      <p><a className="link-btn" href="#changes/repairs">{tr("查看修复执行结果与变更记录", "Repair results and changes")}</a> · <a className="link-btn" href="#changes/archive">{tr("查看归档记录", "View archive")}</a></p>
      {showJobs && <>
      <ErrorBox message={jobList.error || ""}/>
      <p className="help">{jobList.data ? tr("本次读取 {0} 项作业。", "{0} jobs loaded.", jobs.length) : tr("正在读取作业…", "Loading jobs…")} <button className="link-btn" onClick={() => setJobsRefresh(n => n+1)}>{tr("刷新作业", "Refresh jobs")}</button></p>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{tr("时间", "Time")}</th>
              <th>{tr("作业", "Job")}</th>
              <th>{tr("结果", "Result")}</th>
              <th>{tr("备份", "Backup")}</th>
            </tr>
          </thead>
          <tbody>
            {jobs.slice(page*10, (page+1)*10).map((j) => (
              <tr key={j.id}>
                <td>{time(j.created)}</td>
                <td>
                  <button
                    className="link-btn"
                    onClick={async () => {
                      const v = await api<RepairJob>(`/api/v1/repairs/${j.id}`);
                      setSelected(v);
                    }}
                  >
                    {j.operation === "inspect"
                      ? tr("计划预检", "Preflight")
                      : j.operation === "autonomous"
                        ? tr("AI 自主执行", "Autonomous AI")
                        : tr("执行修复", "Run repair")}{" "}
                    · {j.id.slice(0, 8)}
                  </button>
                </td>
                <td>
                  {repairStatus(j)}
                </td>
                <td>{j.receipt.backup_id || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {lastPage>0 && <div className="button-row"><button className="btn subtle" disabled={page===0} onClick={() => setJobsPage(page-1)}>{tr("上一页", "Previous")}</button><span>{page+1} / {lastPage+1}</span><button className="btn subtle" disabled={page===lastPage} onClick={() => setJobsPage(page+1)}>{tr("下一页", "Next")}</button></div>}
      </>}
      </section>
      </>}
      {selected && (
        <Modal
          title={tr("修复回执", "Repair receipt")}
          description={tr("实际执行结果和备份恢复入口。", "Actual results and backup recovery.")}
          open
          onOpenChange={(value) => {
            if (!value) {
              setSelected(undefined);
              if (receiptID) location.hash = historyLink;
            }
          }}
          wide
        >
          <div className="dialog-body">
            <h3>
              {repairStatus(selected)}
            </h3>
            <ReceiptDetails receipt={selected.receipt} />
            {selected.maintenance_hint && <p>{tr("当前维护建议：", "Maintenance advice: ")}{recordText(selected.maintenance_hint)}</p>}
            {selected.plan && <><h4>{tr("提交的计划（实际结果以回执为准）", "Submitted plan (see receipt for actual outcome)")}</h4><PlanSummary plan={selected.plan} /></>}
            {!partialRecovery(selected.receipt) && (
              <p>{recordText(selected.receipt.recovery)}</p>
            )}
            <p>{recordText(selected.receipt.note)}</p>
            {selected.receipt.automatically_restored &&
              !partialRecovery(selected.receipt) && (
                <p>{tr("本次修改已自动恢复，原问题仍需处理。", "Changes automatically restored. Original issue remains.")}</p>
              )}
            {selected.receipt.recovery_error && (
              <ErrorBox
                message={tr("恢复未完成：{0}", "Recovery incomplete: {0}", recordText(selected.receipt.recovery_error))}
              />
            )}
            <FileRecovery receipt={selected.receipt} />
            <details>
              <summary>{tr("完整执行证据与回执", "Full evidence and receipt")}</summary>
              <pre className="wrap-anywhere">
                {JSON.stringify(selected, null, 2)}
              </pre>
            </details>
            {!selected.plan?.package_action &&
              !partialRecovery(selected.receipt) &&
              (selected.file_recovery_available ||
                selected.container_recovery_available) && (
                <button
                  className="btn danger"
                  onClick={async () => {
                    try {
                      const p = await api<RepairPlan>(
                        `/api/v1/repairs/${selected.id}/recovery-plan`,
                        { method: "POST", body: "{}" },
                      );
                      setSelected(undefined);
                      setOpen(p);
                    } catch (e) {
                      alert(
                        e instanceof Error ? e.message : tr("读取恢复计划失败", "Could not read recovery plan"),
                      );
                    }
                  }}
                >
                  {selected.container_recovery_available
                    ? tr("检查恢复容器运行的条件…", "Checking container recovery…")
                    : selected.plan?.restart_units?.length
                      ? tr("预览文件恢复与服务重启…", "Preview file restore and service restart…")
                      : tr("预览文件恢复计划…", "Preview file restore…")}
                </button>
              )}
            {selected.operation !== "inspect" && !["preflight_rejected", "not_started", "no_candidate"].includes(selected.outcome || "") &&
              !selected.file_recovery_available &&
              !selected.container_recovery_available &&
              !partialRecovery(selected.receipt) &&
              !selected.receipt.automatically_restored && (
                <p>
                  {tr("本作业不提供自动恢复。软件升级、命令、数据库和重启无法仅靠文件备份还原；请保留回执并制定单独的恢复计划。", "No automatic recovery. File backups alone cannot undo upgrades, commands, database changes or restarts. Keep receipts and prepare a separate recovery plan.")}
                </p>
              )}
          </div>
        </Modal>
      )}
      {open && (
        <RepairDialog api={api} plan={open} close={() => setOpen(null)} />
      )}
    </div>
  );
}
