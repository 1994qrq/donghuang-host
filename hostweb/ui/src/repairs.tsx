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
const states: Record<string, string> = {
  queued: "等待执行器",
  running: "执行中",
  previewed: "预检完成",
  backed_up: "备份校验完成，正在修复",
  succeeded: "执行及计划内检查通过",
  failed: "执行失败，查看回执",
  receipt_unreadable: "无法读取执行回执",
  executor_unavailable: "执行器离线",
  delayed: "仍在排队，等待执行器接收",
};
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
  if (partialRecovery(job.receipt)) return "部分文件未恢复，需核对";
  if (job.outcome === "preflight_rejected") return "预检未通过 · 未执行修复";
  if (job.outcome === "no_candidate") return "当前软件源无可升级候选 · 未执行升级";
  if (job.outcome === "not_started") return "执行器确认未开始修改";
  if (job.outcome === "failed_unknown" && (job.operation === "execute" || job.operation === "autonomous")) return "执行失败 · 实际影响待核对";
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
        <p role="status">{receipt.detail}</p>
      )}
      {!!files.length && <section><h4>{receipt.state === "succeeded" && receipt.verified ? "执行时已核验写入的文件" : "进入写入步骤的文件（最终内容见回执）"}</h4><ul>{files.map(path => <li key={path}><code>{path}</code></li>)}</ul></section>}
      {!!receipt.restarted_units?.length && <p>{receipt.state === "succeeded" && receipt.verified ? "执行时已核验重启的服务" : "进入重启步骤的服务（结果待核对）"}：{receipt.restarted_units.join("、")}</p>}
      {receipt.verification_scope === "installed_package_versions" && (
        <section
          className="section-card form-stack"
          aria-label="软件包验证范围"
        >
          <strong>只确认安装版本，业务与原漏洞仍待复测。</strong>
          {!!receipt.packages?.length && (
            <ul>
              {receipt.packages.map((item) => (
                <li key={item.name}>
                  <code>{item.name}</code> · {item.before} → {item.after}
                </li>
              ))}
            </ul>
          )}
          <p>本次包升级不提供自动降级。</p>
        </section>
      )}
    </>
  );
}

function FileRecovery({ receipt }: { receipt: RepairJob["receipt"] }) {
  if (!receipt.recovery_files && !receipt.recovery_partial) return null;
  const labels = {
    restored: "已恢复原文件",
    already_original: "已是原始内容，无需恢复",
    not_restored: "未恢复，需要核对",
  };
  return (
    <section className="section-card form-stack" aria-label="逐文件恢复结果">
      <h4>文件恢复结果</h4>
      {partialRecovery(receipt) && (
        <ErrorBox message="恢复尚未全部完成。请按下列文件结果人工核对，不能视为已经恢复原状。" />
      )}
      <ul>
        {receipt.recovery_files?.map((file, index) => (
          <li key={`${file.path}-${index}`}>
            <code className="wrap-anywhere">{file.path}</code>
            <p>
              <strong>{labels[file.state] || "恢复状态待核对"}</strong>
            </p>
            {file.error && <p className="wrap-anywhere">原因：{file.error}</p>}
          </li>
        ))}
      </ul>
    </section>
  );
}

function PlanSummary({ plan }: { plan: RepairPlan }) {
  return (
    <section className="section-card form-stack">
      <h3>{plan.title || "尚未填写修复目标"}</h3>
      {plan.package_action ? (
        <div>
          <strong>升级已安装软件</strong>
          <p>
            包管理器：
            {["apt", "dnf"].includes(plan.package_action.manager)
              ? plan.package_action.manager.toUpperCase()
              : "由执行器核定"}
          </p>
          <ul>
            {(plan.package_action.packages || []).map((item) => (
              <li key={item.name}>
                <code className="wrap-anywhere">{item.name}</code> ·{" "}
                {item.installed_version || "当前版本待核对"} →{" "}
                {item.target_version || "由执行器核定可升级版本"}
              </li>
            ))}
          </ul>
        </div>
      ) : plan.container_action ? (
        <p>
          <strong>
            {plan.container_action.operation === "stop"
              ? "停止本地容器"
              : "恢复容器运行"}
            ：
          </strong>
          <code className="wrap-anywhere">{plan.container_action.id}</code> ·
          原生检查实际运行状态并复查
        </p>
      ) : serviceOnly(plan) ? (
        <p>
          <strong>执行范围：</strong>指定服务的重启与实际状态核验
        </p>
      ) : (
        <p>
          <strong>工作目录：</strong>
          <code>{plan.workspace || "未填写"}</code>
        </p>
      )}
      {!!plan.changes?.length && (
        <div>
          <strong>修改文件</strong>
          <ul>
            {plan.changes.map((c, i) => (
              <li key={i}>
                <code>{c.path}</code> ·{" "}
                {c.edits?.length ? `${c.edits.length} 处定点修改` : "替换内容"}
              </li>
            ))}
          </ul>
        </div>
      )}
      {!!plan.commands?.length && (
        <div>
          <strong>执行步骤</strong>
          <ol>
            {plan.commands.map((c, i) => (
              <li key={i}>
                <p>{c.purpose}</p>
                <p>
                  命令目录：<code className="wrap-anywhere">{c.cwd}</code> ·
                  账户：{c.run_as || "按本次执行授权"}
                </p>
                <code className="wrap-anywhere">{JSON.stringify(c.argv)}</code>
              </li>
            ))}
          </ol>
        </div>
      )}
      {!!plan.restart_units?.length && (
        <p>
          <strong>重启服务：</strong>
          {plan.restart_units.join("、")}
        </p>
      )}
      <p>
        <strong>备份范围：</strong>
        {plan.package_action
          ? "安装版本与包配置快照（不等于可以自动降级）"
          : plan.container_action
            ? "容器身份与运行状态快照（不涉及文件修改）"
            : serviceOnly(plan)
              ? "服务状态核验记录（不修改文件，不创建文件备份）"
              : plan.backup_paths?.length
                ? plan.backup_paths.join("、")
                : "未指定文件备份"}
      </p>
      {!!plan.verify?.length && (
        <div>
          <strong>验证步骤</strong>
          <ul>
            {plan.verify.map((c, i) => (
              <li key={i}>
                {c.purpose}
                <br />
                <code className="wrap-anywhere">{JSON.stringify(c.argv)}</code>
              </li>
            ))}
          </ul>
        </div>
      )}
      <p>
        <strong>恢复边界：</strong>
        {plan.package_action
          ? plan.rollback_boundary || "不提供自动降级，业务和原漏洞需单独复测。"
          : plan.rollback_boundary || "尚未说明"}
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
      setError(e instanceof Error ? e.message : "请求失败");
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
          text: `修复作业 ${job?.id || "尚未提交"} 未能继续。请读取最新修复回执，解释并修正计划：${receipt?.error || receipt?.detail || error}。请核对执行器能力，不重复提交原来无效的计划。先给出可通过预检的新方案。`,
        }),
      });
      close();
      location.hash = "chat/" + origin.conversation_id;
    } catch (e) {
      setError(e instanceof Error ? e.message : "无法请求 AI 修订");
    } finally {
      setBusy(false);
    }
  };
  if (jobID && !job)
    return (
      <Modal
        title="修复回执"
        description="查看原作业，不重复提交执行。"
        open
        onOpenChange={(value) => {
          if (!value) close();
        }}
      >
        <div className="dialog-body">
          <p>正在读取原修复作业…</p>
          <ErrorBox message={error} />
        </div>
      </Modal>
    );
  return (
    <Modal
      title="修复计划与备份"
      description="查看完整操作计划，预检通过后逐次确认执行。"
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
          这里的计划可修改业务文件、运行命令并重启服务。先预检，再逐次确认；AI
          提出计划不代表已经执行。
        </p>
        {!job ? (
          <>
            {draft && <PlanSummary plan={draft} />}
            <details open={!draft?.title}>
              <summary>高级：查看或编辑原始计划</summary>
              <label>
                完整计划
                <textarea
                  className="mono"
                  rows={10}
                  value={text}
                  onChange={(e) => setText(e.target.value)}
                />
              </label>
            </details>
            <small>
              填写明确的目录、备份范围、修改内容、执行命令、重启单元、验证步骤和恢复边界。命令使用
              argv，不会自动添加 shell。
            </small>
          </>
        ) : (
          <>
            <p>
              <strong>作业：</strong>
              {job.id} ·{" "}
              {repairStatus(job)}
            </p>
            {job.plan && <PlanSummary plan={job.plan} />}
            {job.maintenance_hint && <p>当前维护建议：{job.maintenance_hint}</p>}
            <details>
              <summary>
                {job.operation === "execute"
                  ? "本次执行的完整计划"
                  : "预检的完整计划"}
              </summary>
              <pre className="wrap-anywhere">
                {JSON.stringify(job.plan, null, 2)}
              </pre>
            </details>
            {receipt?.state === "previewed" && (
              <>
                {job.plan?.package_action ? (
                  <p>
                    执行器会核对已安装版本和可信来源，模拟实际升级事务，再保存版本与配置快照。升级后只核对安装版本，不提供自动降级。
                  </p>
                ) : serviceOnly(job.plan) ? (
                  <p>
                    本计划仅重启指定服务并核对实际状态，不修改文件，也不创建文件备份。
                  </p>
                ) : job.plan?.container_action ? (
                  <p>
                    {receipt.container_already_running
                      ? "同一容器已经运行。确认后仅核对当前状态并更新原处置记录，不会重新启动或重建容器。"
                      : "已核验本地容器身份和状态；执行前再次核验，完成后检查实际运行状态。此动作记录容器状态，不要求无关的文件备份。"}
                  </p>
                ) : (
                  <>
                    <p>
                      执行身份 UID {receipt.run_uid} · {receipt.file_count}{" "}
                      个备份文件
                    </p>
                    <p>
                      备份原始大小 {mb(receipt.backup_bytes)}；含余量需{" "}
                      {mb(receipt.required_free_bytes)}，可用{" "}
                      {mb(receipt.available_bytes)}。
                    </p>
                    <p>
                      执行前会再次核对目录和文件身份，完整备份校验成功后才执行。软件升级、数据库迁移和命令的外部副作用不保证能自动回退。
                    </p>
                  </>
                )}
                <label>
                  <input
                    type="checkbox"
                    checked={consent}
                    onChange={(e) => setConsent(e.target.checked)}
                  />
                  我已查看全部文件、命令、重启影响及恢复边界，同意以显示的权限执行这一份计划。
                </label>
              </>
            )}
            {receipt?.backup_id && (
              <p>
                备份编号：<code>{receipt.backup_id}</code> ·{" "}
                {receipt.backup_verified ? "校验通过" : "待核验"}
              </p>
            )}
            {receipt?.verified &&
              receipt.verification_scope !== "installed_package_versions" &&
              !partialRecovery(receipt) && (
                <p>执行和计划内验证已成功。漏洞修复还需回到漏洞页复扫确认。</p>
              )}
            {receipt?.recovery && !partialRecovery(receipt) && (
              <p>{receipt.recovery}</p>
            )}
            {receipt && <FileRecovery receipt={receipt} />}
            {receipt?.note && <p>{receipt.note}</p>}
          </>
        )}
        <div className="dialog-actions">
          <button className="btn subtle" onClick={close}>
            关闭
          </button>
          {(receipt?.error ||
            (receipt?.state === "failed" && receipt?.detail) ||
            error) &&
            (job?.plan || plan).conversation_id && (
              <button className="btn primary" disabled={busy} onClick={revise}>
                让 AI 根据失败原因修订
              </button>
            )}
          {!job && (
            <button
              className="btn primary"
              disabled={busy}
              onClick={() => submit(false)}
            >
              检查权限、空间与备份范围
            </button>
          )}
          {receipt?.state === "previewed" && (
            <button
              className="btn danger"
              disabled={busy || !consent || !receipt.allowed}
              onClick={() => submit(true)}
            >
              {receipt.container_already_running
                ? "确认记录当前运行状态"
                : "确认执行此计划"}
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
        title="修复与备份"
        subtitle="手动确认修复，或开启授权范围内的 AI 持续自主处理。"
      />
      <ErrorBox message={error} />
      <ErrorBox message={receiptError} />
      {receiptID && <a className="link-btn" href={historyLink}>← 返回变更记录</a>}
      {!receiptID && <>
      <AutonomyPanel
        api={api}
        revision={revision + tick}
        openReceipt={async (id) => {
          try {
            setSelected(await api<RepairJob>(`/api/v1/repairs/${id}`));
          } catch (e) {
            alert(e instanceof Error ? e.message : "读取回执失败");
          }
        }}
      />
      <p>
        {!data ? "修复执行器状态待核对" : data.available
          ? "修复执行器已就绪"
          : "修复执行器未就绪；安装新版助手后可使用"}{" "}
        · {data?.permission}
      </p>
      <button
        className="btn primary"
        disabled={!data?.available}
        onClick={() => setOpen(empty)}
      >
        新建修复计划
      </button>
      <p><a className="link-btn" href="#changes/repairs">查看修复执行结果与变更记录</a> · <a className="link-btn" href="#changes/archive">查看归档记录</a></p>
      <button className="btn subtle" aria-expanded={showJobs} onClick={() => { setShowJobs(!showJobs); setJobsPage(0); }}> {showJobs ? "收起作业明细" : "查看全部作业（含计划预检）"} </button>
      {showJobs && <>
      <ErrorBox message={jobList.error || ""}/>
      <p className="help">{jobList.data ? `本次读取 ${jobs.length} 项作业。` : "正在读取作业…"} <button className="link-btn" onClick={() => setJobsRefresh(n => n+1)}>刷新作业</button></p>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>时间</th>
              <th>作业</th>
              <th>结果</th>
              <th>备份</th>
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
                      ? "计划预检"
                      : j.operation === "autonomous"
                        ? "AI 自主执行"
                        : "执行修复"}{" "}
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
      {lastPage>0 && <div className="button-row"><button className="btn subtle" disabled={page===0} onClick={() => setJobsPage(page-1)}>上一页</button><span>{page+1} / {lastPage+1}</span><button className="btn subtle" disabled={page===lastPage} onClick={() => setJobsPage(page+1)}>下一页</button></div>}
      </>}
      </>}
      {selected && (
        <Modal
          title="修复回执"
          description="实际执行结果和备份恢复入口。"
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
            {selected.maintenance_hint && <p>当前维护建议：{selected.maintenance_hint}</p>}
            {selected.plan && <><h4>提交的计划（实际结果以回执为准）</h4><PlanSummary plan={selected.plan} /></>}
            {!partialRecovery(selected.receipt) && (
              <p>{selected.receipt.recovery}</p>
            )}
            <p>{selected.receipt.note}</p>
            {selected.receipt.automatically_restored &&
              !partialRecovery(selected.receipt) && (
                <p>本次修改已自动恢复，原问题仍需处理。</p>
              )}
            {selected.receipt.recovery_error && (
              <ErrorBox
                message={`恢复未完成：${selected.receipt.recovery_error}`}
              />
            )}
            <FileRecovery receipt={selected.receipt} />
            <details>
              <summary>完整执行证据与回执</summary>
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
                        e instanceof Error ? e.message : "读取恢复计划失败",
                      );
                    }
                  }}
                >
                  {selected.container_recovery_available
                    ? "检查恢复容器运行的条件…"
                    : selected.plan?.restart_units?.length
                      ? "预览文件恢复与服务重启…"
                      : "预览文件恢复计划…"}
                </button>
              )}
            {selected.operation !== "inspect" && !["preflight_rejected", "not_started", "no_candidate"].includes(selected.outcome || "") &&
              !selected.file_recovery_available &&
              !selected.container_recovery_available &&
              !partialRecovery(selected.receipt) &&
              !selected.receipt.automatically_restored && (
                <p>
                  本作业不提供自动恢复。软件升级、命令、数据库和重启无法仅靠文件备份还原；请保留回执并制定单独的恢复计划。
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
