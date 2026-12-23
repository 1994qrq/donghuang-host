import { tr, labelsForUI } from "./language";

type Window = { bytes: number; seconds: number; limit_bytes: number; causes: { name: string; bytes: number }[] };
export type OwnWrites = { state: "collecting" | "normal" | "high"; basis: "process_io" | "file_payload"; hour: Window; day: Window };

const causes: Record<string, string> = labelsForUI(() => ({
  "host_state/action_intent": tr("处置前的记录", "Records before an action"),
  "host_state/action_receipt": tr("处置结果", "Action results"),
  "host_state/audit_sensor": tr("系统审计发现（文件改动、程序启动、外连）", "Audit findings (file changes, programs, connections)"),
  "host_state/autonomy_receipt": tr("自主处置结果", "Autonomous action results"),
  "host_state/behavior": tr("进程与连接巡检", "Process and connection checks"),
  "host_state/block_effects": tr("封禁效果核对", "Block verification"),
  "host_state/config_change": tr("设置变更", "Settings changes"),
  "host_state/correlation_delta": tr("告警关联", "Alert correlation"),
  "host_state/emergency": tr("紧急处置", "Emergency actions"),
  "host_state/exposure_verify": tr("暴露面核对", "Exposure checks"),
  "host_state/journal_action_receipt": tr("系统日志触发的处置结果", "Actions from system logs"),
  "host_state/journal_alert": tr("系统日志告警", "System log alerts"),
  "host_state/journal_checkpoint": tr("系统日志定期保存", "Routine system log saves"),
  "host_state/journal_nonbulk_event": tr("系统日志事件", "System log events"),
  "host_state/journal_security": tr("系统日志安全事件", "System log security events"),
  "host_state/maintenance": tr("维护窗口", "Maintenance windows"),
  "host_state/other": tr("其他完整保存", "Other full saves"),
  "host_state/posture_refresh": tr("安全基线核对", "Baseline checks"),
  "host_state/remediation": tr("修复记录", "Remediation records"),
  "host_state/sensor": tr("采集器发现", "Sensor findings"),
  "host_state/service_control": tr("服务处置", "Service actions"),
  "host_state/startup": tr("启动时的保存", "Startup saves"),
  "host_state/triage": tr("告警研判", "Alert triage"),
  "host_state/web_action_receipt": tr("网站日志触发的处置结果", "Actions from web logs"),
  "host_state/web_batch_checkpoint": tr("网站日志定期保存", "Routine web log saves"),
  "host_state/web_batch_urgent": tr("网站日志安全事件", "Web log security events"),
  autonomy: tr("自主巡检状态", "Autonomy state"),
  autonomy_archive: tr("自主巡检归档", "Autonomy archive"),
  autonomy_cursor: tr("自主巡检进度", "Autonomy progress"),
  autonomy_delta: tr("自主巡检增量", "Autonomy deltas"),
  conversations: tr("AI 对话", "AI conversations"),
  host_delta: tr("主机状态增量", "Host state deltas"),
  inventory: tr("资产清单", "Asset inventory"),
  other_config: tr("其他设置文件", "Other settings files"),
  vulnerabilities: tr("漏洞快照", "Vulnerability snapshots"),
  vulnerability_feeds: tr("漏洞情报下载", "Vulnerability feeds"),
}));
const size = (n: number) => n >= 1073741824 ? `${(n / 1073741824).toFixed(1)} GiB` : `${Math.round(n / 1048576)} MiB`;
const span = (seconds: number) => seconds < 5400
  ? tr("{0} 分钟", "{0} min", Math.round(seconds / 60))
  : tr("{0} 小时", "{0} h", Math.round(seconds / 3600));

export const ownWriteWarning = (w?: OwnWrites) =>
  w?.state === "high" ? tr("东皇钟写盘异常偏多", "Donghuang is writing too much") : "";

export function OwnWriteDetails({ value: w }: { value?: OwnWrites }) {
  if (!w) return <p>{tr("未取得写盘速率，无法判断是否异常。", "Write rate unavailable. Cannot tell whether it is abnormal.")}</p>;
  if (w.state === "collecting") return <p>{tr("写盘速率正在积累采样，满一小时前无法判断是否偏多。", "Collecting write samples. No verdict before about an hour.")}</p>;
  const high = w.state === "high";
  const over = high && w.hour.bytes < w.hour.limit_bytes ? w.day : w.hour;
  return <div className="own-writes" role={high ? "status" : undefined}>
    {high && <strong className="budget-warning">{ownWriteWarning(w)}</strong>}
    <p>{tr("最近 {0}写入 {1} · 最近 {2}写入 {3}。提醒线为每小时 {4} 或每天 {5}。", "{1} in the last {0} · {3} in the last {2}. Warns at {4} an hour or {5} a day.",
      span(w.hour.seconds), size(w.hour.bytes), span(w.day.seconds), size(w.day.bytes), size(w.hour.limit_bytes), size(w.day.limit_bytes))}
      {w.basis === "file_payload" && tr(" 内核计数不可读，此处按文件载荷估算，实际会更多。", " The kernel counter is unreadable. Estimated from file payloads; the real figure is higher.")}</p>
    {high && <>
      <p>{tr("检测和取证照常进行。通常是主机上有程序在反复触发同一类记录，请先核对下面写入最多的几项。持续不降时，请带上这些数字反馈给项目。", "Detection and evidence continue. Usually some program on this host keeps triggering the same kind of record. Check the largest items below. If it does not settle, report these figures to the project.")}</p>
      <ul>{over.causes.map(c => <li key={c.name}>{causes[c.name] ?? c.name}{tr("：", ": ")}{size(c.bytes)}</li>)}</ul>
    </>}
  </div>;
}
