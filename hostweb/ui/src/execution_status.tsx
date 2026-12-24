import { tr } from "./language";
import { recordText } from "./record-text";
import { useEffect, useState } from "react";
import { useResource, type API } from "./api";
import { time } from "./components";
import type { Summary } from "./types";

export type ExecutionBudget = {
  allowed: boolean; code: string; detail: string;
  hour_used: number; day_used: number; failures: number;
  max_per_hour: number; max_per_day: number; max_failures: number;
  retry_at?: string;
};

export function ExecutionBudgetNotice({ value }: { value?: ExecutionBudget }) {
  if (!value || value.allowed) return null;
  return <div className="notice" role="status" aria-label={tr("自主执行受限", "Autonomous execution limited")}>
    <strong>{tr("已授权，但新的 AI 自主处置暂缓", "Authorised, new AI actions paused")}</strong>
    <p>{recordText(value.detail)}</p>
    <p>{tr("小时额度 ", "Hourly quota ")}{value.hour_used}/{value.max_per_hour}{tr(" · 日额度 ", " · Daily quota ")}{value.day_used}/{value.max_per_day}{tr(" · 执行失败或影响未知 ", " · Failed or impact unknown ")}{value.failures}/{value.max_failures}</p>
    <small>{value.retry_at ? tr("按当前记录最早 {0} 重新检查额度；仍须通过执行器预检。", "Next quota check no earlier than {0}. Executor preflight still required.", time(value.retry_at)) : tr("恢复时间尚不能确定，请在修复与备份中核对阻断原因。", "Recovery time unknown. Check blockers in Repairs & backups.")}</small>
  </div>;
}

export function HomeExecutionStatus({ api, go, summary, snapshotPending, revision }: { api: API; go: (page:string)=>void; summary?: Summary; snapshotPending?: boolean; revision: number }) {
  const [tick,setTick]=useState(0);
  useEffect(()=>{const timer=setInterval(()=>setTick(n=>n+1),30000);return()=>clearInterval(timer);},[]);
  const read=useResource<{ enabled:boolean; effective_enabled:boolean; execution_budget:ExecutionBudget; error:string }>(api,"/api/v1/autonomy/status",tick+revision,10000);
  const auto = read.error || read.data?.error ? undefined : read.data;
  const emergency = summary?.emergency;
  const replay = summary?.status.replay;
  const blocked = summary && (!summary.status.storage_ok || summary.status.network !== "active" || summary.status.collector !== "connected");
  return <section className="fs-card fs-authority" aria-label={tr("处置权限", "Action permissions")}>
    <header className="fs-head"><h3>{tr("处置权限", "Action permissions")}</h3><span className="fs-sub">{replay ? tr("离线回放，不执行处置", "Offline replay · No actions") : snapshotPending ? tr("规则和紧急停服取自上次快照", "Rules and emergency stop reflect the last snapshot") : tr("三个开关互相独立", "Three independent controls")}</span></header>
    <div className="fs-permissions">
      <button type="button" onClick={()=>go("settings")}><span>{tr("规则自动封禁", "Automatic rule block")}</span><strong>{!summary ? tr("待核实", "Unverified") : replay ? tr("回放中", "Replaying") : summary.status.mode === "observe" ? tr("仅观察", "Observe only") : blocked ? tr("已开，运行受限", "On, limited") : summary.protection?.automatic ? tr("已开启", "On") : tr("待核实", "Unverified")}</strong></button>
      <button type="button" onClick={()=>go("repairs")}><span>{tr("AI 自主处置", "Autonomous AI actions")}</span><strong>{!auto ? tr("待核实", "Unverified") : replay ? tr("回放中", "Replaying") : !auto.enabled ? tr("已暂停", "Paused") : !auto.effective_enabled || auto.execution_budget?.allowed === false ? tr("已开，暂缓执行", "On, execution on hold") : tr("已启用", "Enabled")}</strong></button>
      <button type="button" onClick={()=>go("settings/emergency")} className={emergency?.enabled && !replay ? "is-sensitive" : ""}><span>{tr("AI 紧急停服", "AI emergency stop")}</span><strong>{!emergency ? tr("待核实", "Unverified") : replay ? tr("回放中", "Replaying") : !emergency.enabled ? tr("已关闭", "Off") : emergency.available ? tr("已开启", "On") : tr("已开，助手不可用", "On, helper unavailable")}</strong></button>
    </div>
    {emergency?.enabled && !replay && <p className="fs-permission-note">{tr("暂停自主处置不会关闭紧急停服。同一服务满足双重审计证据要求时，AI 仍可独立评估停服。", "Pausing autonomous actions leaves emergency stops enabled. AI may independently assess stopping a service when two qualifying audit events implicate the same service.")}<button className="link-btn" onClick={()=>go("settings/emergency")}>{tr("核对设置", "Review settings")}</button></p>}
    {(read.error || read.data?.error) && <p className="quiet" role="status">{tr("暂时无法确认自主处置权限。", "Autonomous permissions are unconfirmed.")}<button className="link-btn" onClick={read.retry}>{tr("重新读取", "Reload")}</button></p>}
    {auto?.enabled && <ExecutionBudgetNotice value={auto.execution_budget}/>}
  </section>;
}
