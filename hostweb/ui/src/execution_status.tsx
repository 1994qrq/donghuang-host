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
  return <div className="notice" role="status" aria-label="自主执行受限">
    <strong>已授权，但新的 AI 自主处置暂缓</strong>
    <p>{value.detail}</p>
    <p>小时额度 {value.hour_used}/{value.max_per_hour} · 日额度 {value.day_used}/{value.max_per_day} · 执行失败或影响未知 {value.failures}/{value.max_failures}</p>
    <small>{value.retry_at ? `按当前记录最早 ${time(value.retry_at)} 重新检查额度；仍须通过执行器预检。` : "恢复时间尚不能确定，请在修复与备份中核对阻断原因。"}</small>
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
  return <section className="fs-card fs-authority" aria-label="处置权限">
    <header className="fs-head"><h3>处置权限</h3><span className="fs-sub">{replay ? "离线回放，不执行处置" : snapshotPending ? "规则和紧急停服取自上次快照" : "三个开关互相独立"}</span></header>
    <div className="fs-permissions">
      <button type="button" onClick={()=>go("settings")}><span>规则自动封禁</span><strong>{!summary ? "待核实" : replay ? "回放中" : summary.status.mode === "observe" ? "仅观察" : blocked ? "已开，运行受限" : summary.protection?.automatic ? "已开启" : "待核实"}</strong></button>
      <button type="button" onClick={()=>go("repairs")}><span>AI 自主处置</span><strong>{!auto ? "待核实" : replay ? "回放中" : !auto.enabled ? "已暂停" : !auto.effective_enabled || auto.execution_budget?.allowed === false ? "已开，暂缓执行" : "已启用"}</strong></button>
      <button type="button" onClick={()=>go("settings/emergency")} className={emergency?.enabled && !replay ? "is-sensitive" : ""}><span>AI 紧急停服</span><strong>{!emergency ? "待核实" : replay ? "回放中" : !emergency.enabled ? "已关闭" : emergency.available ? "已开启" : "已开，助手不可用"}</strong></button>
    </div>
    {emergency?.enabled && !replay && <p className="fs-permission-note">暂停自主处置不会关闭紧急停服。满足入侵证据和严重风险条件时，AI 仍可独立评估停服。<button className="link-btn" onClick={()=>go("settings/emergency")}>核对设置</button></p>}
    {(read.error || read.data?.error) && <p className="quiet" role="status">暂时无法确认自主处置权限。<button className="link-btn" onClick={read.retry}>重新读取</button></p>}
    {auto?.enabled && <ExecutionBudgetNotice value={auto.execution_budget}/>}
  </section>;
}
