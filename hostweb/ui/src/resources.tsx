import { useEffect, useState } from "react";
import type { ReactNode } from "react";
import { CaretDownIcon } from "@phosphor-icons/react";
import { API, useResource } from "./api";
import { time } from "./components";
import "./resources.css";
import {CapacityDetails, capacityWarning, type SnapshotCapacity} from "./snapshot-capacity";

type Resources = {
  probe_sampling?: {available:boolean;at:string;detail:string;counters?:Record<string,number>};
  model_daily_budget?: {state:string;detail:string;reset_at:string;budget:{daily_limit:number;emergency_limit:number;used:number;emergency_used:number}};
  journald?: {state:string;available:boolean;gb_per_day?:number;bytes_per_second?:number;window_seconds?:number;detail?:string;sampled_at:string};
  budget: {
    mode: string; reason: string; background_workers: number; inventory_interval_seconds: number;
    paused_since?: string; last_inventory_at?: string; resume_condition: string;
	    sample: { at: string; known: boolean; effective_cpus: number; host_available_bytes: number; memory_limit_bytes: number; memory_used_bytes: number; memory_headroom_bytes: number; detail: string };
    jobs: { name: string; phase: string; state: string; since: string }[];
  };
  persistence: {
    vulnerability_snapshot?: SnapshotCapacity;
    delta_sensor_compressed_records?: number;
    journal_nonbulk_full_decisions_by_reason?: {record_over_32k?: number};
    files?: Record<string, { writes: number; persisted_bytes: number; failures: number }>;
    ledger?: { process_io_available: boolean; process_write_bytes_since_agent_start: number; attributed_payload_bytes: number };
  };
  disk?: {
    sample?: { known: boolean; available_bytes: number; reserved_bytes: number; free_inodes?: number };
    margin_bytes?: number;
    diagnostics?: { used_bytes:number; max_bytes:number; files:number; retention_days:number };
    evidence_retention?: {event_limit:number;alert_limit:number;policy:string};
  };
};
const modes: Record<string,string> = {normal:"后台调度正常",limited:"后台扫描已限速",paused:"后台扫描等待资源",unknown:"资源状态待核验"};
const states: Record<string,string> = {queued:"排队中",paused:"等待内存恢复",running:"执行中",waiting:"等待外部响应"};
const snapshotLabels = {
  failed: "总览刷新失败",
  initial: "等待首份快照",
  pending: "有新数据待同步",
  running: "后台更新中",
  stale: "快照待更新",
  fresh: "已同步",
  cached: "上次记录",
};
export type SnapshotState = keyof typeof snapshotLabels;
const mib = (n: number) => `${Math.round(n / 1048576)} MiB`;
const gib = (n: number) => `${(n / 1073741824).toFixed(n >= 10 * 1073741824 ? 0 : 1)} GiB`;

export function ResourceStatus({ api, snapshotAt, state, children }: {
  api: API; snapshotAt?: string; state: SnapshotState; children: ReactNode;
}) {
  const [tick,setTick] = useState(0);
  useEffect(() => { const t=setInterval(()=>setTick(n=>n+1),10000); return ()=>clearInterval(t); },[]);
  const result=useResource<Resources>(api,"/api/v1/resources",tick,5000);
  const b=result.data?.budget;
  const outdated=!b || !!result.error || !Number.isFinite(Date.parse(b.sample.at)) || Math.abs(Date.now()-Date.parse(b.sample.at))>20000;
  const mode=outdated?"unknown":b.mode;
  const disk = result.error ? undefined : result.data?.disk?.sample;
  const lowSpace = disk?.known && (disk.available_bytes - disk.reserved_bytes < 2_000_000_000 || disk.free_inodes === 0);
  const ledger = result.data?.persistence?.ledger;
  const files = Object.entries(result.data?.persistence?.files || {});
  const failed = files.filter(([, counters]) => counters.failures > 0);
  const snapshot = result.data?.persistence?.vulnerability_snapshot;
  const snapshotWarning = capacityWarning(snapshot);
  return <details className="resource-budget" aria-label="扫描与快照详情" data-snapshot-state={state}>
    <summary><span className={`state ${mode==="normal"?"ok":"warn"}`}><i/>{modes[mode] || modes.unknown}</span>
      <span className="budget-snapshot" aria-label="总览读取状态">
        {snapshotAt && <><span>最近快照 <time dateTime={snapshotAt}>{time(snapshotAt)}</time></span><span aria-hidden="true">·</span></>}
        <span className="snapshot-state" role="status">{snapshotLabels[state]}</span>
      </span>
      {b && b.jobs.length > 0 && <span className="budget-jobs">{b.jobs.length} 项后台任务</span>}
      {lowSpace && <span className="budget-warning">{disk.free_inodes === 0 ? "文件节点已耗尽" : `数据分区余量偏低 · 可用 ${gib(disk.available_bytes)}`}</span>}
      {failed.length > 0 && <span className="budget-warning">{result.error ? "上次记录：" : ""}{failed.length} 个通道曾写入失败</span>}
      {!!snapshotWarning && <span className="budget-warning">{result.error ? "上次记录 · " : ""}{snapshotWarning}</span>}
      <span className="budget-disclosure"><span className="when-closed">详情</span><span className="when-open">收起</span><CaretDownIcon aria-hidden="true" size={13}/></span>
    </summary>
    <div className="resource-budget-detail">
      <section aria-label="快照详情"><h3>总览快照</h3>{children}</section>
      <h3>扫描与后台任务{b && ` · ${b.jobs.length} 项`}</h3>
      <p>{outdated?"资源采样暂不可用，以下为最近记录；不能据此判断服务器健康。":b?.reason}</p>
      {b && <>
        <p>上次资产采集：{b.last_inventory_at && !b.last_inventory_at.startsWith("0001")?new Date(b.last_inventory_at).toLocaleString():"本次运行尚未完成"}
          {b.paused_since && !b.paused_since.startsWith("0001") && ` · 自 ${new Date(b.paused_since).toLocaleTimeString()} 暂停`}</p>
        {mode==="paused" && <p>恢复条件：{b.resume_condition}</p>}
        <dl className="resource-budget-facts">
          <div><dt>主机可用内存</dt><dd>{b.sample.known?mib(b.sample.host_available_bytes):"待核验"}</dd></div>
          <div><dt>服务有效内存上限</dt><dd>{b.sample.known?mib(b.sample.memory_limit_bytes):"待核验"}</dd></div>
		  <div><dt>服务当前使用</dt><dd>{b.sample.known?mib(b.sample.memory_used_bytes):"待核验"}</dd></div>
          <div><dt>服务估算可用余量</dt><dd>{b.sample.known?mib(b.sample.memory_headroom_bytes):"待核验"}</dd></div>
          <div><dt>重任务并发上限</dt><dd>{b.background_workers}</dd></div>
          <div><dt>资产采集间隔</dt><dd>上轮结束后 {b.inventory_interval_seconds} 秒</dd></div>
        </dl>
        <p className="muted">{b.sample.detail} · 采样时间：{b.sample.at && !b.sample.at.startsWith("0001")?new Date(b.sample.at).toLocaleTimeString():"尚未采集"}</p>
        <ul>{b.jobs.map(j=><li key={`${j.name}-${j.since}`}><strong>{j.name}</strong> · {states[j.state]||j.state} · {j.phase||"等待启动"}</li>)}</ul>
      </>}
      <p>资源预算约束后台资产、漏洞扫描和 AI 巡检。实时日志检测与管理员处置使用独立通道；暂停不等于已完成扫描，也不代表未发现风险。</p>
      <p className="muted">普通日志合并保存，告警与处置立即保存。暂停后将等待余量稳定恢复，不会反复重启扫描。</p>
      <section aria-label="东皇钟写入"><h3>东皇钟写入 · 本次进程启动以来</h3>
        {typeof result.data?.persistence?.delta_sensor_compressed_records === "number" && <p>采集增量已压缩保存 {result.data.persistence.delta_sensor_compressed_records.toLocaleString()} 次 · 单条超限转为完整保存 {result.data.persistence.journal_nonbulk_full_decisions_by_reason?.record_over_32k?.toLocaleString() ?? "待核实"} 次。完整保存是为保留证据，是否写入成功请核对通道计数。</p>}
        {result.error && <p role="status">读取失败，以下为上次记录。<button className="link-btn" onClick={result.retry}>重试</button></p>}
        <p>主进程物理写入 {ledger?.process_io_available ? mib(ledger.process_write_bytes_since_agent_start) : "不可读"} · 已计量文件载荷 {ledger ? mib(ledger.attributed_payload_bytes) : "待核实"}</p>
        <small>两个口径有重叠，不要相加。主进程计数不含系统日志服务和独立助手。累计失败记录不表示当前仍失败，需核对最近回执。</small>
        {files.length > 0 ? <details open={failed.length > 0 || undefined}><summary>查看 {files.length} 个文件通道</summary>
          <table><thead><tr><th>通道</th><th>写入次数</th><th>载荷</th><th>失败次数</th></tr></thead>
            <tbody>{files.map(([name, info]) => <tr key={name}><th>{name}</th><td>{info.writes ?? "未知"}</td><td>{typeof info.persisted_bytes === "number" ? mib(info.persisted_bytes) : "未知"}</td><td className={info.failures ? "resource-disk-warning" : ""}>{info.failures ?? "未知"}</td></tr>)}</tbody>
          </table></details> : <p>没有取得通道计数，无法判断写入是否成功。</p>}
      </section>
      <section aria-label="漏洞快照容量"><h3>漏洞快照容量</h3>
        <CapacityDetails value={snapshot}/>
      </section>
      <section aria-label="系统日志写入"><h3>系统日志（journald）全来源写入速率</h3>
        <p>{result.error ? "采样刷新失败，写入速率暂不可用" : result.data?.journald?.state === "ready" ? `${((result.data.journald.bytes_per_second ?? 0)/1024).toFixed(1)} KiB/秒 · 按当前窗口折算 ${(result.data.journald.gb_per_day ?? 0).toFixed(3)} GB/天（窗口 ${Math.round(result.data.journald.window_seconds ?? 0)} 秒）` : result.data?.journald?.state === "warming_up" ? "等待两次同一进程的有效采样" : result.data?.journald?.detail ?? "不可读或尚未采样"}</p>
        <small>此数包含宿主机全部日志来源，不能全部归因于东皇钟。短窗口折算不是 24 小时实测；journald 的索引、页面和同步方式会影响物理写入，不能按日志条数线性推算。</small>
      </section>
      {result.data?.model_daily_budget && <section aria-label="AI 日请求额度"><h3>AI 调查日请求额度</h3>
        <p>{result.data.model_daily_budget.detail}</p>
        <p>普通调查 {result.data.model_daily_budget.budget.used} / {result.data.model_daily_budget.budget.daily_limit}；高危入侵紧急额度 {result.data.model_daily_budget.budget.emergency_used} / {result.data.model_daily_budget.budget.emergency_limit}。下次重置：{time(result.data.model_daily_budget.reset_at)}</p>
        <small>仅限制自主调查、紧急评估和后台探活，发送前预留，含失败、重试与备用模型。管理员手动对话、设置测试及漏洞分类不计入这里。修改上限不会清零今日已用额度。</small>
        <ModelBudgetForm api={api} value={result.data.model_daily_budget.budget} saved={()=>setTick(n=>n+1)}/>
      </section>}
      {result.data?.probe_sampling && <section aria-label="探测日志采样"><h3>入站探测日志采样</h3>
        <p>{result.data.probe_sampling.detail}</p>
        {result.data.probe_sampling.available && <table><thead><tr><th>协议</th><th>候选</th><th>已记日志</th><th>源限速或表容量抑制</th><th>全局限速抑制</th></tr></thead><tbody>{["tcp","udp","icmp"].map(protocol=><tr key={protocol}><th>{protocol.toUpperCase()}</th>{["eligible","emitted","source_suppressed","global_suppressed"].map(kind=><td key={kind}>{result.data?.probe_sampling?.counters?.[`probe_${protocol}_${kind}`]??"未知"}</td>)}</tr>)}</tbody></table>}
        <small>未监听端口和非 Web 监听端口均保留 TCP 采样。日志采样仍有上限，超过上限的记录无法用于检测；不是所有连接的完整审计。</small>
      </section>}
      {(result.data?.disk?.sample || result.data?.disk?.diagnostics) && <section aria-label="日志与证据保留"><h3>日志与证据保留</h3>
        {result.data.disk.sample && <p className={result.data.disk.sample.known && result.data.disk.sample.available_bytes < (512 << 20) ? "resource-disk-warning" : undefined}>
          主机磁盘可用 {result.data.disk.sample.known ? gib(result.data.disk.sample.available_bytes) : "待核验"}；
          东皇钟当前预留 {result.data.disk.sample.known ? mib(result.data.disk.sample.reserved_bytes) : "待核验"}。
          {result.data.disk.margin_bytes ? ` 写入至少保留 ${mib(result.data.disk.margin_bytes)} 安全余量。` : ""}
          {lowSpace ? " 扣除预留后不足 2 GB 或文件节点耗尽。请在升级前核算包、回滚版本和状态备份的空间，核对数据留存策略或扩容。" : ""}
        </p>}
        {result.data.disk.diagnostics && <p>运行诊断日志 {mib(result.data.disk.diagnostics.used_bytes)} / {mib(result.data.disk.diagnostics.max_bytes)}，最多 {result.data.disk.diagnostics.files} 份，超过 {result.data.disk.diagnostics.retention_days} 天自动淘汰。</p>}
        {result.data.disk.evidence_retention && <p>安全证据最多 {result.data.disk.evidence_retention.event_limit.toLocaleString()} 条、告警最多 {result.data.disk.evidence_retention.alert_limit.toLocaleString()} 条。{result.data.disk.evidence_retention.policy}</p>}
        <small>这些限额只管理东皇钟自身数据；网站访问日志和全系统 journal 由其所属服务管理。修复备份与文件隔离记录不会作为普通日志删除。</small>
      </section>}
    </div>
  </details>;
}

function ModelBudgetForm({api,value,saved}:{api:API;value:{daily_limit:number;emergency_limit:number};saved:()=>void}) {
  const [daily,setDaily]=useState(String(value.daily_limit));
  const [emergency,setEmergency]=useState(String(value.emergency_limit));
  const [busy,setBusy]=useState(false);const [message,setMessage]=useState("");
  return <form onSubmit={async e=>{e.preventDefault();setBusy(true);setMessage("");try{await api("/api/v1/autonomy/model-budget",{method:"POST",body:JSON.stringify({daily_limit:Number(daily),emergency_limit:Number(emergency)})});setMessage("额度已保存，今日计数保留");saved();}catch(error){setMessage(error instanceof Error?error.message:"保存失败，请核对当前设置");}finally{setBusy(false);}}}>
    <label>普通调查每日请求上限 <input type="number" min={1} max={10000} required value={daily} onChange={e=>setDaily(e.target.value)}/></label>
    <label>高危入侵额外请求上限 <input type="number" min={0} max={1000} required value={emergency} onChange={e=>setEmergency(e.target.value)}/></label>
    <button type="submit" disabled={busy}>{busy?"保存中…":"保存请求额度"}</button><p role="status">{message}</p>
  </form>;
}
