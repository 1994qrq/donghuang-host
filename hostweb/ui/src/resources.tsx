import { tr, labelsForUI } from "./language";
import { recordText } from "./record-text";
import { useEffect, useState } from "react";
import type { ReactNode } from "react";
import { CaretDownIcon } from "@phosphor-icons/react";
import { API, useResource } from "./api";
import { time } from "./components";
import "./resources.css";
import {CapacityDetails, capacityWarning, type SnapshotCapacity} from "./snapshot-capacity";
import {OwnWriteDetails, ownWriteWarning, type OwnWrites} from "./own-writes";

type Resources = {
  probe_sampling?: {available:boolean;at:string;detail:string;counters?:Record<string,number>};
  model_daily_budget?: {state:string;detail:string;reset_at:string;budget:{daily_limit:number;emergency_limit:number;used:number;emergency_used:number}};
  journald?: {state:string;available:boolean;gb_per_day?:number;bytes_per_second?:number;window_seconds?:number;detail?:string;sampled_at:string};
  budget: {
    mode: string; reason: string; small_host?: boolean; background_workers: number; inventory_interval_seconds: number;
    paused_since?: string; last_inventory_at?: string; resume_condition: string;
	    sample: { at: string; known: boolean; effective_cpus: number; host_available_bytes: number; memory_limit_bytes: number; memory_used_bytes: number; memory_headroom_bytes: number; detail: string };
    jobs: { name: string; phase: string; state: string; since: string }[];
  };
  persistence: {
    vulnerability_snapshot?: SnapshotCapacity;
    own_writes?: OwnWrites;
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
const modes: Record<string,string> = labelsForUI(() => ({normal:tr("后台调度正常", "Scheduler normal"),limited:tr("后台扫描已限速", "Background scans throttled"),small:tr("小规格主机 · 逐项扫描", "Small host · One scan at a time"),paused:tr("后台扫描等待资源", "Waiting for resources"),unknown:tr("资源状态待核验", "Resource status unverified")}));
const states: Record<string,string> = labelsForUI(() => ({queued:tr("排队中", "Queued"),paused:tr("等待内存恢复", "Waiting for memory"),running:tr("执行中", "Executing"),waiting:tr("等待外部响应", "Waiting for external response")}));
const snapshotLabels = labelsForUI(() => ({
  failed: tr("总览刷新失败", "Overview refresh failed"),
  initial: tr("等待首份快照", "Waiting for first snapshot"),
  pending: tr("有新数据待同步", "Updates pending"),
  running: tr("后台更新中", "Updating in background"),
  stale: tr("快照待更新", "Snapshot stale"),
  fresh: tr("已同步", "Synced"),
  cached: tr("上次记录", "Last record"),
}));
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
  const mode=outdated?"unknown":b.small_host?"small":b.mode;
  const disk = result.error ? undefined : result.data?.disk?.sample;
  const lowSpace = disk?.known && (disk.available_bytes - disk.reserved_bytes < 2_000_000_000 || disk.free_inodes === 0);
  const ledger = result.data?.persistence?.ledger;
  const files = Object.entries(result.data?.persistence?.files || {});
  const failed = files.filter(([, counters]) => counters.failures > 0);
  const snapshot = result.data?.persistence?.vulnerability_snapshot;
  const snapshotWarning = capacityWarning(snapshot);
  const writeWarning = ownWriteWarning(result.data?.persistence?.own_writes);
  return <details className="resource-budget" aria-label={tr("扫描与快照详情", "Scan and snapshot details")} data-snapshot-state={state}>
    <summary><span className={`state ${mode==="normal"||mode==="small"?"ok":"warn"}`}><i/>{modes[mode] || modes.unknown}</span>
      <span className="budget-snapshot" aria-label={tr("总览读取状态", "Overview status")}>
        {snapshotAt && <><span>{tr("最近快照 ", "Latest snapshot ")}<time dateTime={snapshotAt}>{time(snapshotAt)}</time></span><span aria-hidden="true">·</span></>}
        <span className="snapshot-state" role="status">{snapshotLabels[state]}</span>
      </span>
      {b && b.jobs.length > 0 && <span className="budget-jobs">{b.jobs.length}{tr(" 项后台任务", b.jobs.length === 1 ? " background task" : " background tasks")}</span>}
      {lowSpace && <span className="budget-warning">{disk.free_inodes === 0 ? tr("文件节点已耗尽", "No free inodes") : tr("数据分区余量偏低 · 可用 {0}", "Low data space · {0} free", gib(disk.available_bytes))}</span>}
      {failed.length > 0 && <span className="budget-warning">{result.error ? tr("上次记录：", "Last record: ") : ""}{tr("{0} 个通道曾写入失败", "{0} channels with write failures", failed.length)}</span>}
      {!!snapshotWarning && <span className="budget-warning">{result.error ? tr("上次记录 · ", "Last record · ") : ""}{snapshotWarning}</span>}
      {!!writeWarning && <span className="budget-warning">{result.error ? tr("上次记录 · ", "Last record · ") : ""}{writeWarning}</span>}
      <span className="budget-disclosure"><span className="when-closed">{tr("详情", "Details")}</span><span className="when-open">{tr("收起", "Collapse")}</span><CaretDownIcon aria-hidden="true" size={13}/></span>
    </summary>
    <div className="resource-budget-detail">
      <section aria-label={tr("快照详情", "Snapshot details")}><h3>{tr("总览快照", "Overview snapshot")}</h3>{children}</section>
      <h3>{tr("扫描与后台任务", "Scans and background tasks ")}{b && tr(" · {0} 项", " · {0} items", b.jobs.length)}</h3>
      <p>{outdated?tr("资源采样暂不可用，以下为最近记录；不能据此判断服务器健康。", "Resource sample unavailable. Previous readings cannot confirm current health."):recordText(b?.reason)}</p>
      {b && <>
        <p>{tr("上次资产采集：", "Last inventory: ")}{b.last_inventory_at && !b.last_inventory_at.startsWith("0001")?new Date(b.last_inventory_at).toLocaleString():tr("本次运行尚未完成", "Not completed this run")}
          {b.paused_since && !b.paused_since.startsWith("0001") && tr(" · 自 {0} 暂停", " · Paused since {0}", new Date(b.paused_since).toLocaleTimeString())}</p>
        {mode==="paused" && <p>{tr("恢复条件：", "Resume when: ")}{recordText(b.resume_condition)}</p>}
        <dl className="resource-budget-facts">
          <div><dt>{tr("主机可用内存", "Available host memory")}</dt><dd>{b.sample.known?mib(b.sample.host_available_bytes):tr("待核验", "Pending verification")}</dd></div>
          <div><dt>{tr("服务有效内存上限", "Effective service memory limit")}</dt><dd>{b.sample.known?mib(b.sample.memory_limit_bytes):tr("待核验", "Pending verification")}</dd></div>
		  <div><dt>{tr("服务当前使用", "Service usage")}</dt><dd>{b.sample.known?mib(b.sample.memory_used_bytes):tr("待核验", "Pending verification")}</dd></div>
          <div><dt>{tr("服务估算可用余量", "Estimated headroom")}</dt><dd>{b.sample.known?mib(b.sample.memory_headroom_bytes):tr("待核验", "Pending verification")}</dd></div>
          <div><dt>{tr("重任务并发上限", "Concurrent heavy tasks")}</dt><dd>{b.background_workers}</dd></div>
          <div><dt>{tr("资产采集间隔", "Inventory interval")}</dt><dd>{tr("上轮结束后 ", "After previous run: ")}{tr("{0} 秒", "{0} seconds", b.inventory_interval_seconds)}</dd></div>
        </dl>
        <p className="muted">{recordText(b.sample.detail)}{tr(" · 采样时间：", " · Sampled ")}{b.sample.at && !b.sample.at.startsWith("0001")?new Date(b.sample.at).toLocaleTimeString():tr("尚未采集", "No data yet")}</p>
        <ul>{b.jobs.map(j=><li key={`${j.name}-${j.since}`}><strong>{recordText(j.name)}</strong> · {states[j.state]||j.state} · {recordText(j.phase)||tr("等待启动", "Waiting to start")}</li>)}</ul>
      </>}
      <p>{tr("资源预算约束后台资产、漏洞扫描和 AI 巡检。实时日志检测与管理员处置使用独立通道；暂停不等于已完成扫描，也不代表未发现风险。", "Resource limits cover inventory, vulnerability scans and AI inspections. Live log detection and administrative actions use independent channels. A pause means incomplete coverage.")}</p>
      <p className="muted">{tr("普通日志合并保存，告警与处置立即保存。暂停后将等待余量稳定恢复，不会反复重启扫描。", "Routine logs are batched. Alerts and actions persist promptly. Scans resume after headroom stabilises.")}</p>
      <section aria-label={tr("东皇钟写入", "Donghuang writes")}><h3>{tr("东皇钟写入 · 本次进程启动以来", "Donghuang writes · Since process start")}</h3>
        {typeof result.data?.persistence?.delta_sensor_compressed_records === "number" && <p>{tr("采集增量已压缩保存 ", "Compressed deltas: ")}{result.data.persistence.delta_sensor_compressed_records.toLocaleString()}{tr(" 次 · 单条超限转为完整保存 ", ". Full writes due to item size: ")}{result.data.persistence.journal_nonbulk_full_decisions_by_reason?.record_over_32k?.toLocaleString() ?? tr("待核实", "Unverified")}{tr(" 次。完整保存是为保留证据，是否写入成功请核对通道计数。", ". Full saves preserve evidence. Check channel counts for success.")}</p>}
        {result.error && <p role="status">{tr("读取失败，以下为上次记录。", "Read failed. Showing previous records.")}<button className="link-btn" onClick={result.retry}>{tr("重试", "Retry")}</button></p>}
        <OwnWriteDetails value={result.data?.persistence?.own_writes}/>
        <p>{tr("主进程物理写入 ", "Main process disk writes ")}{ledger?.process_io_available ? mib(ledger.process_write_bytes_since_agent_start) : tr("不可读", "Unreadable")}{tr(" · 已计量文件载荷 ", " · Metered file payload ")}{ledger ? mib(ledger.attributed_payload_bytes) : tr("待核实", "Unverified")}</p>
        <small>{tr("两个口径有重叠，不要相加。主进程计数不含系统日志服务和独立助手。累计失败记录不表示当前仍失败，需核对最近回执。", "These overlap. Do not add them. Main process excludes logging services and helpers. Check recent receipts for ongoing errors.")}</small>
        {files.length > 0 ? <details open={failed.length > 0 || undefined}><summary>{tr("查看 ", "View ")}{tr("{0} 个文件通道", "{0} file channels", files.length)}</summary>
          <table><thead><tr><th>{tr("通道", "Channel")}</th><th>{tr("写入次数", "Writes")}</th><th>{tr("载荷", "Payload")}</th><th>{tr("失败次数", "Failures")}</th></tr></thead>
            <tbody>{files.map(([name, info]) => <tr key={name}><th>{name}</th><td>{info.writes ?? tr("未知", "Unknown")}</td><td>{typeof info.persisted_bytes === "number" ? mib(info.persisted_bytes) : tr("未知", "Unknown")}</td><td className={info.failures ? "resource-disk-warning" : ""}>{info.failures ?? tr("未知", "Unknown")}</td></tr>)}</tbody>
          </table></details> : <p>{tr("没有取得通道计数，无法判断写入是否成功。", "No counters. Write success unknown.")}</p>}
      </section>
      <section aria-label={tr("漏洞快照容量", "Vulnerability snapshot size")}><h3>{tr("漏洞快照容量", "Vulnerability snapshot size")}</h3>
        <CapacityDetails value={snapshot}/>
      </section>
      <section aria-label={tr("系统日志写入", "System log writes")}><h3>{tr("系统日志（journald）全来源写入速率", "System journal write rate (all sources)")}</h3>
        <p>{result.error ? tr("采样刷新失败，写入速率暂不可用", "Sample refresh failed. Rate unavailable.") : result.data?.journald?.state === "ready" ? tr("{0} KiB/秒 · 按当前窗口折算 {1} GB/天（窗口 {2} 秒）", "{0} KiB/s · {1} GB/day projected over {2}s", ((result.data.journald.bytes_per_second ?? 0)/1024).toFixed(1), (result.data.journald.gb_per_day ?? 0).toFixed(3), Math.round(result.data.journald.window_seconds ?? 0)) : result.data?.journald?.state === "warming_up" ? tr("等待两次同一进程的有效采样", "Waiting for two samples from the same process") : (result.data?.journald?.detail ? recordText(result.data.journald.detail) : undefined) ?? tr("不可读或尚未采样", "Unreadable or not sampled")}</p>
        <small>{tr("此数包含宿主机全部日志来源，不能全部归因于东皇钟。短窗口折算不是 24 小时实测；journald 的索引、页面和同步方式会影响物理写入，不能按日志条数线性推算。", "Includes all host logs. A short projection is not a 24-hour measurement. Journald indexes, pages and syncs prevent linear estimates from event counts.")}</small>
      </section>
      {result.data?.model_daily_budget && <section aria-label={tr("AI 日请求额度", "Daily AI budget")}><h3>{tr("AI 调查日请求额度", "Daily AI investigation requests")}</h3>
        <p>{recordText(result.data.model_daily_budget.detail)}</p>
        <p>{tr("普通调查 ", "Routine investigations ")}{result.data.model_daily_budget.budget.used} / {result.data.model_daily_budget.budget.daily_limit}{tr("；高危入侵紧急额度 ", ". Extra emergency requests ")}{result.data.model_daily_budget.budget.emergency_used} / {result.data.model_daily_budget.budget.emergency_limit}{tr("。下次重置：", ". Resets: ")}{time(result.data.model_daily_budget.reset_at)}</p>
        <small>{tr("仅限制自主调查、紧急评估和后台探活，发送前预留，含失败、重试与备用模型。管理员手动对话、设置测试及漏洞分类不计入这里。修改上限不会清零今日已用额度。", "Covers autonomy, emergency assessments and background checks. Reservations include failures, retries and fallback models. Manual chats, settings tests and vulnerability classification are excluded. Changing limits retains today’s usage.")}</small>
        <ModelBudgetForm api={api} value={result.data.model_daily_budget.budget} saved={()=>setTick(n=>n+1)}/>
      </section>}
      {result.data?.probe_sampling && <section aria-label={tr("探测日志采样", "Probe sampling")}><h3>{tr("入站探测日志采样", "Inbound probe log sampling")}</h3>
        <p>{recordText(result.data.probe_sampling.detail)}</p>
        {result.data.probe_sampling.available && <table><thead><tr><th>{tr("协议", "Protocol")}</th><th>{tr("候选", "Candidates")}</th><th>{tr("已记日志", "Logged")}</th><th>{tr("源限速或表容量抑制", "Source limit or table capacity")}</th><th>{tr("全局限速抑制", "Global limit")}</th></tr></thead><tbody>{["tcp","udp","icmp"].map(protocol=><tr key={protocol}><th>{protocol.toUpperCase()}</th>{["eligible","emitted","source_suppressed","global_suppressed"].map(kind=><td key={kind}>{result.data?.probe_sampling?.counters?.[`probe_${protocol}_${kind}`]??tr("未知", "Unknown")}</td>)}</tr>)}</tbody></table>}
        <small>{tr("未监听端口和非 Web 监听端口均保留 TCP 采样。日志采样仍有上限，超过上限的记录无法用于检测；不是所有连接的完整审计。", "TCP sampling includes closed and non-web listening ports. Excess events are unavailable for detection. This is not a complete connection audit.")}</small>
      </section>}
      {(result.data?.disk?.sample || result.data?.disk?.diagnostics) && <section aria-label={tr("日志与证据保留", "Log and evidence retention")}><h3>{tr("日志与证据保留", "Log and evidence retention")}</h3>
        {result.data.disk.sample && <p className={result.data.disk.sample.known && result.data.disk.sample.available_bytes < (512 << 20) ? "resource-disk-warning" : undefined}>
          {tr("主机磁盘可用 ", "Free disk space ")}{result.data.disk.sample.known ? gib(result.data.disk.sample.available_bytes) : tr("待核验", "Pending verification")}{tr("； 东皇钟当前预留 ", ". Reserved by Donghuang: ")}{result.data.disk.sample.known ? mib(result.data.disk.sample.reserved_bytes) : tr("待核验", "Pending verification")}{tr("。", ".")}
          {result.data.disk.margin_bytes ? tr(" 写入至少保留 {0} 安全余量。", " Keep at least {0} free for writes.", mib(result.data.disk.margin_bytes)) : ""}
          {lowSpace ? tr(" 扣除预留后不足 2 GB 或文件节点耗尽。请在升级前核算包、回滚版本和状态备份的空间，核对数据留存策略或扩容。", " Less than 2 GB after reserves or no free inodes. Check space for packages, rollback and backups before upgrading. Review retention or expand storage.") : ""}
        </p>}
        {result.data.disk.diagnostics && <p>{tr("运行诊断日志 ", "Diagnostic logs ")}{mib(result.data.disk.diagnostics.used_bytes)} / {mib(result.data.disk.diagnostics.max_bytes)}{tr("，最多 ", ", up to ")}{tr("{0} 份，超过 ", "{0} copies, removed after ", result.data.disk.diagnostics.files)}{tr("{0} 天自动淘汰。", "{0} days.", result.data.disk.diagnostics.retention_days)}</p>}
        {result.data.disk.evidence_retention && <p>{tr("安全证据最多 ", "Security evidence limit: ")}{tr("{0} 条、告警最多 ", "{0} events, alert limit: ", result.data.disk.evidence_retention.event_limit.toLocaleString())}{tr("{0} 条。", "{0} records. ", result.data.disk.evidence_retention.alert_limit.toLocaleString())}{recordText(result.data.disk.evidence_retention.policy)}</p>}
        <small>{tr("这些限额只管理东皇钟自身数据；网站访问日志和全系统 journal 由其所属服务管理。修复备份与文件隔离记录不会作为普通日志删除。", "Limits cover Donghuang data only. Web logs and the system journal have separate retention. Repair backups and quarantine records are not ordinary logs.")}</small>
      </section>}
    </div>
  </details>;
}

function ModelBudgetForm({api,value,saved}:{api:API;value:{daily_limit:number;emergency_limit:number};saved:()=>void}) {
  const [daily,setDaily]=useState(String(value.daily_limit));
  const [emergency,setEmergency]=useState(String(value.emergency_limit));
  const [busy,setBusy]=useState(false);const [message,setMessage]=useState("");
  return <form className="budget-limits" onSubmit={async e=>{e.preventDefault();setBusy(true);setMessage("");try{await api("/api/v1/autonomy/model-budget",{method:"POST",body:JSON.stringify({daily_limit:Number(daily),emergency_limit:Number(emergency)})});setMessage(tr("额度已保存，今日计数保留", "Limits saved. Today’s counters retained."));saved();}catch(error){setMessage(error instanceof Error?error.message:tr("保存失败，请核对当前设置", "Save failed. Check current settings."));}finally{setBusy(false);}}}>
    <label>{tr("普通调查每日请求上限 ", "Routine requests per day ")}<input type="number" min={1} max={10000} required value={daily} onChange={e=>setDaily(e.target.value)}/></label>
    <label>{tr("高危入侵额外请求上限 ", "Extra emergency requests ")}<input type="number" min={0} max={1000} required value={emergency} onChange={e=>setEmergency(e.target.value)}/></label>
    <button className="btn" type="submit" disabled={busy}>{busy?tr("保存中…", "Saving…"):tr("保存请求额度", "Save limits")}</button><p role="status">{message}</p>
  </form>;
}
