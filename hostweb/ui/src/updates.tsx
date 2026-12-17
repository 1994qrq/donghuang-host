import { useEffect, useRef, useState } from "react";
import { ArrowClockwiseIcon, ArrowUpIcon, CheckCircleIcon, PackageIcon } from "@phosphor-icons/react";
import type { API } from "./api";
import { ErrorBox, Modal } from "./components";
import "./updates.css";

type Release = { version: string; sha256: string; arch: string; synced_at: string; release_url: string };
type UpdateStatus = {
 current: string; revision: string; built_at: string; installed: string; arch: string; helper_available: boolean;
 pending: boolean; cancel_requested?: boolean; request: { id: string; kind: string; current?:string; version?:string; sha256?:string };
 source?: string;
 channel: null | { candidate?: Release; binding?: string; checked_at: string; error?: string; observations?: string[]; disk?: { backup_bytes: number; available_bytes: number } };
 job: null | { id: string; state: string; stage?: string; error?: string; backup?: string; finished_at?: string; expires_at?:string; version?:string };
 last_upgrade?: UpdateStatus["job"];
 watch?: null | { state: string; detail?: string; retry_after?: string };
};
const time = (value?: string) => value ? new Date(value).toLocaleString() : "尚未检查";
const bytes = (n: number) => (n / 1048576).toFixed(0) + " MiB";
function newer(a: string, b: string) {
 if (!/^v[0-9]+[.][0-9]+[.][0-9]+$/.test(a) || !/^v[0-9]+[.][0-9]+[.][0-9]+$/.test(b)) return false;
 const aa = a.slice(1).split(".").map(Number), bb = b.slice(1).split(".").map(Number);
 for (let i=0;i<3;i++) if (aa[i] !== bb[i]) return aa[i] > bb[i];
 return false;
}
const stateNames: Record<string,string> = {queued:"升级已排队",waiting:"升级已排队",cancelled:"排队已取消",expired:"预约已过期", checked: "检查完成", checking: "正在检查", installing: "正在升级", installed: "升级成功", failed: "未能完成", automatically_rolled_back: "升级失败，已回退", rollback_failed: "回退未通过健康检查", interrupted: "任务中断，需核验" };
export function VersionMenu({ api }: { api: API }) {
 const [open,setOpen] = useState(false), [data,setData] = useState<UpdateStatus|null>(null);
 const [error,setError] = useState(""), [notice,setNotice] = useState(""), [busy,setBusy] = useState(false);
 const [connectionError,setConnectionError] = useState("");
 const [confirm,setConfirm] = useState<Release|null>(null), [interrupt,setInterrupt] = useState(false);
 const [refresh,setRefresh] = useState(0);
 const firstVersion = useRef("");
 const submitted = useRef("");
 const submittedTarget=useRef<{current:string;version:string;sha256:string;before?:string}|null>(null);
 useEffect(() => {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout>;
  const load = async () => {
   try {
    const next = await api<UpdateStatus>("/api/v1/updates", { signal:controller.signal, timeoutMs:8000 });
    if (!controller.signal.aborted) {
     if (!firstVersion.current) firstVersion.current = next.current;
     setData(next); setConnectionError("");
     const intent=submittedTarget.current;
     if(intent && next.request?.kind==='apply' && next.request.current===intent.current && next.request.version===intent.version && next.request.sha256===intent.sha256 && (next.pending || next.request.id!==intent.before && next.request.id===next.job?.id)){setError('');setNotice('');setConfirm(null);submitted.current=next.request.id;submittedTarget.current=null;}
     if (!next.pending && next.job?.id === submitted.current) { setNotice(""); submitted.current = ""; }
    }
   } catch (e) { if (!controller.signal.aborted) setConnectionError((e as Error).message); }
   if (!controller.signal.aborted) timer = setTimeout(load, open ? 2000 : 30000);
  };
  void load();
  return () => { controller.abort(); clearTimeout(timer); };
 }, [api,open,refresh]);
 const release = data?.channel?.candidate;
 const binding = data?.channel?.binding;
 const publicSource = !!binding && /^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9][a-z0-9._-]{0,99}$/i.test(binding)
   && !binding.endsWith('.git') && !binding.split('/')[0].includes('--') && !binding.includes('-/');
 const recordURL = publicSource && release && /^v\d+\.\d+\.\d+$/.test(release.version) ? `https://github.com/${binding}/releases/tag/${release.version}` : '';
 const available = !!release && !!data && newer(release.version,data.current);
 const pending = busy || !!data?.pending;
 const observations = data?.channel?.observations || [];
 const [consentedUnits,setConsentedUnits]=useState<string[]>([]);
 const queued=!!(data?.pending && data.request?.kind==='apply' && ['queued','waiting'].includes(data.job?.state||''));
 const submit = async (kind: "check"|"apply") => {
  if (pending) return;
  setBusy(true); setError(""); setNotice("");
  try {
   if(kind==='apply' && data && confirm) submittedTarget.current={current:data.current,version:confirm.version,sha256:confirm.sha256,before:data.request?.id};
   const body = kind === "check" ? {} : { current:data?.current,version:confirm?.version,sha256:confirm?.sha256,confirm:true,interrupt_observation:interrupt,...(interrupt?{observations:consentedUnits}:{}) };
   const accepted = await api<{id:string}>("/api/v1/updates/" + kind, { method: "POST",body:JSON.stringify(body), timeoutMs:10000 });
   submitted.current = accepted.id;
   setNotice(kind === "apply" ? "升级已交给后台，可以关闭这个窗口。" : "检查已提交，正在校验发布包与本机条件。");
   setConfirm(null);
   // Immediately keep the button disabled until the authoritative GET returns.
   setData(v => v ? {...v,pending:true} : v);
  } catch (e) {
   setNotice("正在核对后台是否已收到此次请求。");
   setError((e as Error).message);
  } finally { setBusy(false); setRefresh(n=>n+1); }
 };
 const cancel=async()=>{if(!queued||busy||!data?.job)return;setBusy(true);setError('');try{await api('/api/v1/updates/cancel',{method:'POST',body:JSON.stringify({id:data.job.id})});setData(v=>v?{...v,cancel_requested:true}:v);setNotice('');}catch(e){setError((e as Error).message);}finally{setBusy(false);setRefresh(n=>n+1);}};
 const changed = !!data && !!firstVersion.current && firstVersion.current !== data.current;
 return <>
  <button className={"version-trigger" + (available ? " has-update" : "")} onClick={()=>setOpen(true)} aria-label={"版本与更新，"+(data?.current||"正在读取")+(available ? "，有可用更新" : "")} aria-haspopup="dialog">
   <PackageIcon size={16}/><span>{data?.current || "版本"}{queued?" · 升级排队中":""}</span>{available && <i aria-hidden="true"/>}
  </button>
  <Modal open={open} onOpenChange={v=>{setOpen(v); if(!v) setConfirm(null);}} title="版本与更新" description="查看当前运行版本、核对更新来源并确认升级。">
   <div className="update-panel">
    <div className="update-current"><div><span>当前运行版本</span><strong>{data?.current || "正在读取…"}</strong><small>{data?.arch} · {data?.revision?.slice(0,8)}</small></div><PackageIcon size={42} weight="duotone"/></div>
    {data?.installed && data.installed !== data.current && <ErrorBox message={"磁盘已安装 "+data.installed+"，当前进程仍运行 "+data.current+"。以升级回执和健康检查为准。"}/>}
    <div className="update-channel">
     <div className="update-heading"><strong>{available ? "有可用更新" : release ? "已同步版本" : "等待发布频道"}</strong>{release && <b>{release.version}</b>}</div>
     <p>{data?.source || '等待本机核对更新来源'}</p>
     <dl><dt>发布包同步</dt><dd>{time(release?.synced_at)}</dd><dt>本机检查</dt><dd>{time(data?.channel?.checked_at)}</dd></dl>
     <p className="help">{publicSource ? '检查更新时会下载并验证签名清单。' : binding === 'local' ? '本机仅核对已暂存的安装包，不主动连接发布仓。' : ''}升级前请核对备份和业务影响。</p>
     {recordURL && recordURL === release?.release_url && <a className="link-btn" href={recordURL} target="_blank" rel="noreferrer">查看此版本发布记录 ↗</a>}
     <ErrorBox message={data?.channel?.error || ""}/>
    </div>
	    {data?.watch?.state === "degraded" && <div className="update-receipt" role="status"><strong>即时更新检查暂不可用</strong><p>{data.helper_available ? "更新请求仍由定时助手接收。" : "请查看下方升级助手状态。"}下次尝试恢复：{time(data.watch.retry_after)}。</p><small>{data.watch.detail}</small></div>}
	    {data?.job && <div className="update-receipt" role="status"><strong>{stateNames[data.job.state] || data.job.state}</strong><p>{data.job.stage}</p>{data.job.finished_at && <small>{time(data.job.finished_at)}</small>}<ErrorBox message={data.job.error || ""}/>{data.job.backup && <p className="help">版本备份：<code>{data.job.backup}</code></p>}</div>}
    {queued && <div className="update-receipt" role="status"><strong>{data.cancel_requested?'正在确认取消':`后台预约 · ${data.request.version}`}</strong><p>{data.cancel_requested?'后台确认后会显示“排队已取消”。':'已有工作结束后自动开始备份与安装。现在可以关闭页面，不用再点升级。'}</p>{data.job?.expires_at && <small>预约截止：{time(data.job.expires_at)}</small>}<div className="update-buttons"><button className="btn" disabled={busy||data.cancel_requested} onClick={()=>void cancel()}>取消排队</button></div></div>}
    {data?.pending && !queued && <p role="status" className="update-wait"><ArrowClockwiseIcon size={17}/>任务在后台执行，关闭窗口不影响进度。</p>}
    {queued && !data?.helper_available && <p role="status">暂时没有收到升级助手心跳。预约已保存，助手恢复后继续；到期仍未开始就不会安装。</p>}
    {notice && <p role="status">{notice}</p>}
    <ErrorBox message={error}/>
    <ErrorBox message={connectionError ? "正在重连，保留上次状态："+connectionError : ""}/>
    {data?.last_upgrade && data.last_upgrade.id !== data.job?.id && <div className="update-receipt"><strong>上次升级 · {stateNames[data.last_upgrade.state] || data.last_upgrade.state}</strong><p>{time(data.last_upgrade.finished_at)}</p><ErrorBox message={data.last_upgrade.error || ""}/>{data.last_upgrade.backup && <p className="help">备份：<code>{data.last_upgrade.backup}</code></p>}</div>}
    {!!data && !data.helper_available && !data.pending && <ErrorBox message="升级助手暂未就绪，检查更新和升级暂不可用。"/>}
    {confirm && !data?.pending ? <div className="update-confirm"><h3>确认升级到 {confirm.version}</h3><p>确认一次即可离开。当前有 AI 会话、巡检、扫描或修复时，后台等它们结束再自动备份、安装并重启东皇钟。空闲时直接开始；健康检查失败会尝试恢复备份。排队期间可取消，开始备份后不可取消。</p>
      {data?.channel?.disk && <p>待备份约 {bytes(data.channel.disk.backup_bytes)}，备份盘可用 {bytes(data.channel.disk.available_bytes)}。执行前会再次核验。</p>}
      {!!consentedUnits.length && <label className="check"><input type="checkbox" checked={interrupt} onChange={e=>setInterrupt(e.target.checked)}/>提前结束这 {consentedUnits.length} 个连续观察（默认等待自然结束）：{consentedUnits.join('、')}</label>}
      <div className="update-buttons"><button className="btn" disabled={pending} onClick={()=>setConfirm(null)}>取消</button><button className="btn primary" disabled={pending} onClick={()=>void submit("apply")}>确认后台升级到 {confirm.version}</button></div>
    </div> : <div className="update-buttons"><button className="btn" disabled={pending || !data?.helper_available} onClick={()=>void submit("check")}><ArrowClockwiseIcon/>检查更新</button>
     {available && !data?.pending && <button className="btn primary" disabled={pending || !data?.helper_available || !!data.channel?.error} onClick={()=>{setConfirm(release!);setConsentedUnits([...observations]);setInterrupt(false);}}><ArrowUpIcon/>一键升级</button>}
     {changed && <button className="btn primary" onClick={()=>location.reload()}><CheckCircleIcon/>加载新版控制台</button>}
    </div>}
   </div>
  </Modal>
 </>;
}
