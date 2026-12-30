import { tr, labelsForUI } from "./language";
import { recordText } from "./record-text";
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
const time = (value?: string) => value ? new Date(value).toLocaleString() : tr("尚未检查", "Not checked yet");
const bytes = (n: number) => (n / 1048576).toFixed(0) + " MiB";
const stable = /^v(?:0|[1-9]\d{0,5})(?:\.(?:0|[1-9]\d{0,5})){2}$/;
const localSuffix = "-local.1";
function localBuild(version: string) {
 return typeof version === "string" && version.endsWith(localSuffix) && stable.test(version.slice(0, -localSuffix.length));
}
function newer(a: string, b: string) {
 const local = localBuild(b);
 if (!stable.test(a) || (!stable.test(b) && !local)) return false;
 const aa = a.slice(1).split(".").map(Number), bb = b.slice(1,local ? -localSuffix.length : undefined).split(".").map(Number);
 for (let i=0;i<3;i++) if (aa[i] !== bb[i]) return aa[i] > bb[i];
 return local;
}
const stateNames: Record<string,string> = labelsForUI(() => ({queued:tr("升级已排队", "Upgrade queued"),waiting:tr("升级已排队", "Upgrade queued"),cancelled:tr("排队已取消", "Queue cancelled"),expired:tr("预约已过期", "Queue expired"), checked: tr("检查完成", "Check complete"), checking: tr("正在检查", "Checking"), installing: tr("正在升级", "Upgrading"), installed: tr("升级成功", "Upgrade complete"), failed: tr("未能完成", "Incomplete"), automatically_rolled_back: tr("升级失败，已回退", "Upgrade failed, rolled back"), rollback_failed: tr("回退未通过健康检查", "Rollback failed its health check"), interrupted: tr("任务中断，需核验", "Interrupted, verify state") }));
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
   setNotice(kind === "apply" ? tr("升级已交给后台，可以关闭这个窗口。", "The upgrade is running in the background. You can close this window.") : tr("检查已提交，正在校验发布包与本机条件。", "Check submitted. Verifying the package and host requirements."));
   setConfirm(null);
   // Immediately keep the button disabled until the authoritative GET returns.
   setData(v => v ? {...v,pending:true} : v);
  } catch (e) {
   setNotice(tr("正在核对后台是否已收到此次请求。", "Checking whether the request reached the background service."));
   setError((e as Error).message);
  } finally { setBusy(false); setRefresh(n=>n+1); }
 };
 const cancel=async()=>{if(!queued||busy||!data?.job)return;setBusy(true);setError('');try{await api('/api/v1/updates/cancel',{method:'POST',body:JSON.stringify({id:data.job.id})});setData(v=>v?{...v,cancel_requested:true}:v);setNotice('');}catch(e){setError((e as Error).message);}finally{setBusy(false);setRefresh(n=>n+1);}};
 const changed = !!data && !!firstVersion.current && firstVersion.current !== data.current;
 const checking = !!data?.pending && data.job?.state === 'checking';
 return <>
  <button className={"version-trigger" + (available ? " has-update" : "")} onClick={()=>setOpen(true)} aria-label={tr("版本与更新，", "Version and updates, ")+(data?.current||tr("正在读取", "Loading"))+(available ? tr("，有可用更新", ", update available") : "")} aria-haspopup="dialog">
   <PackageIcon size={16}/><span>{data?.current || tr("版本", "Version ")}{queued?tr(" · 升级排队中", " · Upgrade queued"):""}</span>{available && <i aria-hidden="true"/>}
  </button>
  <Modal open={open} onOpenChange={v=>{setOpen(v); if(!v) setConfirm(null);}} title={tr("版本与更新", "Version and updates")} description={tr("查看当前运行版本、核对更新来源并确认升级。", "Review the running version and update source before upgrading.")}>
   <div className="update-panel">
    <div className="update-current"><div><span>{tr("当前运行版本", "Running version")}</span><strong>{data?.current || tr("正在读取…", "Loading…")}</strong><small>{data?.arch} · {data?.revision?.slice(0,8)}</small></div><PackageIcon size={42} weight="duotone"/></div>
    {data?.installed && data.installed !== data.current && <ErrorBox message={tr("磁盘已安装 ", "Installed on disk: ")+data.installed+tr("，当前进程仍运行 ", ", running process: ")+data.current+tr("。以升级回执和健康检查为准。", ". Verify the receipt and health checks.")}/>}
    <div className="update-channel">
     {data && localBuild(data.current) && <p className="help">{tr("当前是源码构建。版本号仅标识基础版本，实际代码以提交号为准。可用官网验签安装命令迁移至同版或更高的正式版。", "Local source build. Check the revision for the exact code. Use the verified website installer to switch to the matching or a newer signed release.")}</p>}
     <div className="update-heading"><strong>{checking ? tr("正在检查更新", "Checking for updates") : available ? tr("有可用更新", "Update available") : release ? tr("已同步版本", "Synced version") : tr("等待发布频道", "Waiting for release channel")}</strong>{release && <b>{release.version}</b>}</div>
     <p>{recordText(data?.source) || tr("等待本机核对更新来源", "Waiting for the host to check the update source")}</p>
     <dl><dt>{tr("发布包同步", "Package sync")}</dt><dd>{time(release?.synced_at)}</dd><dt>{tr("本机检查", "Host checks")}</dt><dd>{time(data?.channel?.checked_at)}</dd></dl>
     <p className="help">{publicSource ? tr("检查更新时会下载并验证签名清单。", "Checking for updates downloads and verifies the signed manifest.") : binding === 'local' ? tr("本机仅核对已暂存的安装包，不主动连接发布仓。", "This host only checks locally staged packages. It does not contact the release repository.") : ''}{tr("升级前请核对备份和业务影响。", " Check backups and service impact before upgrading.")}</p>
     {recordURL && recordURL === release?.release_url && <a className="link-btn" href={recordURL} target="_blank" rel="noreferrer">{tr("查看此版本发布记录 ↗", "View release notes ↗")}</a>}
     {!checking && <ErrorBox message={data?.channel?.error || ""}/>}
    </div>
	    {data?.watch?.state === "degraded" && <div className="update-receipt" role="status"><strong>{tr("即时更新检查暂不可用", "Immediate update checks unavailable")}</strong><p>{data.helper_available ? tr("更新请求仍由定时助手接收。", "The scheduled helper still receives update requests.") : tr("请查看下方升级助手状态。", "Check the updater status below. ")}{tr("下次尝试恢复：", " Next recovery attempt: ")}{time(data.watch.retry_after)}{tr("。", ".")}</p><small>{recordText(data.watch.detail)}</small></div>}
	    {data?.job && <div className="update-receipt" role="status"><strong>{stateNames[data.job.state] || data.job.state}</strong><p>{recordText(data.job.stage)}</p>{data.job.finished_at && <small>{time(data.job.finished_at)}</small>}<ErrorBox message={data.job.error || ""}/>{data.job.backup && <p className="help">{tr("版本备份：", "Version backup: ")}<code>{data.job.backup}</code></p>}</div>}
    {queued && <div className="update-receipt" role="status"><strong>{data.cancel_requested?tr("正在确认取消", "Confirming cancellation"):tr("后台预约 · {0}", "Background queue · {0}", data.request.version)}</strong><p>{data.cancel_requested?tr("后台确认后会显示“排队已取消”。", "The status changes to Cancelled after confirmation."):tr("已有工作结束后自动开始备份与安装。现在可以关闭页面，不用再点升级。", "Backup and installation start once current tasks finish. You can close this page. Do not submit again.")}</p>{data.job?.expires_at && <small>{tr("预约截止：", "Queue deadline: ")}{time(data.job.expires_at)}</small>}<div className="update-buttons"><button className="btn" disabled={busy||data.cancel_requested} onClick={()=>void cancel()}>{tr("取消排队", "Cancel queued upgrade")}</button></div></div>}
    {data?.pending && !queued && <p role="status" className="update-wait"><ArrowClockwiseIcon size={17}/>{tr("任务在后台执行，关闭窗口不影响进度。", "The task is running in the background. Closing the window will not interrupt it.")}</p>}
    {queued && !data?.helper_available && <p role="status">{tr("暂时没有收到升级助手心跳。预约已保存，助手恢复后继续；到期仍未开始就不会安装。", "No updater heartbeat. Your request is saved and can resume until it expires.")}</p>}
    {notice && <p role="status">{notice}</p>}
    <ErrorBox message={error}/>
    <ErrorBox message={connectionError ? tr("正在重连，保留上次状态：", "Reconnecting. Last known state: ")+connectionError : ""}/>
    {data?.last_upgrade && data.last_upgrade.id !== data.job?.id && <div className="update-receipt"><strong>{tr("上次升级 · ", "Last upgrade · ")}{stateNames[data.last_upgrade.state] || data.last_upgrade.state}</strong><p>{time(data.last_upgrade.finished_at)}</p><ErrorBox message={data.last_upgrade.error || ""}/>{data.last_upgrade.backup && <p className="help">{tr("备份：", "Backup: ")}<code>{data.last_upgrade.backup}</code></p>}</div>}
    {!!data && !data.helper_available && !data.pending && <ErrorBox message={tr("升级助手暂未就绪，检查更新和升级暂不可用。", "The helper is not ready. Update checks and upgrades are unavailable.")}/>}
    {confirm && !data?.pending ? <div className="update-confirm"><h3>{tr("确认升级到 ", "Confirm upgrade to ")}{confirm.version}</h3><p>{tr("确认一次即可离开。当前有 AI 会话、巡检、扫描或修复时，后台等它们结束再自动备份、安装并重启东皇钟。空闲时直接开始；健康检查失败会尝试恢复备份。排队期间可取消，开始备份后不可取消。", "Confirm once. The updater waits for chats, investigations, scans and repairs to finish, then backs up, installs and restarts Donghuang. A failed health check triggers a recovery attempt. You can cancel until backup begins.")}</p>
      {data?.channel?.disk && <p>{tr("待备份约 ", "Estimated backup: ")}{bytes(data.channel.disk.backup_bytes)}{tr("，备份盘可用 ", ", available space: ")}{bytes(data.channel.disk.available_bytes)}{tr("。执行前会再次核验。", ". Space is checked again before installation.")}</p>}
      {!!consentedUnits.length && <label className="check"><input type="checkbox" checked={interrupt} onChange={e=>setInterrupt(e.target.checked)}/>{tr("提前结束这 ", "End these ")}{tr("{0} 个连续观察（默认等待自然结束）：", "{0} continuous observations early (default: wait for completion): ", consentedUnits.length)}{consentedUnits.join(tr("、", ", "))}</label>}
      <div className="update-buttons"><button className="btn" disabled={pending} onClick={()=>setConfirm(null)}>{tr("取消", "Cancel")}</button><button className="btn primary" disabled={pending} onClick={()=>void submit("apply")}>{tr("确认后台升级到 ", "Queue upgrade to ")}{confirm.version}</button></div>
    </div> : <div className="update-buttons"><button className="btn" disabled={pending || !data?.helper_available} onClick={()=>void submit("check")}><ArrowClockwiseIcon/>{tr("检查更新", "Check for updates")}</button>
     {available && !data?.pending && <button className="btn primary" disabled={pending || !data?.helper_available || !!data.channel?.error} onClick={()=>{setConfirm(release!);setConsentedUnits([...observations]);setInterrupt(false);}}><ArrowUpIcon/>{tr("一键升级", "Upgrade")}</button>}
     {changed && <button className="btn primary" onClick={()=>location.reload()}><CheckCircleIcon/>{tr("加载新版控制台", "Load updated console")}</button>}
    </div>}
   </div>
  </Modal>
 </>;
}
