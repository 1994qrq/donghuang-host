import { tr } from "./language";
import { recordText } from "./record-text";
import { useEffect, useState } from "react";
import { useResource } from "./api";
import type { API } from "./api";
import type { SensorOptions } from "./types";
import { ErrorBox, Panel, Pill, time } from "./components";
import { programList } from "./audit_programs";
import type { UnrecordedProgram } from "./audit_programs";

type AuditHealth = {
  state: string;
  detail: string;
  lost: number | null;
  updated: string;
  rules: number;
  web_roots: string[];
  web_readback?: boolean;
  connect_filter?: string;
  connect_filter_detail?: string;
  discovery_state?: string;
  web_coverage?: {path:string; origin:string; state:string}[];
  recording_since?: string;
  unrecorded?: UnrecordedProgram[];
  unrecorded_state?: string;
};
type ServiceLogCoverage = {
  state: string;
  detail?: string;
  files?: {
    path: string;
    service: string;
    state: string;
    detail?: string;
    records: number;
    unparsed: number;
  }[];
  services?: string[];
  not_found_on_this_host?: string[];
  unsupported_formats?: string[];
};
type SensorStatus = {
  sources: {
    path: string;
    state: string;
    detail: string;
    lines: number;
    unparsed: number;
    asset_ids: string[];
    service?: string;
  }[];
  learning_until: string;
  incomplete_records: number;
  oversize_lines: number;
  rotation_gaps: number;
  cursor_evictions: number;
  journal_lag_seconds: number;
  stale_audit_records: number;
  stale_web_records?: number;
  web_client_overflow?: number;
  audit_health: AuditHealth;
  audit_delivery?: {state:string; detail?:string; last_received?:string};
  web_surfaces?: {names?:string[]; config:string; root?:string; asset_id?:string; watched:boolean; audit_state?:string; log_state?:string; unlogged?:string[]; configured_listen_endpoints?:string[]}[];
  web_surface_gaps?: string[];
  captured_at?: string;
  assistant_http?: {state:string;targets:number};
  kernel_events?: {state: string; cpus:number; rings:number; events:number; dropped:number; detail?:string; source?:string; unseen?:number};
  file_integrity?: {state: string; watched:number; detail?:string};
  exposure_check_overflow?: number;
  service_logs?: ServiceLogCoverage;
};
function siteLog(site: { watched: boolean; log_state?: string; unlogged?: string[] }) {
  if (site.log_state === "disabled") return tr("配置已关闭访问日志，此入口的 HTTP 请求内容未采集", "Access logging disabled. Requests not collected here.");
  if (site.log_state === "local") return tr("给本机自己用的，不需要访问日志", "For this machine's own use. No access log needed.");
  if (!site.watched) return tr("本站访问日志未确认", "Site access log unconfirmed");
  if (site.log_state === "partial") return tr("访问日志在读，但这些地址不记日志：{0}", "Access log being read, except for: {0}", (site.unlogged || []).join(tr("、", ", ")));
  if (site.log_state === "shared") return tr("访问日志在读，与其他网站共用一份，分不清是哪个网站的请求", "Access log being read. Shared with other sites, so requests cannot be told apart.");
  return tr("本站专用日志已打开", "Dedicated site log open");
}
// A host can end up following dozens of log files, and most of them never
// carry an auth line. Printing every one of them turns a status block into a
// wall of identical rows; the ones with records come first and the rest open
// on demand. "No records" is stated, never implied to mean "nobody tried".
function ServiceFiles({ files }: { files: NonNullable<ServiceLogCoverage["files"]> }) {
  const live = files.filter((f) => (f.records || 0) > 0);
  const quiet = files.filter((f) => !(f.records || 0));
  const order = [...live, ...quiet];
  const shown = order.slice(0, 6);
  const rest = order.slice(6);
  const line = (f: (typeof order)[number]) => (
    <li key={f.path}>
      <span className="mono">{f.path}</span> · {f.service} ·{" "}
      {f.state === "active" ? tr("采集中", "Collecting") : f.state}{tr(" · 已读 ", " · Read ")}{f.records}{tr(" 条 / 未识别", " / Unrecognised ")}{" "}
      {f.unparsed}
      {f.detail ? ` · ${recordText(f.detail)}` : ""}
    </li>
  );
  return (
    <>
      <p className="muted">
        {tr("在跟 ", "Tracking ")}{tr("{0} 个文件：", "{0} files: ", files.length)}{tr("{0} 个读到过登录记录，", "{0} with login records, ", live.length)}
        {quiet.length}{tr(" 个还没有。日志里没有记录，不等于没人试过密码。", " without. Missing logs cannot exclude login guesses.")}
      </p>
      <ul>{shown.map(line)}</ul>
      {rest.length > 0 && (
        <details>
          <summary>{tr("另外 ", "Another ")}{tr("{0} 个还没读到记录的文件", "{0} files without records", rest.length)}</summary>
          <ul>{rest.map(line)}</ul>
        </details>
      )}
    </>
  );
}

export function SensorFields({
  options: o,
  onChange,
}: {
  options: SensorOptions;
  onChange: (v: SensorOptions) => void;
}) {
  const [roots, setRoots] = useState(o.web_roots.join("\n"));
  useEffect(() => {
    if (roots.split("\n").filter(Boolean).join("\n") !== o.web_roots.join("\n"))
      setRoots(o.web_roots.join("\n"));
  }, [o.web_roots]);
  return (
    <Panel title={tr("主机与日志传感器", "Host and log sensors")} className="spaced">
      <div className="panel-body form-stack">
        <label className="check">
          <input
            type="checkbox"
            checked={o.web_logs}
            onChange={(e) => onChange({ ...o, web_logs: e.target.checked })}
          />
          {tr("自动发现并读取网站访问日志", "Automatically discover and read website access logs")}
        </label>
        <label>
          {tr("首次启动学习期（秒）", "Initial learning window (seconds)")}
          <input
            type="number"
            min={0}
            max={3600}
            value={o.learning_seconds}
            onChange={(e) =>
              onChange({ ...o, learning_seconds: Number(e.target.value) })
            }
          />
        </label>
        <p className="help">
          {tr("学习期仅首次初始化生效，重启或修改此值不会反复忽略告警。学习期间保留证据。", "Only applies at first setup. Restarting or editing does not repeat suppression. Evidence is retained.")}
        </p>
        <label>
          {tr("Web 脚本目录（一行一项）", "Web script directories (one per line)")}
          <textarea
            className="mono"
            value={roots}
            onChange={(e) => {
              setRoots(e.target.value);
              onChange({
                ...o,
                web_roots: e.target.value.split("\n").filter(Boolean),
              });
            }}
          />
        </label>
        <p className="help">
          {tr("保存后审计适配器在约 30 秒内更新目录规则，实际覆盖以采集状态为准。", "Audit rules refresh in about 30 seconds. Check collection status for coverage.")}
        </p>
        <h4>{tr("手动日志映射", "Manual log mappings")}</h4>
        {o.manual_logs.map((s, i) => (
          <div className="form-stack receipt" key={i}>
            <label>
              {tr("日志绝对路径", "Absolute log path")}
              <input
                value={s.path}
                onChange={(e) =>
                  onChange({
                    ...o,
                    manual_logs: o.manual_logs.map((v, j) =>
                      j === i ? { ...v, path: e.target.value } : v,
                    ),
                  })
                }
              />
            </label>
            <label>
              {tr("监听资产 ID", "Listener asset ID")}
              <input
                value={s.asset_id || ""}
                placeholder={tr("从资产详情复制", "Copy from asset details")}
                onChange={(e) =>
                  onChange({
                    ...o,
                    manual_logs: o.manual_logs.map((v, j) =>
                      j === i ? { ...v, asset_id: e.target.value } : v,
                    ),
                  })
                }
              />
            </label>
            <label>
              {tr("格式", "Format")}
              <select
                value={s.format || "auto"}
                onChange={(e) =>
                  onChange({
                    ...o,
                    manual_logs: o.manual_logs.map((v, j) =>
                      j === i ? { ...v, format: e.target.value } : v,
                    ),
                  })
                }
              >
                {["auto", "combined", "json", "error"].map((f) => (
                  <option key={f}>{f}</option>
                ))}
              </select>
            </label>
            <button
              type="button"
              className="btn subtle"
              onClick={() =>
                onChange({
                  ...o,
                  manual_logs: o.manual_logs.filter((_, j) => j !== i),
                })
              }
            >
              {tr("删除映射", "Remove mapping")}
            </button>
          </div>
        ))}
        <button
          type="button"
          className="btn subtle"
          disabled={o.manual_logs.length >= 32}
          onClick={() =>
            onChange({
              ...o,
              manual_logs: [...o.manual_logs, { path: "", format: "auto" }],
            })
          }
        >
          {tr("添加日志路径", "Add log path")}
        </button>
        <h4>{tr("已核对的服务外连依赖", "Verified outbound dependencies")}</h4>
        {(o.expected_egress || []).map((v, i) => (
          <div className="receipt form-stack" key={i}>
            <label>
              {tr("监听资产 ID", "Listener asset ID")}
              <input
                value={v.asset_id}
                onChange={(e) =>
                  onChange({
                    ...o,
                    expected_egress: o.expected_egress?.map((x, j) =>
                      j === i ? { ...x, asset_id: e.target.value } : x,
                    ),
                  })
                }
              />
            </label>
            <label>
              {tr("目标 IP", "Destination IP")}
              <input
                value={v.destination}
                onChange={(e) =>
                  onChange({
                    ...o,
                    expected_egress: o.expected_egress?.map((x, j) =>
                      j === i ? { ...x, destination: e.target.value } : x,
                    ),
                  })
                }
              />
            </label>
            <label>
              {tr("目标端口", "Destination port")}
              <input
                type="number"
                min={1}
                max={65535}
                value={v.port}
                onChange={(e) =>
                  onChange({
                    ...o,
                    expected_egress: o.expected_egress?.map((x, j) =>
                      j === i ? { ...x, port: Number(e.target.value) } : x,
                    ),
                  })
                }
              />
            </label>
            <button
              type="button"
              className="btn subtle"
              onClick={() =>
                onChange({
                  ...o,
                  expected_egress: o.expected_egress?.filter((_, j) => j !== i),
                })
              }
            >
              {tr("删除预期依赖", "Remove dependency")}
            </button>
          </div>
        ))}
        <button
          type="button"
          className="btn subtle"
          onClick={() =>
            onChange({
              ...o,
              expected_egress: [
                ...(o.expected_egress || []),
                { asset_id: "", destination: "", port: 443 },
              ],
            })
          }
        >
          {tr("登记外连依赖", "Add outbound dependency")}
        </button>
      </div>
    </Panel>
  );
}
export function SensorStatusPanel({
  api,
  revision,
}: {
  api: API;
  revision: number;
}) {
  const { data: d, error } = useResource<SensorStatus>(
    api,
    "/api/v1/sensors",
    revision,
  );
  const names: Record<string, string> = {
    active: tr("采集中", "Collecting"),
    disabled: tr("内核审计未启用", "Kernel audit disabled"),
    error: tr("采集错误", "Collection error"),
    unavailable: tr("未接入", "Disconnected"),
    stale: tr("状态过期", "Stale"),
    ambiguous: tr("映射待确认", "Mapping uncertain"),
    backlog: tr("续读中", "Resuming"),
    format_unrecognized: tr("格式待适配", "Unsupported format"),
  };
  return (
    <Panel title={tr("传感器实际采集状态", "Actual sensor coverage")} className="spaced">
      <div className="panel-body">
        <ErrorBox message={error} />
        {d && (
          <>
            <p className="muted">{tr("采集于 ", "Collected ")}{time(d.captured_at)}{tr(" · 下列缺口和丢失计数为累计值，不代表当前仍在丢失。", " · Gaps and losses below are cumulative, not necessarily ongoing.")}</p>
            <div className="receipt">
              <strong>{tr("进程跟踪与文件监控", "Process and file monitoring")}</strong>
              <p>{tr("进程跟踪：", "Process tracing: ")}{names[d.kernel_events?.state ?? ""] ?? d.kernel_events?.state ?? tr("待核实", "Unverified ")}{d.kernel_events?.source === "connector" ? tr(" · 来不及读到程序 {0} 次", " · {0} ended before their program was read", d.kernel_events.unseen ?? 0) : <>{tr(" · 已接入 CPU ", " · CPUs attached ")}{d.kernel_events?.rings ?? "—"}/{d.kernel_events?.cpus ?? "—"}</>}{tr(" · 记录 ", " · Records ")}{d.kernel_events?.events ?? "—"}{tr(" · 丢失 ", " · Lost ")}{d.kernel_events?.dropped ?? "—"}</p>
              <p>{tr("文件监控：", "File monitoring: ")}{names[d.file_integrity?.state ?? ""] ?? d.file_integrity?.state ?? tr("待核实", "Unverified")}{tr(" · 目标 ", " · Targets ")}{d.file_integrity?.watched ?? "—"}{tr(" 个", " items")}</p>
              {d.kernel_events?.detail && <small>{recordText(d.kernel_events.detail)}</small>}
              {d.file_integrity?.detail && <small>{recordText(d.file_integrity.detail)}</small>}
            </div>
            <p>
              {tr("学习期截止：", "Learning ends: ")}{time(d.learning_until)}{tr(" · 审计拼接缺口", " · Audit assembly gaps ")}{" "}
              {d.incomplete_records}{tr(" · 超长日志 ", " · Oversized lines ")}{d.oversize_lines}{tr(" · 轮转缺口", " · Rotation gaps ")}{" "}
              {d.rotation_gaps}{tr(" · 旧日志游标淘汰 ", " · Evicted log cursors ")}{d.cursor_evictions || 0}
            </p>
            <div className="receipt">
              <strong>{tr("内核审计", "Kernel audit")}</strong>
              <p>
                <Pill
                  level={
                    d.audit_health?.state === "active" &&
                    d.audit_delivery?.state === "received" &&
                    (d.journal_lag_seconds || 0) < 30
                      ? "success"
                      : "medium"
                  }
                >
                  {d.audit_health?.state !== "active" ? names[d.audit_health?.state] || tr("待检查", "To check")
                    : d.audit_delivery?.state === "missing" ? tr("规则已加载，未收到记录", "Rules loaded, no records received")
                    : d.audit_delivery?.state === "waiting" ? tr("等待第一条记录", "Waiting for the first record")
                    : d.audit_delivery?.state === "received" ? names.active : tr("待检查", "To check")}
                </Pill>{" "}
                {tr("· 丢失数 ", "· Lost ")}{d.audit_health?.lost ?? tr("未读取", "Unread")}{tr(" · 规则 {0} 条", " · Rules {0}", d.audit_health?.rules ?? tr("未读取", "Unread"))}
              </p>
              {d.audit_delivery?.state === "missing" && <p role="status">{tr("内核在记录，但记录没有送到东皇钟。网站脚本写入、网站服务启动命令等检测目前没有数据来源，没有告警不代表没有发生。在服务器运行 ", "The kernel is recording, but records do not reach Donghuang. Checks such as website script writes and commands started by web services have no data, so silence proves nothing. On the server, run ")}<code>sudo donghuang enable-audit</code>{tr("，会先说明影响再执行。", ". It explains the impact before changing anything.")}</p>}
              {d.audit_health?.state === "active" && !!d.audit_health.unrecorded?.length && <div role="status">
                <p><strong>{tr("有程序不在记录范围内：", "Programs not being recorded: ")}</strong>{programList(d.audit_health.unrecorded)}</p>
                <p>{tr("内核审计从 {0} 才打开，这些程序在那之前就已运行。内核不会记录它们写文件和对外连接，直到它们重新启动；它们新启动的命令仍会被记录。", "Kernel auditing was first switched on at {0}, after these programs had started. The kernel will not record files they write or connections they open until they are started again. Commands they launch are still recorded.", time(d.audit_health.recording_since))}</p>
                <p>{tr("请在方便时重新加载或重启它们，或重启服务器。东皇钟不会代为操作。", "Reload or restart them when convenient, or reboot the server. Donghuang will not do this for you.")}</p>
              </div>}
              {d.audit_health?.state === "active" && !!d.audit_health.unrecorded_state && <p role="status">{tr("未能核对哪些程序在审计打开之前就已运行。", "Could not check which programs were running before auditing was switched on.")}</p>}
              {d.audit_delivery?.last_received && <p>{tr("最近收到审计记录：", "Last audit record received: ")}{time(d.audit_delivery.last_received)}</p>}
              <p>{tr("连接审计：", "Connection audit: ")}{d.audit_health?.connect_filter === "ipv4_ipv6" ? tr("已按 IPv4 / IPv6 采集", "IPv4 / IPv6 only") : d.audit_health?.connect_filter === "broad_fallback" ? tr("已回退至宽规则，系统日志量可能增加", "Broad fallback. System log volume may rise.") : tr("过滤方式待核实", "Filter unknown")}</p>
              {d.audit_health?.connect_filter_detail && <small>{recordText(d.audit_health.connect_filter_detail)}</small>}
              <p>
                {tr("最近读取延迟 ", "Last read delay ")}{d.journal_lag_seconds || 0}{tr(" 秒 · 超出运行态关联时限的片段 ", "s · Fragments beyond correlation window ")}{d.stale_audit_records || 0}
              </p>
              {!!d.stale_web_records && (
                <p role="status">
                  {tr("Web 日志有 ", "Web logs: ")}{tr("{0} 条记录超出实时检测时间窗， 对应时段未完成实时检测，请结合日志积压核对防护覆盖。", "{0} records outside live detection window. Check backlog and coverage for this period.", d.stale_web_records)}
                </p>
              )}
              {!!d.web_client_overflow && (
                <p role="status">
                  {tr("来源状态表达到容量限制，", "Source state at capacity. ")}{tr("{0} 条记录未完成来源窗口聚合； 探测证据仍保留，部分速率检测覆盖不足。", "{0} records missed per-source aggregation. Probe evidence retained but rate detection may be incomplete.", d.web_client_overflow)}
                </p>
              )}
              <small>
                {recordText(d.audit_health?.detail)} · {time(d.audit_health?.updated)}
              </small>
            </div>
            <div className="receipt"><strong>{tr("网站写入审计", "Web write auditing")}</strong>
              <p>{tr("AI 主动 HTTP 核查：", "AI active HTTP checks: ")}{d.assistant_http?.state === "configured" ? tr("仅允许主机登记的 {0} 项请求", "Only {0} host-approved requests", d.assistant_http.targets) : d.assistant_http?.state === "disabled" ? tr("已关闭，仍可核对配置和日志", "Off. Configuration and log checks available") : d.assistant_http?.state === "invalid" ? tr("主机清单有误，已停止主动请求", "Invalid host list. Active requests stopped") : tr("尚未取得状态", "Status unknown")}{tr("。反向代理可能继续转发请求，请管理员核对上游。", ". Reverse proxies may forward further. Review upstreams.")}</p>
              {!!d.web_surface_gaps?.length && <details><summary>{tr("站点清单有 ", "Site inventory: ")}{tr("{0} 项缺口", "{0} gaps", d.web_surface_gaps.length)}</summary><ul>{d.web_surface_gaps.map((gap,index)=><li key={index}>{recordText(gap)}</li>)}</ul></details>}
              <p>{d.audit_health?.web_readback && d.audit_health.state === 'active' ? tr("内核已回读 {0} 个网站目录", "{0} web directories confirmed by kernel", d.audit_health.web_roots?.length || 0) : tr("没有当前内核回读证明", "No current kernel confirmation")}</p>
              {d.audit_health?.discovery_state && d.audit_health.discovery_state !== 'fresh' && <p>{tr("自动发现清单尚未就绪或已过期；以实际规则为准。", "Discovery missing or stale. Verify actual rules.")}</p>}
              {!!d.audit_health?.web_coverage?.length && <details><summary>{tr("手工配置与自动发现的目录", "Configured and discovered paths")}</summary>{d.audit_health.web_coverage.map(r=><p key={`${r.origin}:${r.path}`}><code>{r.path}</code> · {r.origin==='configured'?tr("手工配置", "Manual"):tr("自动发现", "Discovered")} · {r.state==='kernel_verified' && d.audit_health.state==='active'?tr("内核已回读", "Kernel confirmed"):({missing:tr("目录不存在", "Directory missing"),out_of_scope:tr("超出自动监视范围", "Outside discovery scope"),symlink:tr("符号链接待核实", "Symlink unverified"),not_loaded:tr("未在内核读回", "Missing from kernel readback"),untrusted_parent:tr("上级目录权限不符合要求", "Parent permissions unsuitable"),identity_changed:tr("目录身份在核验时发生变化，等待重新确认", "Directory identity changed. Awaiting confirmation."),identity_unavailable:tr("暂时无法安全核对真实目录", "Cannot safely verify actual path")}[r.state]||tr("未确认", "Unconfirmed"))}</p>)}</details>}
              {!!d.web_surfaces?.length && <details><summary>{tr("逐站点核对访问日志与写入审计（", "Site access logs and write audit (")}{d.web_surfaces.length}{tr("）", ")")}</summary>{d.web_surfaces.map((s,i)=><p key={i}><strong>{s.names?.join(tr("、", ", ")) || s.config}</strong>{!!s.configured_listen_endpoints?.length && <>{tr(" · 配置监听 ", " · Configured listener ")}{s.configured_listen_endpoints.join(tr("、", ", "))}</>} · {siteLog(s)} · {!s.root?tr("未配置本地站点目录；反向代理目标需单独核对", "No local root. Check proxy destinations separately."):s.audit_state==='kernel_verified'?tr("站点根目录审计已回读", "Root audit confirmed"):s.audit_state==='awaiting_records'?tr("站点根目录规则已加载，尚未确认记录能送达", "Root rule loaded, delivery not yet confirmed"):s.audit_state==='older_processes'?tr("站点根目录规则已加载，但网站程序在审计打开前就已运行，需重新加载它才会记录写入", "Root rule loaded, but the site's program is older than auditing. Reload it to record writes"):s.audit_state==='not_received'?tr("站点根目录规则已加载，但未收到记录", "Root rule loaded, no records received"):tr("站点根目录审计未确认", "Root audit unconfirmed")}</p>)}</details>}
              {!!d.exposure_check_overflow && <p>{tr("本机复核队列已满，本次运行有 ", "Local review queue full. ")}{tr("{0} 次未入队；原始告警仍可核对。", "{0} items skipped this run. Raw alerts remain accessible.", d.exposure_check_overflow)}</p>}
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{tr("日志路径", "Log path")}</th>
                    <th>{tr("状态", "Status")}</th>
                    <th>{tr("本轮解析", "Parsed this run")}</th>
                    <th>{tr("详情", "Details")}</th>
                  </tr>
                </thead>
                <tbody>
                  {(d.sources || []).map((s, i) => (
                    <tr key={`${s.path}:${i}`}>
                      <td className="mono">{s.path}</td>
                      <td>
                        <Pill
                          level={s.state === "active" ? "success" : "medium"}
                        >
                          {names[s.state] || s.state}
                        </Pill>
                      </td>
                      <td>
                        {s.lines}{tr(" / 未识别 ", " / Unknown ")}{s.unparsed}
                      </td>
                      <td>
                        {recordText(s.detail) ||
                          tr("{0} 个关联监听资产", "{0} linked listeners", s.asset_ids?.length || 0)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {!d.sources?.length && (
              <p className="muted">{tr("尚未发现可读的服务日志；可添加手动映射。", "No readable service logs discovered. Add manual mappings.")}</p>
            )}
            {d.service_logs && (
              <div className="receipt">
                <strong>{tr("服务自身日志（数据库 / FTP / 邮件）", "Service logs (database / FTP / mail)")}</strong>
                {d.service_logs.files?.length ? (
                  <ServiceFiles files={d.service_logs.files} />
                ) : (
                  <p className="muted">
                    {recordText(d.service_logs.detail) ||
                      tr("没有识别到受支持的服务日志；这不代表这些服务不存在。", "No supported service logs detected. Services may still exist.")}
                  </p>
                )}
                {!!d.service_logs.not_found_on_this_host?.length && (
                  <p className="muted">
                    {tr("受支持但未在本机识别到：", "Supported but not detected: ")}{" "}
                    {d.service_logs.not_found_on_this_host.join(tr("、", ", "))}
                  </p>
                )}
                {!!d.service_logs.unsupported_formats?.length && (
                  <p className="muted">
                    {tr("这些服务会记录登录失败但日志里没有来源地址，本版本不采集、 也无法据此封禁：", "Failure logs lack source addresses. Not collected or used for blocking: ")}{d.service_logs.unsupported_formats.join(tr("、", ", "))}
                  </p>
                )}
              </div>
            )}
          </>
        )}
      </div>
    </Panel>
  );
}
type Deployment = {
  id: string;
  pid: number;
  start_ticks: string;
  paths: string[];
  expires: string;
  reason: string;
};
export function MaintenancePanel({
  api,
  revision,
  refresh,
}: {
  api: API;
  revision: number;
  refresh: () => void;
}) {
  const { data, error: loadError } = useResource<{
    items: Deployment[];
    revision: number;
  }>(api, "/api/v1/maintenance", revision);
  const [pid, setPID] = useState("");
  const [paths, setPaths] = useState("/opt/donghuang-lab");
  const [reason, setReason] = useState("");
  const [ttl, setTTL] = useState(600);
  const [preview, setPreview] = useState<{
    revision: number;
    process: { start_ticks: string; executable: string; uid: string };
    detail: string;
  }>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const reset = () => setPreview(undefined);
  return (
    <Panel title={tr("部署维护登记", "Deployment maintenance")} className="spaced">
      <div className="panel-body">
        <p className="help">
          {tr("绑定部署进程及其后代、指定路径和期限。SSH 授权密钥变化始终保留告警，服务自身不能申请维护免报。", "Covers one deployment process, descendants, selected paths and duration. SSH key alerts remain. Services cannot exempt themselves.")}
        </p>
        <form
          className="form-stack"
          onSubmit={async (e) => {
            e.preventDefault();
            setBusy(true);
            setError("");
            const request = {
              pid: Number(pid),
              paths: paths.split(/\s+/).filter(Boolean),
              reason,
              ttl_seconds: ttl,
            };
            try {
              if (!preview)
                setPreview(
                  await api("/api/v1/maintenance", {
                    method: "POST",
                    body: JSON.stringify(request),
                  }),
                );
              else {
                await api("/api/v1/maintenance", {
                  method: "POST",
                  headers: { "If-Match": String(preview.revision) },
                  body: JSON.stringify({
                    ...request,
                    confirmed: true,
                    start_ticks: preview.process.start_ticks,
                  }),
                });
                reset();
                refresh();
              }
            } catch (e) {
              setError((e as Error).message);
              reset();
            } finally {
              setBusy(false);
            }
          }}
        >
          <label>
            {tr("部署根进程 PID", "Deployment root PID")}
            <input
              required
              type="number"
              min={2}
              value={pid}
              onChange={(e) => {
                setPID(e.target.value);
                reset();
              }}
            />
          </label>
          <label>
            {tr("允许归类的目录（一行一项）", "Eligible paths (one per line)")}
            <textarea
              value={paths}
              onChange={(e) => {
                setPaths(e.target.value);
                reset();
              }}
            />
          </label>
          <label>
            {tr("期限（秒）", "Seconds")}
            <input
              type="number"
              min={30}
              max={1800}
              value={ttl}
              onChange={(e) => {
                setTTL(Number(e.target.value));
                reset();
              }}
            />
          </label>
          <label>
            {tr("维护原因", "Reason")}
            <input
              maxLength={500}
              value={reason}
              onChange={(e) => {
                setReason(e.target.value);
                reset();
              }}
            />
          </label>
          {preview && (
            <div className="impact-preview">
              <p>
                {preview.process.executable} · UID {preview.process.uid}
              </p>
              <p>{recordText(preview.detail)}</p>
            </div>
          )}
          <ErrorBox message={error || loadError} />
          <button className="btn primary" disabled={busy}>
            {busy ? tr("处理中…", "Working…") : preview ? tr("确认登记", "Confirm registration") : tr("预览维护范围", "Preview scope")}
          </button>
        </form>
        {data?.items.map((v) => (
          <div className="block-row" key={v.id}>
            <div>
              <strong>PID {v.pid}</strong>
              <small>
                {v.paths.join(tr("、", ", "))}{tr(" · 到期 ", " · Expires ")}{time(v.expires)}
              </small>
            </div>
            <button
              className="btn subtle"
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                try {
                  await api("/api/v1/maintenance", {
                    method: "POST",
                    headers: { "If-Match": String(data.revision) },
                    body: JSON.stringify({ revoke_id: v.id, confirmed: true }),
                  });
                  refresh();
                } catch (e) {
                  setError((e as Error).message);
                } finally {
                  setBusy(false);
                }
              }}
            >
              {tr("撤销登记", "Revoke registration")}
            </button>
          </div>
        ))}
      </div>
    </Panel>
  );
}
