import { useEffect, useState } from "react";
import { useResource } from "./api";
import type { API } from "./api";
import type { SensorOptions } from "./types";
import { ErrorBox, Panel, Pill, time } from "./components";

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
  web_surfaces?: {names?:string[]; config:string; root?:string; asset_id?:string; watched:boolean; audit_state?:string; log_state?:string; configured_listen_endpoints?:string[]}[];
  web_surface_gaps?: string[];
  captured_at?: string;
  assistant_http?: {state:string;targets:number};
  kernel_events?: {state: string; cpus:number; rings:number; events:number; dropped:number; detail?:string};
  file_integrity?: {state: string; watched:number; detail?:string};
  exposure_check_overflow?: number;
  service_logs?: ServiceLogCoverage;
};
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
      {f.state === "active" ? "采集中" : f.state} · 已读 {f.records} 条 / 未识别{" "}
      {f.unparsed}
      {f.detail ? ` · ${f.detail}` : ""}
    </li>
  );
  return (
    <>
      <p className="muted">
        在跟 {files.length} 个文件：{live.length} 个读到过登录记录，
        {quiet.length} 个还没有。日志里没有记录，不等于没人试过密码。
      </p>
      <ul>{shown.map(line)}</ul>
      {rest.length > 0 && (
        <details>
          <summary>另外 {rest.length} 个还没读到记录的文件</summary>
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
    <Panel title="主机与日志传感器" className="spaced">
      <div className="panel-body form-stack">
        <label className="check">
          <input
            type="checkbox"
            checked={o.web_logs}
            onChange={(e) => onChange({ ...o, web_logs: e.target.checked })}
          />
          自动发现并读取网站访问日志
        </label>
        <label>
          首次启动学习期（秒）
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
          学习期仅首次初始化生效，重启或修改此值不会反复忽略告警。学习期间保留证据。
        </p>
        <label>
          Web 脚本目录（一行一项）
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
          保存后审计适配器在约 30 秒内更新目录规则，实际覆盖以采集状态为准。
        </p>
        <h4>手动日志映射</h4>
        {o.manual_logs.map((s, i) => (
          <div className="form-stack receipt" key={i}>
            <label>
              日志绝对路径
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
              监听资产 ID
              <input
                value={s.asset_id || ""}
                placeholder="从资产详情复制"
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
              格式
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
              删除映射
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
          添加日志路径
        </button>
        <h4>已核对的服务外连依赖</h4>
        {(o.expected_egress || []).map((v, i) => (
          <div className="receipt form-stack" key={i}>
            <label>
              监听资产 ID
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
              目标 IP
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
              目标端口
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
              删除预期依赖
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
          登记外连依赖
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
    active: "采集中",
    disabled: "内核审计未启用",
    error: "采集错误",
    unavailable: "未接入",
    stale: "状态过期",
    ambiguous: "映射待确认",
    backlog: "续读中",
    format_unrecognized: "格式待适配",
  };
  return (
    <Panel title="传感器实际采集状态" className="spaced">
      <div className="panel-body">
        <ErrorBox message={error} />
        {d && (
          <>
            <p className="muted">采集于 {time(d.captured_at)} · 下列缺口和丢失计数为累计值，不代表当前仍在丢失。</p>
            <div className="receipt">
              <strong>进程跟踪与文件监控</strong>
              <p>进程跟踪：{names[d.kernel_events?.state ?? ""] ?? d.kernel_events?.state ?? "待核实"} · 已接入 CPU {d.kernel_events?.rings ?? "—"}/{d.kernel_events?.cpus ?? "—"} · 记录 {d.kernel_events?.events ?? "—"} · 丢失 {d.kernel_events?.dropped ?? "—"}</p>
              <p>文件监控：{names[d.file_integrity?.state ?? ""] ?? d.file_integrity?.state ?? "待核实"} · 目标 {d.file_integrity?.watched ?? "—"} 个</p>
              {d.kernel_events?.detail && <small>{d.kernel_events.detail}</small>}
              {d.file_integrity?.detail && <small>{d.file_integrity.detail}</small>}
            </div>
            <p>
              学习期截止：{time(d.learning_until)} · 审计拼接缺口{" "}
              {d.incomplete_records} · 超长日志 {d.oversize_lines} · 轮转缺口{" "}
              {d.rotation_gaps} · 旧日志游标淘汰 {d.cursor_evictions || 0}
            </p>
            <div className="receipt">
              <strong>内核审计</strong>
              <p>
                <Pill
                  level={
                    d.audit_health?.state === "active" &&
                    (d.journal_lag_seconds || 0) < 30
                      ? "success"
                      : "medium"
                  }
                >
                  {names[d.audit_health?.state] || "待检查"}
                </Pill>{" "}
                · 丢失数 {d.audit_health?.lost ?? "未读取"} · 规则{" "}
                {d.audit_health?.rules ?? "未读取"} 条
              </p>
              <p>连接审计：{d.audit_health?.connect_filter === "ipv4_ipv6" ? "已按 IPv4 / IPv6 采集" : d.audit_health?.connect_filter === "broad_fallback" ? "已回退至宽规则，系统日志量可能增加" : "过滤方式待核实"}</p>
              {d.audit_health?.connect_filter_detail && <small>{d.audit_health.connect_filter_detail}</small>}
              <p>
                最近读取延迟 {d.journal_lag_seconds || 0} 秒 ·
                超出运行态关联时限的片段 {d.stale_audit_records || 0}
              </p>
              {!!d.stale_web_records && (
                <p role="status">
                  Web 日志有 {d.stale_web_records} 条记录超出实时检测时间窗，
                  对应时段未完成实时检测，请结合日志积压核对防护覆盖。
                </p>
              )}
              {!!d.web_client_overflow && (
                <p role="status">
                  来源状态表达到容量限制，{d.web_client_overflow} 条记录未完成来源窗口聚合；
                  探测证据仍保留，部分速率检测覆盖不足。
                </p>
              )}
              <small>
                {d.audit_health?.detail} · {time(d.audit_health?.updated)}
              </small>
            </div>
            <div className="receipt"><strong>网站写入审计</strong>
              <p>AI 主动 HTTP 核查：{d.assistant_http?.state === "configured" ? `仅允许主机登记的 ${d.assistant_http.targets} 项请求` : d.assistant_http?.state === "disabled" ? "已关闭，仍可核对配置和日志" : d.assistant_http?.state === "invalid" ? "主机清单有误，已停止主动请求" : "尚未取得状态"}。反向代理可能继续转发请求，请管理员核对上游。</p>
              {!!d.web_surface_gaps?.length && <details><summary>站点清单有 {d.web_surface_gaps.length} 项缺口</summary><ul>{d.web_surface_gaps.map((gap,index)=><li key={index}>{gap}</li>)}</ul></details>}
              <p>{d.audit_health?.web_readback && d.audit_health.state === 'active' ? `内核已回读 ${d.audit_health.web_roots?.length || 0} 个网站目录` : '没有当前内核回读证明'}</p>
              {d.audit_health?.discovery_state && d.audit_health.discovery_state !== 'fresh' && <p>自动发现清单尚未就绪或已过期；以实际规则为准。</p>}
              {!!d.audit_health?.web_coverage?.length && <details><summary>手工配置与自动发现的目录</summary>{d.audit_health.web_coverage.map(r=><p key={`${r.origin}:${r.path}`}><code>{r.path}</code> · {r.origin==='configured'?'手工配置':'自动发现'} · {r.state==='kernel_verified' && d.audit_health.state==='active'?'内核已回读':({missing:'目录不存在',out_of_scope:'超出自动监视范围',symlink:'符号链接待核实',not_loaded:'未在内核读回',untrusted_parent:'上级目录权限不符合要求',identity_changed:'目录身份在核验时发生变化，等待重新确认',identity_unavailable:'暂时无法安全核对真实目录'}[r.state]||'未确认')}</p>)}</details>}
              {!!d.web_surfaces?.length && <details><summary>逐站点核对访问日志与写入审计（{d.web_surfaces.length}）</summary>{d.web_surfaces.map((s,i)=><p key={i}><strong>{s.names?.join('、') || s.config}</strong>{!!s.configured_listen_endpoints?.length && <> · 配置监听 {s.configured_listen_endpoints.join('、')}</>} · {s.watched?'本站专用日志已打开':s.log_state==='disabled'?'配置已关闭访问日志，此入口的 HTTP 请求内容未采集':'本站访问日志未确认'} · {!s.root?'未配置本地站点目录；反向代理目标需单独核对':s.audit_state==='kernel_verified'?'站点根目录审计已回读':'站点根目录审计未确认'}</p>)}</details>}
              {!!d.exposure_check_overflow && <p>本机复核队列已满，本次运行有 {d.exposure_check_overflow} 次未入队；原始告警仍可核对。</p>}
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>日志路径</th>
                    <th>状态</th>
                    <th>本轮解析</th>
                    <th>详情</th>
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
                        {s.lines} / 未识别 {s.unparsed}
                      </td>
                      <td>
                        {s.detail ||
                          `${s.asset_ids?.length || 0} 个关联监听资产`}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {!d.sources?.length && (
              <p className="muted">尚未发现可读的服务日志；可添加手动映射。</p>
            )}
            {d.service_logs && (
              <div className="receipt">
                <strong>服务自身日志（数据库 / FTP / 邮件）</strong>
                {d.service_logs.files?.length ? (
                  <ServiceFiles files={d.service_logs.files} />
                ) : (
                  <p className="muted">
                    {d.service_logs.detail ||
                      "没有识别到受支持的服务日志；这不代表这些服务不存在。"}
                  </p>
                )}
                {!!d.service_logs.not_found_on_this_host?.length && (
                  <p className="muted">
                    受支持但未在本机识别到：{" "}
                    {d.service_logs.not_found_on_this_host.join("、")}
                  </p>
                )}
                {!!d.service_logs.unsupported_formats?.length && (
                  <p className="muted">
                    这些服务会记录登录失败但日志里没有来源地址，本版本不采集、
                    也无法据此封禁：{d.service_logs.unsupported_formats.join("、")}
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
    <Panel title="部署维护登记" className="spaced">
      <div className="panel-body">
        <p className="help">
          绑定部署进程及其后代、指定路径和期限。SSH
          授权密钥变化始终保留告警，服务自身不能申请维护免报。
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
            部署根进程 PID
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
            允许归类的目录（一行一项）
            <textarea
              value={paths}
              onChange={(e) => {
                setPaths(e.target.value);
                reset();
              }}
            />
          </label>
          <label>
            期限（秒）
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
            维护原因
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
              <p>{preview.detail}</p>
            </div>
          )}
          <ErrorBox message={error || loadError} />
          <button className="btn primary" disabled={busy}>
            {busy ? "处理中…" : preview ? "确认登记" : "预览维护范围"}
          </button>
        </form>
        {data?.items.map((v) => (
          <div className="block-row" key={v.id}>
            <div>
              <strong>PID {v.pid}</strong>
              <small>
                {v.paths.join("、")} · 到期 {time(v.expires)}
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
              撤销登记
            </button>
          </div>
        ))}
      </div>
    </Panel>
  );
}
