import type { Detail, Event, ListenerIdentity } from "./types";
import { time } from "./components";

export function listenerName(identity?: ListenerIdentity, fallback?: string) {
  if (identity?.application && identity.application !== "unverified" && identity.application_basis === "local_protocol_handshake") {
    const app = ({RDP:"Windows 远程桌面（RDP / mstsc）",SSH:"SSH 远程登录",VNC:"VNC 远程桌面",MySQL:"MySQL 数据库"} as Record<string,string>)[identity.application] || identity.application;
    return `${app}${identity.program === "frps" || identity.program === "frpc" ? " · 经 FRP 转发" : ""}`;
  }
  return (
    identity?.service ||
    (fallback && fallback !== "unknown" ? fallback : identity?.program) ||
    "服务归属待确认"
  );
}

export function ListenerFacts({
  identity,
  observed,
}: {
  identity?: ListenerIdentity;
  observed?: string;
}) {
  if (!identity) return null;
  const basis: Record<string, string> = {
    ss_proc_socket_exe: "ss 与内核进程文件描述符相符",
    proc_socket_exe: "内核监听套接字对应的可执行文件",
    multiple_owners: "套接字有多个不同的进程",
    owner_unavailable: "未取得监听进程",
  };
  return (
    <>
      <small className="listener-basis">
        识别依据 {identity.program && <code>{identity.program}</code>}
        <span>{basis[identity.basis] || "未记录"}
        {observed && <> · 采集于 {time(observed)}</>}</span>
      </small>
      <p>
        应用协议　
        {identity.application && identity.application !== "unverified"
          ? `${identity.application}（${identity.application_basis === "frps_config" ? "服务配置声明" : identity.application_basis === "local_protocol_handshake" ? "本机协议握手已验证，未尝试登录" : "Zeek 在该监听上观测到的近期流量，未归因于本次访客"}）`
          : "未确认"}
        {identity.program === "frps" &&
          identity.application === "unverified" &&
          (identity.application_basis === "not_a_declared_endpoint"
            ? "。运行进程指定的配置没有将此端口列作控制或 Web 入口；转发的业务协议未观测。"
            : "。该进程也能为其他应用转发 TCP 连接。")}
      </p>
      {identity.application_observed_at && <small>协议核验于 {time(identity.application_observed_at)}{identity.probe_state !== "verified" ? " · 未取得可识别响应，将按冷却周期重试" : "；不能据此断言来访者已登录。"}</small>}
    </>
  );
}

const siteBases: Record<string, string> = {
  site_log: "本站访问日志配置",
  current_site_log: "按当前站点日志配置匹配",
  log_filename: "从日志文件名推断",
  shared_log: "多个站点共用这份日志",
};

function RequestRow({ e }: { e: Event }) {
  const facts = e.request;
  const params = facts?.parameters || [];
  const byteCount =
    e.reply_bytes ??
    (facts?.response_bytes_state === "body" ||
    facts?.response_bytes_state === "total"
      ? 0
      : undefined);
  return (
    <div className="receipt request-receipt">
      <strong className="mono">
        {e.method} {e.path || "路径未记录"}
      </strong>
      <dl className="detail-facts">
        <div>
          <dt>网站</dt>
          <dd>
            {e.vhost || facts?.site || "未确认"}
            {e.vhost && <small>日志记录的主机名</small>}
            {facts?.site_basis && (
              <small>{siteBases[facts.site_basis]}{e.vhost && facts.site && facts.site !== e.vhost ? ` · ${facts.site}` : ""}</small>
            )}
            {!!e.port && <small>日志记录的端口　{e.port}</small>}
            {!e.port && !!facts?.site_configured_ports?.length && (
              <small>
                配置监听 {facts.site_configured_ports.join("、")}
                ；此日志未记录实际端口
              </small>
            )}
          </dd>
        </div>
        <div>
          <dt>查询参数</dt>
          <dd>
            {facts?.query_state === "none" ? (
              "无"
            ) : facts?.query_state === "redacted" ? (
              <>
                {params.map((v, i) => (
                  <code key={i}>
                    {i > 0 ? " & " : ""}
                    {v}
                  </code>
                ))}
                {!!facts.omitted && (
                  <span> 另有 {facts.omitted} 个参数已隐藏</span>
                )}
                {!params.length && !facts.omitted && "未保留可展示参数"}
              </>
            ) : (
              "未留存，无法判断原请求是否有参数"
            )}
            {facts?.recovered_from_log && <small>与原始日志指纹核对一致</small>}
          </dd>
        </div>
        <div>
          <dt>响应</dt>
          <dd>
            {e.http_status ? `HTTP ${e.http_status}` : "状态码未记录"}
            {byteCount !== undefined &&
              ` · ${byteCount} 字节${facts?.response_bytes_state === "total" ? "（含响应头）" : ""}`}
          </dd>
        </div>
        {facts?.log_path && (
          <div>
            <dt>日志</dt>
            <dd className="mono">{facts.log_path}</dd>
          </div>
        )}
      </dl>
    </div>
  );
}

export function IncidentFacts({ data }: { data: Detail }) {
  const processes = data.evidence.filter(e => e.kind === "suspicious_process" && e.path);
  if (processes.length) return <section className="evidence-summary" aria-label="涉及的程序">
    <h3>涉及的程序</h3>
    {processes.map(e => {
      const executable = (e.path || "").replace(/ \(deleted\)$/, "");
      const name = executable.split("/").pop() || "未记录程序名";
      const purpose: Record<string,string> = {systemd:"Linux 系统与服务管理程序", "systemd-logind":"Linux 登录会话管理服务",sshd:"SSH 远程登录服务",nginx:"网站和反向代理服务",frps:"FRP 内网穿透服务端",frpc:"FRP 内网穿透客户端"};
      const deleted = / \(deleted\)$/.test(e.path || "");
      return <article className="receipt" key={e.id}>
        <strong>{name} · PID {e.pid ?? "未记录"}</strong>
        <p>{purpose[name] ? `按程序名称：${purpose[name]}。名称不能单独证明文件可信。` : "尚未确认此程序的用途；执行路径和进程身份已保留，可交由 AI 进一步核对来源。"}</p>
        <dl className="detail-facts">
          <div><dt>执行文件</dt><dd className="mono">{executable}</dd></div>
          <div><dt>运行身份</dt><dd>{e.uid === "0" ? "root（管理员权限）" : `UID ${e.uid || "未记录"}`} · 父进程 {e.ppid ?? "未记录"}{e.process?.unit && <small>所属服务 {e.process.unit}</small>}</dd></div>
          <div><dt>为何提醒</dt><dd>{deleted ? "原可执行文件已被删除，进程仍在运行。" : "程序从临时目录运行，需要核对来源。"}</dd></div>
          <div><dt>已经核实</dt><dd>{e.process?.disk_state === "different_file" ? "原路径上有另一份文件，当前进程运行的不是它。尚未证明这次替换来自授权升级。" : e.process?.disk_state === "missing" ? "采集时，磁盘原路径已不存在。" : e.process?.disk_state === "same_file" ? "采集时运行文件与磁盘文件身份相同。" : "历史记录没有保存磁盘文件对比结果，不能断言是系统升级或恶意程序。"}</dd></div>
        </dl>
        <small>采集于 {time(e.process?.observed_at || e.time)}；这是当时状态，不代表该 PID 现在仍属于同一进程。</small>
      </article>;
    })}
    <p>下一步：通过“AI 解析”核对软件包、维护记录和进程来源。系统服务应安排维护重启；不要直接结束 systemd 等关键进程。</p>
  </section>;
  const rows = data.evidence
    .filter((e) => e.sensor === "web_log" && e.method)
    .slice()
    .reverse();
  if (rows.length)
    return (
      <section className="evidence-summary" aria-label="访问请求">
        <h3>访问请求</h3>
        {data.evidence.some(event => event.kind === "web_recon" || event.kind === "web_honeypot") && <p className="muted">以下为保留的请求样本。单条响应不能代表整个观察窗口，也不能证明是否泄露内容。</p>}
        <RequestRow e={rows[0]} />
        {rows.length > 1 && (
          <details>
            <summary>另外 {rows.length - 1} 条保留的请求</summary>
            {rows.slice(1).map((e) => (
              <RequestRow key={e.id} e={e} />
            ))}
          </details>
        )}
      </section>
    );
  if (["web_honeypot", "web_probe", "web_recon"].includes(data.alert.kind)) return <section className="evidence-summary" aria-label="访问证据缺口">
    <h3>缺少逐请求样本</h3>
    <p>现有记录不能还原触发请求的状态码和日志归属。请结合当时的站点访问日志和代理配置核对来源，不能仅凭汇总判断已入侵或已拦下请求。</p>
  </section>;
  if (data.alert.kind === "web_script_write" || data.alert.kind === "ssh_forward") {
    const isForward = data.alert.kind === "ssh_forward";
    const evidence = data.evidence.filter(event => event.kind === data.alert.kind);
    const sample = evidence.at(-1);
    const distinctPaths = new Set(evidence.map(event => event.path).filter(Boolean)).size;
    return <section className="evidence-summary" aria-label="处置前核验">
      <h3>{isForward ? "核对转发会话" : "核对脚本变更"}</h3>
      {sample ? <div className="receipt">
        <strong>{isForward ? "采集时的监听记录" : `${evidence.length} 条变更 · ${distinctPaths} 个已记录路径`}</strong>
        <p>{time(sample.time)} · PID {sample.pid ?? "未知"} · UID {sample.uid ?? "未知"}</p>
        <p className="mono">{isForward ? sample.detail : sample.path}</p>
        <small>这是事件发生时的记录，进程号和文件内容之后可能已经变化。</small>
      </div> : <p>当前缺少原始记录，不能仅据告警确定责任进程。</p>}
      <p>{isForward ? "对照登录记录、工单和转发用途。仅监听本机也需要授权；进程 UID 不能证明登录方式。" : "对照发布记录、预期生成目录和进程链，再核实是否有请求和后续执行证据。脚本变化不等于后门，也不能只凭临时目录判为正常。"}</p>
    </section>;
  }
  if (data.alert.kind !== "service_connect") return null;
  const endpoints = data.correlation?.assets || [];
  return (
    <section className="evidence-summary" aria-label="连接目标">
      <h3>连接目标</h3>
      {endpoints.map((a) => {
        const current = a.current_listener_identity?.application_basis === "local_protocol_handshake" ? a.current_listener_identity : undefined;
        const shown = current || a.listener_identity;
        return (
        <div key={a.id}>
          <strong>
            {listenerName(shown, a.type)} ·{" "}
            {a.protocol.toUpperCase()} / {a.port}
          </strong>
          {current && <small>当前同一监听的核验结果；事件发生时的协议{a.listener_identity?.application === "unverified" ? "未确认" : `记录为 ${a.listener_identity?.application || "未留存"}`}。</small>}
          <ListenerFacts
            identity={shown}
            observed={current ? a.current_listener_observed_at : a.listener_observed_at}
          />
          {a.listener_observed_at && Date.parse(a.listener_observed_at) > Date.parse(data.alert.time) && (
            <small>来自事件之后的资产采集；当时的进程身份未留存。</small>
          )}
        </div>
      )})}
      {!endpoints.length && (
        <p>历史监听身份未留存，可从下方连接记录核对端口。</p>
      )}
      <p>
        {data.evidence.some(e => e.source_port && e.destination) ? "新记录保留来源端口与目标地址，检测会排除同一组合的重复采样。" : "历史采样缺少来源端口，重传可能重复计入。"} 是否完成握手或登录失败，需要认证日志等证据。
      </p>
    </section>
  );
}
