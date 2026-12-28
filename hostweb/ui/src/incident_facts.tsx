import { tr, labelsForUI } from "./language";
import type { ActionRequest, Detail, Event, ListenerIdentity } from "./types";
import { time } from "./components";
import { ChangedPlaces } from "./changed-places";

export function listenerName(identity?: ListenerIdentity, fallback?: string) {
  if (identity?.application && identity.application !== "unverified" && identity.application_basis === "local_protocol_handshake") {
    const app = ({RDP:tr("Windows 远程桌面（RDP / mstsc）", "Windows Remote Desktop (RDP / mstsc)"),SSH:tr("SSH 远程登录", "SSH login"),VNC:tr("VNC 远程桌面", "VNC desktop"),MySQL:tr("MySQL 数据库", "MySQL")} as Record<string,string>)[identity.application] || identity.application;
    return `${app}${identity.program === "frps" || identity.program === "frpc" ? tr(" · 经 FRP 转发", " · Forwarded by FRP") : ""}`;
  }
  return (
    identity?.service ||
    (fallback && fallback !== "unknown" ? fallback : identity?.program) ||
    tr("服务归属待确认", "Service identity unconfirmed")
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
    ss_proc_socket_exe: tr("ss 与内核进程文件描述符相符", "ss matches kernel process descriptors"),
    proc_socket_exe: tr("内核监听套接字对应的可执行文件", "Executable linked to kernel listener"),
    multiple_owners: tr("套接字有多个不同的进程", "Multiple processes share the socket"),
    owner_unavailable: tr("未取得监听进程", "Listener process unknown"),
  };
  return (
    <>
      <small className="listener-basis">
        {tr("识别依据 ", "Identification basis ")}{identity.program && <code>{identity.program}</code>}
        <span>{basis[identity.basis] || tr("未记录", "Not recorded")}
        {observed && <>{tr(" · 采集于 ", " · Collected ")}{time(observed)}</>}</span>
      </small>
      <p>
        {tr("应用协议　", "Application protocol ")}
        {identity.application && identity.application !== "unverified"
          ? `${identity.application}${tr("（", " (")}${identity.application_basis === "frps_config" ? tr("服务配置声明", "Service configuration") : identity.application_basis === "local_protocol_handshake" ? tr("本机协议握手已验证，未尝试登录", "Local handshake verified without login") : tr("Zeek 在该监听上观测到的近期流量，未归因于本次访客", "Recent Zeek traffic on this listener, not attributed to this visitor")}${tr("）", ")")}`
          : tr("未确认", "Unconfirmed")}
        {identity.program === "frps" &&
          identity.application === "unverified" &&
          (identity.application_basis === "not_a_declared_endpoint"
            ? tr("。运行进程指定的配置没有将此端口列作控制或 Web 入口；转发的业务协议未观测。", ". Running configuration does not list this as a control or web port. Forwarded protocol unknown.")
            : tr("。该进程也能为其他应用转发 TCP 连接。", ". This process can forward TCP connections for other applications."))}
      </p>
      {identity.application_observed_at && <small>{tr("协议核验于 ", "Protocol checked ")}{time(identity.application_observed_at)}{identity.probe_state !== "verified" ? tr(" · 未取得可识别响应，将按冷却周期重试", " · No identifiable response. Retry after cooldown") : tr("；不能据此断言来访者已登录。", ". This does not prove login.")}</small>}
    </>
  );
}

const siteBases: Record<string, string> = labelsForUI(() => ({
  site_log: tr("本站访问日志配置", "Site access log configuration"),
  current_site_log: tr("按当前站点日志配置匹配", "Matched current site log settings"),
  log_filename: tr("从日志文件名推断", "Inferred from filename"),
  shared_log: tr("多个站点共用这份日志", "Multiple sites share this log"),
}));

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
        {e.method} {e.path || tr("路径未记录", "Path not recorded")}
      </strong>
      <dl className="detail-facts">
        <div>
          <dt>{tr("网站", "Website")}</dt>
          <dd>
            {e.vhost || facts?.site || tr("未确认", "Unconfirmed")}
            {e.vhost && <small>{tr("日志记录的主机名", "Logged hostname")}</small>}
            {facts?.site_basis && (
              <small>{siteBases[facts.site_basis]}{e.vhost && facts.site && facts.site !== e.vhost ? ` · ${facts.site}` : ""}</small>
            )}
            {!!e.port && <small>{tr("日志记录的端口", "Logged port ")}{e.port}</small>}
            {!e.port && !!facts?.site_configured_ports?.length && (
              <small>
                {tr("配置监听 ", "Configured listener ")}{facts.site_configured_ports.join(tr("、", ", "))}
                {tr("；此日志未记录实际端口", ". Actual port missing from log")}
              </small>
            )}
          </dd>
        </div>
        <div>
          <dt>{tr("查询参数", "Query parameters")}</dt>
          <dd>
            {facts?.query_state === "none" ? (
              tr("无", "None")
            ) : facts?.query_state === "redacted" ? (
              <>
                {params.map((v, i) => (
                  <code key={i}>
                    {i > 0 ? " & " : ""}
                    {v}
                  </code>
                ))}
                {!!facts.omitted && (
                  <span>{tr(" 另有 ", " Plus ")}{tr("{0} 个参数已隐藏", "{0} parameters hidden", facts.omitted)}</span>
                )}
                {!params.length && !facts.omitted && tr("未保留可展示参数", "No displayable parameters retained")}
              </>
            ) : (
              tr("未留存，无法判断原请求是否有参数", "Original query presence unknown")
            )}
            {facts?.recovered_from_log && <small>{tr("与原始日志指纹核对一致", "Matches original log fingerprint")}</small>}
          </dd>
        </div>
        <div>
          <dt>{tr("响应", "Response")}</dt>
          <dd>
            {e.http_status ? `HTTP ${e.http_status}` : tr("状态码未记录", "Status code missing")}
            {byteCount !== undefined &&
              tr(" · {0} 字节{1}", " · {0} bytes{1}", byteCount, facts?.response_bytes_state === "total" ? tr("（含响应头）", " (including headers)") : "")}
          </dd>
        </div>
        {facts?.log_path && (
          <div>
            <dt>{tr("日志", "Log")}</dt>
            <dd className="mono">{facts.log_path}</dd>
          </div>
        )}
      </dl>
    </div>
  );
}

// Who the site logged when its shell started. The same moment is not proof, so
// this says so and leaves the block to the owner.
export function ShellVisitors({ data, act }: { data: Detail; act: (r: Partial<ActionRequest>) => void }) {
  const v = data.visitors;
  if (!v) return null;
  const rows = v.nearest || [];
  const hidden = (v.sources || 0) - rows.length;
  return (
    <section className="evidence-summary" aria-label={tr("当时谁在访问网站", "Who was visiting the site")}>
      <h3>{tr("当时谁在访问网站", "Who was visiting the site")}</h3>
      {v.state === "unread" ? (
        <p>{tr("还没有读到那个时间的网站日志。刚发生的事请等半分钟；一直没有，就是这个网站的访问日志没有接入，或者是旧版本留下的记录。", "The site logs of that moment have not been read. If this just happened, wait half a minute. Otherwise the site's access log is not connected, or an older version left this record.")}</p>
      ) : !rows.length ? (
        <p>{tr("网站日志里那一刻没有访问。可能是网站自己的定时任务，也可能是请求还没有结束，日志里还没有它。", "The site logged no visits at that moment. It may be one of the site's own scheduled jobs, or a request that has not ended and is not in the log yet.")}</p>
      ) : (
        <>
          <p>{tr("同一时刻在访问，不等于就是它触发的。不认识、请求又可疑的地址可以封禁。", "Visiting at the same moment does not mean it was the cause. You can block an address you do not recognise if its request looks suspicious.")}</p>
          {rows.map((r) => (
            <div className="receipt" key={r.source}>
              <strong className="mono">{r.source}</strong>
              <p className="mono">{r.method} {r.path}{r.status ? ` · ${r.status}` : ""}</p>
              <small>
                {time(r.time)}
                {r.site ? ` · ${r.site}` : ""}
                {r.requests > 1 ? tr(" · 那几秒内共 {0} 次请求", " · {0} requests within those seconds", r.requests) : ""}
              </small>
              {r.local ? (
                <p className="muted">{tr("这是服务器自己发出的请求。", "This server sent the request itself.")}</p>
              ) : r.protected ? (
                <p className="muted">{tr("在你的白名单里，不能封禁。", "On your allowlist, so it cannot be blocked.")}</p>
              ) : (
                <div className="action-buttons">
                  <button className="btn subtle" type="button" onClick={() => act({ kind: "block", source: r.source, alert_id: data.alert.id })}>
                    {tr("封禁这个地址…", "Block this address…")}
                  </button>
                </div>
              )}
            </div>
          ))}
          {hidden > 0 && <p className="muted">{tr("当时还有另外 {0} 个地址在访问，这里只列时间最接近的。", "{0} more addresses were visiting. Only the closest in time are listed.", hidden)}</p>}
          {v.partial && <p className="muted">{tr("那段时间访问太多，没有全部读完，可能有遗漏。", "There were too many visits to read them all. Some may be missing.")}</p>}
        </>
      )}
    </section>
  );
}

export function IncidentFacts({ data }: { data: Detail }) {
  const processes = data.evidence.filter(e => e.kind === "suspicious_process" && e.path);
  if (processes.length) return <section className="evidence-summary" aria-label={tr("涉及的程序", "Program involved")}>
    <h3>{tr("涉及的程序", "Program involved")}</h3>
    {processes.map(e => {
      const executable = (e.path || "").replace(/ \(deleted\)$/, "");
      const name = executable.split("/").pop() || tr("未记录程序名", "Program name missing");
      const purpose: Record<string,string> = {systemd:tr("Linux 系统与服务管理程序", "Linux system and service manager"), "systemd-logind":tr("Linux 登录会话管理服务", "Linux login session manager"),sshd:tr("SSH 远程登录服务", "SSH service"),nginx:tr("网站和反向代理服务", "Web and reverse proxy service"),frps:tr("FRP 内网穿透服务端", "FRP server"),frpc:tr("FRP 内网穿透客户端", "FRP client")};
      const deleted = / \(deleted\)$/.test(e.path || "");
      return <article className="receipt" key={e.id}>
        <strong>{name} · PID {e.pid ?? tr("未记录", "Not recorded")}</strong>
        <p>{purpose[name] ? tr("按程序名称：{0}。名称不能单独证明文件可信。", "Based on program name: {0}. A name alone cannot establish trust.", purpose[name]) : tr("尚未确认此程序的用途；执行路径和进程身份已保留，可交由 AI 进一步核对来源。", "Purpose unknown. Executable and process identity retained for investigation.")}</p>
        <dl className="detail-facts">
          <div><dt>{tr("执行文件", "Executable")}</dt><dd className="mono">{executable}</dd></div>
          <div><dt>{tr("运行身份", "Running as")}</dt><dd>{e.uid === "0" ? tr("root（管理员权限）", "root (administrator)") : `UID ${e.uid || tr("未记录", "Not recorded")}`}{tr(" · 父进程 ", " · Parent ")}{e.ppid ?? tr("未记录", "Not recorded ")}{e.process?.unit && <small>{tr("所属服务 ", "Service unit ")}{e.process.unit}</small>}</dd></div>
          <div><dt>{tr("为何提醒", "Reason for alert")}</dt><dd>{deleted ? tr("原可执行文件已被删除，进程仍在运行。", "Executable deleted while process remains active.") : tr("程序从临时目录运行，需要核对来源。", "Program running from temporary storage. Check its origin.")}</dd></div>
          <div><dt>{tr("已经核实", "Verified facts")}</dt><dd>{e.process?.disk_state === "different_file" ? tr("原路径上有另一份文件，当前进程运行的不是它。尚未证明这次替换来自授权升级。", "Another file now occupies this path. An authorised upgrade has not been confirmed.") : e.process?.disk_state === "missing" ? tr("采集时，磁盘原路径已不存在。", "Original path missing at collection.") : e.process?.disk_state === "same_file" ? tr("采集时运行文件与磁盘文件身份相同。", "Running and on-disk file identities matched during collection.") : tr("历史记录没有保存磁盘文件对比结果，不能断言是系统升级或恶意程序。", "No historical file comparison. Cause unknown.")}</dd></div>
        </dl>
        <small>{tr("采集于 ", "Collected ")}{time(e.process?.observed_at || e.time)}{tr("；这是当时状态，不代表该 PID 现在仍属于同一进程。", ". Historical state only. This PID may have been reused.")}</small>
      </article>;
    })}
    <p>{tr("下一步：通过“AI 解析”核对软件包、维护记录和进程来源。系统服务应安排维护重启；不要直接结束 systemd 等关键进程。", "Check package, maintenance history and origin with AI analysis. Schedule service restarts. Never terminate critical processes like systemd directly.")}</p>
  </section>;
  const rows = data.evidence
    .filter((e) => e.sensor === "web_log" && e.method)
    .slice()
    .reverse();
  if (rows.length)
    return (
      <section className="evidence-summary" aria-label={tr("访问请求", "Requests")}>
        <h3>{tr("访问请求", "Requests")}</h3>
        {data.evidence.some(event => event.kind === "web_recon" || event.kind === "web_honeypot") && <p className="muted">{tr("以下为保留的请求样本。单条响应不能代表整个观察窗口，也不能证明是否泄露内容。", "Retained samples only. A single response cannot establish exposure or represent an entire window.")}</p>}
        <RequestRow e={rows[0]} />
        {rows.length > 1 && (
          <details>
            <summary>{tr("另外 ", "Another ")}{tr("{0} 条保留的请求", "{0} retained requests", rows.length - 1)}</summary>
            {rows.slice(1).map((e) => (
              <RequestRow key={e.id} e={e} />
            ))}
          </details>
        )}
      </section>
    );
  if (["web_honeypot", "web_probe", "web_recon"].includes(data.alert.kind)) return <section className="evidence-summary" aria-label={tr("访问证据缺口", "Request evidence gaps")}>
    <h3>{tr("缺少逐请求样本", "Per-request samples missing")}</h3>
    <p>{tr("现有记录不能还原触发请求的状态码和日志归属。请结合当时的站点访问日志和代理配置核对来源，不能仅凭汇总判断已入侵或已拦下请求。", "Cannot recover status or log origin. Verify access logs and proxy settings. Aggregates alone cannot establish compromise or blocking.")}</p>
  </section>;
  if (["web_script_write", "web_script_rewrite", "ssh_forward"].includes(data.alert.kind)) {
    const counted = data.alert.kind === "web_script_rewrite";
    const isForward = data.alert.kind === "ssh_forward";
    const evidence = data.evidence.filter(event => event.kind === data.alert.kind);
    const sample = evidence.at(-1);
    const distinctPaths = new Set(evidence.map(event => event.path).filter(Boolean)).size;
    return <section className="evidence-summary" aria-label={tr("处置前核验", "Before taking action")}>
      <h3>{isForward ? tr("核对转发会话", "Verify forwarding session") : tr("核对脚本变更", "Review script changes")}</h3>
      {sample ? <div className="receipt">
        <strong>{isForward ? tr("采集时的监听记录", "Listener at collection") : counted ? tr("共 {0} 次写入，留存 {1} 条样本", "{0} writes, {1} samples kept", data.alert.count || evidence.length, evidence.length) : tr("留存 {0} 条变更记录 · {1} 个路径", "{0} change records kept · {1} paths", evidence.length, distinctPaths)}</strong>
        <p>{time(sample.time)} · PID {sample.pid ?? tr("未知", "Unknown")} · UID {sample.uid ?? tr("未知", "Unknown")}</p>
        <p className="mono">{isForward ? sample.detail : sample.path}</p>
        <small>{tr("这是事件发生时的记录，进程号和文件内容之后可能已经变化。", "At event time. Process IDs and file contents may have changed.")}</small>
        {counted && <small>{tr("没有检查这些文件的内容。", "The contents of these files were not checked.")}</small>}
      </div> : <p>{tr("当前缺少原始记录，不能仅据告警确定责任进程。", "Missing raw records. Responsible process unknown.")}</p>}
      <ChangedPlaces alert={data.alert} />
      <p>{isForward ? tr("对照登录记录、工单和转发用途。仅监听本机也需要授权；进程 UID 不能证明登录方式。", "Check logins, work orders and forwarding purpose. Local-only listeners still require authorisation. UID cannot prove login method.") : tr("对照发布记录、预期生成目录和进程链，再核实是否有请求和后续执行证据。脚本变化不等于后门，也不能只凭临时目录判为正常。", "Check release history, expected directories, process chain and subsequent requests or executions. Neither a change nor a temporary location establishes intent.")}</p>
    </section>;
  }
  if (data.alert.kind !== "service_connect") return null;
  const endpoints = data.correlation?.assets || [];
  return (
    <section className="evidence-summary" aria-label={tr("连接目标", "Destination")}>
      <h3>{tr("连接目标", "Destination")}</h3>
      {endpoints.map((a) => {
        const current = a.current_listener_identity?.application_basis === "local_protocol_handshake" ? a.current_listener_identity : undefined;
        const shown = current || a.listener_identity;
        return (
        <div key={a.id}>
          <strong>
            {listenerName(shown, a.type)} ·{" "}
            {a.protocol.toUpperCase()} / {a.port}
          </strong>
          {current && <small>{tr("当前同一监听的核验结果；事件发生时的协议", "Current check for this listener. Protocol at event time: ")}{a.listener_identity?.application === "unverified" ? tr("未确认", "Unconfirmed") : tr("记录为 {0}", "recorded as {0}", a.listener_identity?.application || tr("未留存", "Not retained"))}{tr("。", ".")}</small>}
          <ListenerFacts
            identity={shown}
            observed={current ? a.current_listener_observed_at : a.listener_observed_at}
          />
          {a.listener_observed_at && Date.parse(a.listener_observed_at) > Date.parse(data.alert.time) && (
            <small>{tr("来自事件之后的资产采集；当时的进程身份未留存。", "From later inventory. Original process identity unavailable.")}</small>
          )}
        </div>
      )})}
      {!endpoints.length && (
        <p>{tr("历史监听身份未留存，可从下方连接记录核对端口。", "Original listener unknown. Check connection records below.")}</p>
      )}
      <p>
        {data.evidence.some(e => e.source_port && e.destination) ? tr("新记录保留来源端口与目标地址，检测会排除同一组合的重复采样。", "New records include source port and destination address. Repeated tuples are deduplicated.") : tr("历史采样缺少来源端口，重传可能重复计入。", "Older samples lack source ports. Retransmissions may be counted again.")}{tr(" 是否完成握手或登录失败，需要认证日志等证据。", " Confirm handshake or failed login using authentication or other evidence.")}
      </p>
    </section>
  );
}
