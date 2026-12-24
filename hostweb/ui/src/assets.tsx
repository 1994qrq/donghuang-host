import { tr, labelsForUI } from "./language";
import { recordText } from "./record-text";
import { useEffect, useState } from "react";
import { listenerName, ListenerFacts } from './incident_facts';
import type { ListenerIdentity } from './types';
import {
  ArrowClockwiseIcon,
  MagnifyingGlassIcon,
  ArrowRightIcon,
  StackIcon,
  CpuIcon,
  DatabaseIcon,
  SparkleIcon,
} from "@phosphor-icons/react";
import { useResource } from "./api";
import { AnalyzeButton } from "./chat";
import { RuntimesPage } from "./runtimes";
import { EnvironmentsPage } from "./environments";
import type { Props } from "./incidents";
import {
  Empty,
  ErrorBox,
  Modal,
  PageTitle,
  Pager,
  Panel,
  Pill,
  time,
} from "./components";
import type { Event, Page } from "./types";
type Software = {
  name: string;
  version: string;
  architecture?: string;
  source?: string;
};
type Profile = {
  status: string;
  service_type: string;
  confidence: number;
  summary: string;
  evidence_ids: string[];
  model?: string;
  time?: string;
  inference?: {
    service: string;
    category: string;
    confidence: number;
    evidence_ids: string[];
  };
};
type Asset = {
  id: string;
  protocol: string;
  address: string;
  port?: number;
  bind_scope: string;
  reachability: string;
  namespace: string;
  processes: {
    pid: number;
    uid: string;
    executable: string;
    unit?: string;
    cgroup?: string;
    execution_scope?: { id: string; kind: string; evidence_id?: string };
    host_executable?: boolean;
    maps_state?: string;
    runtime_state?: string;
    dependency_state?: string;
    source_runtime?: { component: string; state: string; version?: string; code_state?: string; reason?: string };
  }[];
  packages: Software[];
  dependencies: {
    name: string;
    version: string;
    ecosystem: string;
    version_kind: string;
    evidence: string;
  }[];
  observed_type: string;
  listener_identity?: ListenerIdentity;
  evidence_ids: string[];
  profile: Profile;
  dependency_conflict?: boolean;
};
type AssetsResponse = Page<Asset> & {
  state: string;
  detail: string;
  collected_at: string;
  warnings: string[];
  listener_sources?: { ss?: string; zeek?: string };
  asset_count: number;
  network_count: number;
  profiled_count: number;
  package_count: number;
  os: Record<string, string>;
  ai: {
    state: string;
    detail: string;
    calls: number;
    errors: number;
    model?: string;
    last_success?: string;
  };
  key_present: boolean;
  process_sweep?: {
    state: string;
    started_at: string;
    ended_at: string;
    enumerated: number;
    inspected: number;
    vanished: number;
    kernel_threads: number;
    zombies: number;
    unreadable: number;
    maps_incomplete: number;
    unknown_scopes: number;
  };
  runtime_use_counts?: Record<string, number>;
};
const executionScopes: Record<string, string> = labelsForUI(() => ({
  host: tr("主机文件系统", "Host filesystem"),
  host_derived: tr("主机派生范围 · 逐文件核验", "Derived from host · Verify each file"),
  foreign: tr("隔离根目录 · 不借用主机包版本", "Isolated root · Host package versions excluded"),
  unknown: tr("执行范围未核验", "Execution scope unverified"),
}));
function sourceVersions(a: Asset): string[] {
  return [...new Set(a.processes.flatMap((p) => p.source_runtime?.state === "verified" && p.source_runtime.version ? [`${p.source_runtime.component.toUpperCase()} ${p.source_runtime.version}`] : []))];
}
const services: Record<string, string> = {
  nginx: "Nginx",
  apache: "Apache",
  php_fpm: "PHP-FPM",
  nodejs: "Node.js",
  python: "Python",
  mysql: "MySQL",
  mariadb: "MariaDB",
  redis: "Redis",
  ssh: "SSH",
  unknown: "unknown",
};
const categories: Record<string, string> = labelsForUI(() => ({
  web_server: tr("Web 服务器", "Web server"),
  web_app: tr("Web 应用", "Web application"),
  database: tr("数据库", "Databases"),
  cache: tr("缓存", "Cache"),
  message_queue: tr("消息队列", "Message queue"),
  remote_access: tr("远程访问", "Remote access"),
  mail: tr("邮件", "Mail"),
  dns: "DNS",
  monitoring: tr("监控", "Monitoring"),
  container: tr("容器", "Container"),
  proxy: tr("代理", "Proxy"),
  file_service: tr("文件服务", "File service"),
  other: tr("其他", "Other"),
}));
const scopes: Record<string, string> = labelsForUI(() => ({
  loopback: tr("仅回环绑定", "Loopback only"),
  all_interfaces: tr("全部网卡绑定", "All interfaces"),
  specific_address: tr("指定地址绑定", "Specific address"),
  local_socket: tr("本地 Unix 套接字", "Local Unix socket"),
}));
const modelStates: Record<string, string> = labelsForUI(() => ({
  ready: tr("画像已更新", "Profile updated"),
  running: tr("正在分析", "Analysing"),
  partial: tr("部分画像待重试", "Some profiles need retry"),
  not_configured: tr("未启用", "Disabled"),
  key_missing: tr("等待密钥", "Waiting for key"),
  awaiting_consent: tr("等待外发确认", "Sharing confirmation pending"),
}));
const ssStatus: Record<string, string> = labelsForUI(() => ({read: tr("已读取", "Loaded "), not_installed: tr("未安装，使用内核进程记录", "Not installed, using kernel process records"), unavailable: tr("本轮未取得，使用内核进程记录", "Unavailable this round, using kernel process records")}));
const zeekStatus: Record<string, string> = labelsForUI(() => ({sampled: tr("已读取近期连接日志", "Recent connection log loaded"), not_present: tr("没有发现连接日志", "No connection log found"), unreadable: tr("连接日志无法读取", "Connection log unreadable"), stale: tr("日志最近 5 分钟未更新", "No log updates in five minutes"), no_complete_rows: tr("暂时没有完整记录", "No complete records yet")}));
export function AssetsPage(props: Props) {
  const currentView = () => { const view = new URLSearchParams(location.hash.split("?")[1] || "").get("view"); return view === "runtimes" || view === "environments" ? view : "listeners"; };
  const [view, setView] = useState(currentView);
  useEffect(() => { const change = () => setView(currentView()); addEventListener("hashchange", change); return () => removeEventListener("hashchange", change); }, []);
  return <><div className="tabs" role="group" aria-label={tr("资产视图", "Asset view")}><button className={view === "listeners" ? "active" : ""} aria-pressed={view === "listeners"} onClick={() => { location.hash = "assets"; }}>{tr("监听资产", "Listening assets")}</button><button className={view === "runtimes" ? "active" : ""} aria-pressed={view === "runtimes"} onClick={() => { location.hash = "assets?view=runtimes"; }}>{tr("运行组件", "Running components")}</button><button className={view === "environments" ? "active" : ""} aria-pressed={view === "environments"} onClick={() => { location.hash = "assets?view=environments"; }}>{tr("应用环境", "App environments")}</button></div>{view === "runtimes" ? <RuntimesPage {...props} /> : view === "environments" ? <EnvironmentsPage {...props} /> : <ListenerAssetsPage {...props} />}</>;
}

function ListenerAssetsPage({ api, revision, refresh, act }: Props) {
  const evaluation = useResource<{
    network_listeners: number;
    local_sockets: number;
    service_groups: number;
    unknown_network_listeners: number;
    inferred_network_listeners: number;
    unknown_service_groups: number;
    inferred_service_groups: number;
    unowned_assets: number;
    basis: string;
  }>(api, "/api/v1/assets/evaluation", revision);
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const [protocol, setProtocol] = useState("");
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState(() => new URLSearchParams(location.hash.split("?")[1] || "").get("id") || "");
  useEffect(() => { const change = () => { const params = new URLSearchParams(location.hash.split("?")[1] || ""); if (params.get("view") !== "runtimes") setSelected(params.get("id") || ""); }; addEventListener("hashchange", change); return () => removeEventListener("hashchange", change); }, []);
  useEffect(() => {
    if (q === query) return;
    const timer = setTimeout(() => {
      setQuery(q);
      setPage(1);
    }, 250);
    return () => clearTimeout(timer);
  }, [q, query]);
  const { data, error, loading } = useResource<AssetsResponse>(
    api,
    `/api/v1/assets?page=${page}&q=${encodeURIComponent(query)}&protocol=${protocol}`,
    revision,
  );
  return (
    <>
      <PageTitle
        title={tr("运行的服务", "Running services")}
        subtitle={tr("这台服务器上正在监听的程序、它们属于谁、装的是哪个版本。", "Listening programs, owners and installed versions on this server.")}
      >
        <button className="btn subtle" onClick={refresh}>
          <ArrowClockwiseIcon />
          {tr("刷新视图", "Refresh view")}
        </button>
      </PageTitle>
      <ErrorBox message={error} />
      {evaluation.data && (
        <div className="identity-coverage">
          <div>
            <strong>{tr("识别覆盖 · 按服务分组", "Identification coverage · By service")}</strong>
            <p>
              {tr("{0} 组服务身份 ·", "{0} service identities · ", evaluation.data.service_groups)}{" "}
              {tr("{0} 个网络监听 ·", "{0} network listeners · ", evaluation.data.network_listeners)}{" "}
              {tr("{0} 个本地套接字", "{0} local sockets", evaluation.data.local_sockets)}
            </p>
          </div>
          <div>
            <strong>
              {evaluation.data.inferred_network_listeners} /{" "}
              {evaluation.data.unknown_network_listeners}
            </strong>
            <small>{tr("未知网络监听获得 AI 推断", "Unidentified listeners with AI inferences")}</small>
          </div>
          <div>
            <strong>
              {evaluation.data.inferred_service_groups} /{" "}
              {evaluation.data.unknown_service_groups}
            </strong>
            <small>{tr("含未知资产的服务组获得推断", "Service groups with inferred assets")}</small>
          </div>
          <details>
            <summary>{tr("统计口径", "How counts work")}</summary>
            <p>
              {recordText(evaluation.data.basis)} · {evaluation.data.unowned_assets}{" "}
              {tr("个资产尚无进程归属。", " assets without a process owner.")}
            </p>
          </details>
        </div>
      )}
      <div className="asset-status">
        <span>
          <Pill
            level={
              data?.state === "ready"
                ? "success"
                : data?.state === "partial"
                  ? "medium"
                  : "info"
            }
          >
            {data?.state === "ready"
              ? tr("采集正常", "Collection healthy")
              : data?.state === "partial"
                ? tr("采集部分受限", "Partially limited")
                : data?.state === "error"
                  ? tr("采集需检查", "Check collection")
                  : tr("等待采集", "Awaiting collection")}
          </Pill>
          <span className="muted">{data?.os?.PRETTY_NAME || tr("Linux 主机", "Linux host")}</span>
        </span>
        <span className="muted">{tr("最近采集 ", "Last collected ")}{time(data?.collected_at)}</span>
      </div>
      {data && <details className="collection-warnings">
        <summary>{tr("服务和应用协议是怎么识别的？", "How are services and protocols identified?")}</summary>
        <p>{tr("监听进程：将内核套接字与进程对应。ss（iproute2）：", "Listeners: kernel sockets are matched to processes. ss (iproute2): ")}{ssStatus[data.listener_sources?.ss || ""] || tr("本次快照未记录", "Missing in this snapshot")}{tr("。", ".")}</p>
        <p>{tr("应用协议：可使用服务配置或已有的 Zeek 流量日志。Zeek：", "Application protocols can come from service configuration or existing Zeek logs. Zeek: ")}{zeekStatus[data.listener_sources?.zeek || ""] || tr("本次快照未记录", "Missing in this snapshot")}{tr("。没有证据时显示“未确认”，不会按端口号猜测。", ". Without evidence the protocol stays unconfirmed. Port numbers alone are insufficient.")}</p>
      </details>}
      <div className="metric-grid">
        {[
          [
            StackIcon,
            tr("监听套接字", "Listening sockets"),
            data?.asset_count ?? "—",
            tr("含 TCP / UDP / Unix", "TCP, UDP and Unix"),
          ],
          [
            CpuIcon,
            tr("网络监听", "Network listeners"),
            data?.network_count ?? "—",
            tr("公网可达性尚未验证", "Internet reachability unverified"),
          ],
          [
            DatabaseIcon,
            tr("已安装系统包", "Installed packages"),
            data?.package_count ?? "—",
            tr("系统包实际版本", "Actual system package versions"),
          ],
          [
            SparkleIcon,
            tr("AI 画像", "AI profiles"),
            data?.profiled_count ?? "—",
            modelStates[data?.ai?.state || "not_configured"] || tr("等待分析", "Awaiting analysis"),
          ],
        ].map(([Icon, label, value, note], i) => {
          const I = Icon as typeof StackIcon;
          return (
            <div className="metric" key={i}>
              <div>
                <span>{label as string}</span>
                <I size={21} />
              </div>
              <strong>{value as string | number}</strong>
              <small>{note as string}</small>
            </div>
          );
        })}
      </div>
      {data?.process_sweep && (
        <details className={data.process_sweep.state === "complete" ? "evidence-summary" : "collection-warnings"}>
          <summary>
            {tr("全进程运行证据 · 已检查 ", "Process evidence · Inspected ")}{data.process_sweep.inspected}{tr(" 个用户态进程 · ", " user-space processes · ")}{data.process_sweep.state === "complete" ? tr("两轮观测完整", "Two complete passes") : tr("覆盖待补充", "Coverage incomplete")}
          </summary>
          <p>{tr("观测窗口：", "Observation window: ")}{time(data.process_sweep.started_at)}{tr(" 至 ", " to ")}{time(data.process_sweep.ended_at)}{tr("。检查包含不监听端口的后台进程；两次观测之间启动又退出的短命进程不在这项完整性声明内。", ". Includes non-listening background processes. Processes that start and stop between passes may be missed.")}</p>
          <p>{tr("记录 ", "Recorded ")}{tr("{0} 个进程条目；内核线程 ", "{0} process entries. Kernel threads: ", data.process_sweep.enumerated)}{data.process_sweep.kernel_threads}{tr("，已结束 ", ", exited ")}{data.process_sweep.vanished + data.process_sweep.zombies}{tr("，读取受限 ", ", access limited ")}{data.process_sweep.unreadable}{tr("，映射不完整 ", ", partial mappings ")}{data.process_sweep.maps_incomplete}{tr("，范围未知 ", ", unknown scope ")}{data.process_sweep.unknown_scopes}{tr("。", ".")}</p>
          <p>{tr("旧映射归属记录 ", "Stale mapping ownership records: ")}{data.runtime_use_counts?.stale || 0}{tr(" 条；归属未确定的旧映射 ", ". Unattributed old mappings: ")}{data.runtime_use_counts?.unattributed_stale || 0}{tr(" 条。仍有旧代码或范围不明时，软件包升级不会直接显示为已确认修复。", ". Package upgrades cannot confirm remediation while old code or unknown scope remains.")}</p>
        </details>
      )}
      <div className="ai-status-bar">
        <SparkleIcon size={20} />
        <div>
          <strong>
            {modelStates[data?.ai?.state || "not_configured"] || tr("等待分析", "Awaiting analysis")}
          </strong>
          <p>{recordText(data?.ai?.detail) || tr("资产证据采集后按配置启动 AI 画像。", "AI profiling follows asset collection when configured.")}</p>
        </div>
        <span className="mono">{tr("{0} 次调用", "{0} calls", data?.ai?.calls || 0)}</span>
        <a href="#settings" className="link-btn">
          {tr("模型设置", "Model settings")}
          <ArrowRightIcon />
        </a>
      </div>
      {!!data?.warnings.length && (
        <details className="collection-warnings">
          <summary>{tr("{0} 项采集提示", "{0} collection notes", data.warnings.length)}</summary>
          <ul>
            {data.warnings.map((w) => (
              <li key={w}>{recordText(w)}</li>
            ))}
          </ul>
        </details>
      )}
      <Panel>
        <div className="toolbar">
          <div className="search">
            <MagnifyingGlassIcon />
            <input
              aria-label={tr("搜索资产、进程或版本", "Search assets, processes or versions")}
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder={tr("搜索资产、进程或版本", "Search assets, processes or versions")}
            />
          </div>
          <select
            aria-label={tr("监听协议", "Protocol")}
            value={protocol}
            onChange={(e) => {
              setProtocol(e.target.value);
              setPage(1);
            }}
          >
            <option value="">{tr("全部协议", "All protocols")}</option>
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
            <option value="unix">{tr("Unix 套接字", "Unix sockets")}</option>
          </select>
        </div>
        <div className="table-wrap" aria-busy={loading}>
          <table>
            <thead>
              <tr>
                <th>{tr("服务 / 监听", "Service / listener")}</th>
                <th>{tr("绑定范围", "Binding")}</th>
                <th>{tr("所属进程 / 单元", "Process / unit")}</th>
                <th>{tr("软件版本证据", "Version evidence")}</th>
                <th>{tr("AI 画像", "AI profiles")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data?.items.map((a) => (
                <tr key={a.id}>
                  <td>
                    <strong>
                      {listenerName(a.listener_identity, services[a.observed_type] || a.observed_type)}
                    </strong>
                    <small className="mono asset-address">
                      {a.protocol.toUpperCase()} ·{" "}
                      {a.protocol === "unix"
                        ? a.address
                        : `${a.address.includes(":") ? "[" + a.address + "]" : a.address}:${a.port}`}
                    </small>
                  </td>
                  <td>
                    <Pill
                      level={
                        a.bind_scope === "all_interfaces" ? "medium" : "info"
                      }
                    >
                      {scopes[a.bind_scope]}
                    </Pill>
                    <small>
                      {a.protocol === "unix"
                        ? tr("本地访问", "Local access")
                        : a.bind_scope === "loopback"
                          ? tr("回环绑定，不判断转发可达性", "Loopback. Forwarding not assessed.")
                          : tr("外部可达性未验证", "External reachability unverified")}
                    </small>
                  </td>
                  <td>
                    <strong>
                      {a.processes.find((p) => p.unit)?.unit ||
                        tr("无 systemd 服务归属", "No systemd owner")}
                    </strong>
                    <small className="mono">
                      PID{" "}
                      {a.processes
                        .map((p) => p.pid)
                        .slice(0, 4)
                        .join(" / ") || tr("未知", "Unknown")}
                    </small>
                  </td>
                  <td>
                    {a.packages.slice(0, 2).map((p) => (
                      <div key={p.name}>
                        <strong>{p.name}</strong>
                        <small className="mono">{p.version}</small>
                      </div>
                    ))}
                    {!a.packages.length && (
                      <>
                        {sourceVersions(a).slice(0, 2).map((v) => <div key={v}><strong>{v}</strong><small>{tr("独立运行时版本证据", "Independent runtime version evidence")}</small></div>)}
                        {!sourceVersions(a).length && <span className="muted">{tr("无已核验的软件包 / 运行时版本", "No verified package or runtime version")}</span>}
                      </>
                    )}
                  </td>
                  <td>
                    <Pill
                      level={a.profile.status === "ready" ? "success" : "info"}
                    >
                      {a.profile.status === "ready"
                        ? `${services[a.profile.service_type] || a.profile.service_type}`
                        : tr("等待画像", "Waiting for profile")}
                    </Pill>
                    {a.profile.status === "ready" && !a.profile.inference && (
                      <small>
                        {tr("置信度 ", "Confidence ")}{(a.profile.confidence * 100).toFixed(0)}%
                      </small>
                    )}
                    {a.profile.inference && (
                      <small className="inference">
                        {tr("AI 推断：", "AI inference: ")}{a.profile.inference.service} ·{" "}
                        {(a.profile.inference.confidence * 100).toFixed(0)}%
                      </small>
                    )}
                  </td>
                  <td>
                    <button
                      className="btn subtle"
                      onClick={() => setSelected(a.id)}
                    >
                      {tr("证据", "Evidence")}
                      <ArrowRightIcon size={15} />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!data?.items.length && !loading && (
          <Empty
            title={tr("暂无匹配资产", "No matching assets")}
            detail={
              data?.detail ||
              tr("采集器正在读取本机监听表与进程归属，通常每分钟更新一次。", "Reading listeners and process ownership, usually updated every minute.")
            }
          />
        )}
        <Pager page={page} total={data?.total || 0} onPage={setPage} />
      </Panel>
      <Modal
        open={!!selected}
        onOpenChange={(open) => {
          if (!open) setSelected("");
        }}
        title={tr("资产证据", "Asset evidence")}
        description={tr("采集事实与 AI 解释分别展示，结论可追溯到证据引用。", "Collection facts and AI interpretation are separate. Follow references to verify each conclusion.")}
        drawer
      >
        {selected && (
          <AssetDetail
            key={selected}
            id={selected}
            api={api}
            revision={revision}
            stop={(asset_id) => {
              setSelected("");
              act({ kind: "stop_service", asset_id });
            }}
          />
        )}
      </Modal>
    </>
  );
}
export function AssetDetail({
  id,
  api,
  revision,
  stop,
}: {
  id: string;
  api: Props["api"];
  revision: number;
  stop?: (assetID: string) => void;
}) {
  const { data, error } = useResource<{
    asset: Asset;
    same_port_samples: Event[];
    collected_at: string;
    state: string;
    stop_preview_available?: boolean;
  }>(api, `/api/v1/assets/${encodeURIComponent(id)}`, revision);
  if (!data) return <ErrorBox message={error || tr("读取资产证据…", "Reading asset evidence…")} />;
  const a = data.asset;
  return (
    <div className="drawer-body">
      <ErrorBox message={error} />
      <div className="detail-title">
        <Pill level="info">{a.protocol.toUpperCase()}</Pill>
        <h2>{listenerName(a.listener_identity,services[a.observed_type] || a.observed_type)}</h2>
        <ListenerFacts identity={a.listener_identity} observed={data.collected_at} />
        <div className="detail-actions">
          <AnalyzeButton api={api} subject={{ kind: "asset", id: a.id }} />
          {stop && (a.port || 0) > 0 && data.stop_preview_available && (
            <button className="btn subtle" onClick={() => stop(a.id)}>
              {tr("停止这个服务…", "Stop this service…")}
            </button>
          )}
        </div>
        <p className="mono">
          {a.protocol !== "unix" && a.address.includes(":")
            ? "[" + a.address + "]"
            : a.address}
          {a.port ? `:${a.port}` : ""}
        </p>
      </div>
      <dl className="detail-facts">
        <div>
          <dt>{tr("绑定范围", "Binding")}</dt>
          <dd>{scopes[a.bind_scope]}</dd>
        </div>
        <div>
          <dt>{tr("可达性", "Reachability")}</dt>
          <dd>
            {a.reachability === "local_only"
              ? tr("仅本地 Unix 套接字", "Local Unix sockets only")
              : tr("未做外部可达性测试；全网卡监听不等同公网暴露", "Not externally tested. Listening on all interfaces does not prove public exposure.")}
          </dd>
        </div>
        <div>
          <dt>{tr("命名空间", "Namespace")}</dt>
          <dd>{a.namespace === "host" ? tr("主机网络命名空间", "Host network namespace") : tr("独立网络范围", "Separate network scope")}{tr("；文件系统范围按进程单独核验", ". Filesystem scope checked per process")}</dd>
        </div>
        <div>
          <dt>{tr("采集时间", "Collected")}</dt>
          <dd>{time(data.collected_at)}</dd>
        </div>
      </dl>
      <div className="evidence-summary">
        <h3>
          {tr("AI 画像 ·", "AI profile ·")}{" "}
          {a.profile.status === "ready" ? tr("已校验证据引用", "Evidence references verified") : tr("尚未生成", "Not generated yet")}
        </h3>
        <p>
          {recordText(a.profile.summary) ||
            tr("配置模型并允许脱敏证据外发后，系统自动生成解释。", "Configure a model and allow redacted evidence sharing to generate an explanation.")}
        </p>
        {a.profile.status === "ready" && (
          <small>
            {a.profile.model}{tr(" · 置信度 ", " · Confidence ")}{(a.profile.confidence * 100).toFixed(0)}
            % · {time(a.profile.time)}
          </small>
        )}
      </div>
      {a.profile.inference && (
        <div className="evidence-summary inference-box">
          <h3>
            {tr("AI 推断 · ", "AI inference · ")}{a.profile.inference.service}{tr("（", " (")}
            {categories[a.profile.inference.category] ||
              a.profile.inference.category}
            {tr("）", ")")}
          </h3>
          <p>
            {tr("依据进程的 systemd 单元、命令参数名、脚本文件名或应用清单推断，置信度", "Inferred from the systemd unit, argument names, script name or application manifest. Confidence ")}{" "}
            {(a.profile.inference.confidence * 100).toFixed(0)}{tr("%。 这是模型推断，不是采集事实，不参与漏洞版本匹配或自动处置。", "%. Model inference only. Excluded from version matching and automatic actions.")}
          </p>
          <small className="mono">
            {tr("引用证据 ", "Evidence references ")}{a.profile.inference.evidence_ids.join(tr("、", ", "))}
          </small>
        </div>
      )}
      <h3 className="section-title">{tr("进程归属", "Process ownership")}</h3>
      {a.processes.map((p) => (
        <div className="receipt" key={p.pid}>
          <strong>{p.unit || tr("非 systemd 服务单元", "Outside systemd service units")}</strong>
          <p className="mono">
            PID {p.pid} · UID {p.uid}
          </p>
          <p className="mono wrap-anywhere">{p.executable}</p>
          <p>{executionScopes[p.execution_scope?.kind || "unknown"] || tr("执行范围未核验", "Execution scope unverified")}</p>
          <small>{tr("映射：", "Mappings: ")}{p.maps_state === "complete" ? tr("已读取", "Loaded ") : tr("未完整读取", "Partially read")}{tr(" · 运行文件：", " · Running file: ")}{p.runtime_state === "current" ? tr("身份已核对", "Identity verified") : p.runtime_state === "stale" ? tr("仍持有旧文件", "Old file still open") : tr("待核验", "Pending verification ")}{p.execution_scope?.kind === "host_derived" && !p.host_executable ? tr(" · 可执行文件不等于主机同路径文件", " · Executable differs from the same host path") : ""}</small>
          {p.source_runtime && <p>{p.source_runtime.component.toUpperCase()} · {p.source_runtime.state === "verified" ? p.source_runtime.version : tr("版本待核验", "Version unverified")} · {p.source_runtime.code_state === "stale" ? tr("运行代码仍有旧映射", "Stale code still mapped") : p.source_runtime.state === "verified" ? tr("二进制与安装元数据一致；本地安全补丁未核验", "Binary matches installation metadata. Local patches unverified.") : p.source_runtime.reason || tr("尚无完整版本证据", "Incomplete version evidence")}</p>}
          <small className="mono wrap-anywhere">{p.cgroup}</small>
        </div>
      ))}
      <h3 className="section-title">{tr("软件包 / 应用依赖", "Packages / dependencies")}</h3>
      {a.dependency_conflict && <div className="evidence-summary"><Pill level="medium">{tr("依赖证据待核验", "Dependency evidence unverified")}</Pill><p>{tr("该监听的进程依赖证据不完整或不一致。列表保留已发现的各版本，不能用其中一个健康进程替其他进程确认修复。", "Dependency evidence is inconsistent or incomplete. All discovered versions are shown. A healthy process cannot establish that other processes are patched.")}</p></div>}
      {a.packages.map((p) => (
        <div className="software-row" key={p.name}>
          <strong>{p.name}</strong>
          <span className="mono">{p.version}</span>
          <small>{tr("系统包已安装版本", "Installed system package version")}</small>
        </div>
      ))}
      {a.dependencies.map((d) => (
        <div className="software-row" key={d.ecosystem + d.name + d.version + d.evidence}>
          <strong>
            {d.ecosystem} · {d.name}
          </strong>
          <span className="mono">{d.version}</span>
          <small>
            {d.version_kind === "installed"
              ? tr("已读取实际安装元数据", "Installation metadata read")
              : d.version_kind === "declared_pin"
                ? tr("声明固定版本，未证明实际安装", "Pinned version declared, installation unverified")
                : tr("声明版本范围，未证明实际安装", "Version range declared, installation unverified")}
          </small>
        </div>
      ))}
      {!a.packages.length && !a.dependencies.length && (
        <p className="muted">{tr("未取得软件包或依赖声明证据，保留 unknown。", "No package or dependency evidence. Status remains unknown.")}</p>
      )}
      <h3 className="section-title">{tr("相同协议 / 端口的近期采样", "Recent samples for this protocol and port")}</h3>
      <p className="help">
        {tr("这里只关联相同协议与目标端口；当前采样没有目的地址，不能确认命中该监听绑定。", "Only protocol and destination port match. Without the destination address, the exact listener is unconfirmed.")}
      </p>
      {data.same_port_samples.slice(0, 10).map((e) => (
        <div className="receipt" key={e.id}>
          <strong className="mono">{e.source}</strong>
          <small>
            {time(e.time)} · {recordText(e.summary)}
          </small>
        </div>
      ))}
      {!data.same_port_samples.length && (
        <p className="muted spaced">{tr("保留记录中没有同端口样本", "No retained samples for this port")}</p>
      )}
      <details className="raw-evidence">
        <summary>{tr("原始资产证据与引用", "Raw evidence and references")}</summary>
        <pre>{JSON.stringify(data, null, 2)}</pre>
      </details>
    </div>
  );
}
