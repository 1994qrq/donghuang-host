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
const executionScopes: Record<string, string> = {
  host: "主机文件系统",
  host_derived: "主机派生范围 · 逐文件核验",
  foreign: "隔离根目录 · 不借用主机包版本",
  unknown: "执行范围未核验",
};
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
const categories: Record<string, string> = {
  web_server: "Web 服务器",
  web_app: "Web 应用",
  database: "数据库",
  cache: "缓存",
  message_queue: "消息队列",
  remote_access: "远程访问",
  mail: "邮件",
  dns: "DNS",
  monitoring: "监控",
  container: "容器",
  proxy: "代理",
  file_service: "文件服务",
  other: "其他",
};
const scopes: Record<string, string> = {
  loopback: "仅回环绑定",
  all_interfaces: "全部网卡绑定",
  specific_address: "指定地址绑定",
  local_socket: "本地 Unix 套接字",
};
const modelStates: Record<string, string> = {
  ready: "画像已更新",
  running: "正在分析",
  partial: "部分画像待重试",
  not_configured: "未启用",
  key_missing: "等待密钥",
  awaiting_consent: "等待外发确认",
};
const ssStatus: Record<string, string> = {read: "已读取", not_installed: "未安装，使用内核进程记录", unavailable: "本轮未取得，使用内核进程记录"};
const zeekStatus: Record<string, string> = {sampled: "已读取近期连接日志", not_present: "没有发现连接日志", unreadable: "连接日志无法读取", stale: "日志最近 5 分钟未更新", no_complete_rows: "暂时没有完整记录"};
export function AssetsPage(props: Props) {
  const currentView = () => { const view = new URLSearchParams(location.hash.split("?")[1] || "").get("view"); return view === "runtimes" || view === "environments" ? view : "listeners"; };
  const [view, setView] = useState(currentView);
  useEffect(() => { const change = () => setView(currentView()); addEventListener("hashchange", change); return () => removeEventListener("hashchange", change); }, []);
  return <><div className="tabs" role="group" aria-label="资产视图"><button className={view === "listeners" ? "active" : ""} aria-pressed={view === "listeners"} onClick={() => { location.hash = "assets"; }}>监听资产</button><button className={view === "runtimes" ? "active" : ""} aria-pressed={view === "runtimes"} onClick={() => { location.hash = "assets?view=runtimes"; }}>运行组件</button><button className={view === "environments" ? "active" : ""} aria-pressed={view === "environments"} onClick={() => { location.hash = "assets?view=environments"; }}>应用环境</button></div>{view === "runtimes" ? <RuntimesPage {...props} /> : view === "environments" ? <EnvironmentsPage {...props} /> : <ListenerAssetsPage {...props} />}</>;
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
        title="运行的服务"
        subtitle="这台服务器上正在监听的程序、它们属于谁、装的是哪个版本。"
      >
        <button className="btn subtle" onClick={refresh}>
          <ArrowClockwiseIcon />
          刷新视图
        </button>
      </PageTitle>
      <ErrorBox message={error} />
      {evaluation.data && (
        <div className="identity-coverage">
          <div>
            <strong>识别覆盖 · 按服务分组</strong>
            <p>
              {evaluation.data.service_groups} 组服务身份 ·{" "}
              {evaluation.data.network_listeners} 个网络监听 ·{" "}
              {evaluation.data.local_sockets} 个本地套接字
            </p>
          </div>
          <div>
            <strong>
              {evaluation.data.inferred_network_listeners} /{" "}
              {evaluation.data.unknown_network_listeners}
            </strong>
            <small>未知网络监听获得 AI 推断</small>
          </div>
          <div>
            <strong>
              {evaluation.data.inferred_service_groups} /{" "}
              {evaluation.data.unknown_service_groups}
            </strong>
            <small>含未知资产的服务组获得推断</small>
          </div>
          <details>
            <summary>统计口径</summary>
            <p>
              {evaluation.data.basis} · {evaluation.data.unowned_assets}{" "}
              个资产尚无进程归属。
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
              ? "采集正常"
              : data?.state === "partial"
                ? "采集部分受限"
                : data?.state === "error"
                  ? "采集需检查"
                  : "等待采集"}
          </Pill>
          <span className="muted">{data?.os?.PRETTY_NAME || "Linux 主机"}</span>
        </span>
        <span className="muted">最近采集 {time(data?.collected_at)}</span>
      </div>
      {data && <details className="collection-warnings">
        <summary>服务和应用协议是怎么识别的？</summary>
        <p>监听进程：将内核套接字与进程对应。ss（iproute2）：{ssStatus[data.listener_sources?.ss || ""] || "本次快照未记录"}。</p>
        <p>应用协议：可使用服务配置或已有的 Zeek 流量日志。Zeek：{zeekStatus[data.listener_sources?.zeek || ""] || "本次快照未记录"}。没有证据时显示“未确认”，不会按端口号猜测。</p>
      </details>}
      <div className="metric-grid">
        {[
          [
            StackIcon,
            "监听套接字",
            data?.asset_count ?? "—",
            "含 TCP / UDP / Unix",
          ],
          [
            CpuIcon,
            "网络监听",
            data?.network_count ?? "—",
            "公网可达性尚未验证",
          ],
          [
            DatabaseIcon,
            "已安装系统包",
            data?.package_count ?? "—",
            "系统包实际版本",
          ],
          [
            SparkleIcon,
            "AI 画像",
            data?.profiled_count ?? "—",
            modelStates[data?.ai?.state || "not_configured"] || "等待分析",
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
            全进程运行证据 · 已检查 {data.process_sweep.inspected} 个用户态进程 · {data.process_sweep.state === "complete" ? "两轮观测完整" : "覆盖待补充"}
          </summary>
          <p>观测窗口：{time(data.process_sweep.started_at)} 至 {time(data.process_sweep.ended_at)}。检查包含不监听端口的后台进程；两次观测之间启动又退出的短命进程不在这项完整性声明内。</p>
          <p>记录 {data.process_sweep.enumerated} 个进程条目；内核线程 {data.process_sweep.kernel_threads}，已结束 {data.process_sweep.vanished + data.process_sweep.zombies}，读取受限 {data.process_sweep.unreadable}，映射不完整 {data.process_sweep.maps_incomplete}，范围未知 {data.process_sweep.unknown_scopes}。</p>
          <p>旧映射归属记录 {data.runtime_use_counts?.stale || 0} 条；归属未确定的旧映射 {data.runtime_use_counts?.unattributed_stale || 0} 条。仍有旧代码或范围不明时，软件包升级不会直接显示为已确认修复。</p>
        </details>
      )}
      <div className="ai-status-bar">
        <SparkleIcon size={20} />
        <div>
          <strong>
            {modelStates[data?.ai?.state || "not_configured"] || "等待分析"}
          </strong>
          <p>{data?.ai?.detail || "资产证据采集后按配置启动 AI 画像。"}</p>
        </div>
        <span className="mono">{data?.ai?.calls || 0} 次调用</span>
        <a href="#settings" className="link-btn">
          模型设置
          <ArrowRightIcon />
        </a>
      </div>
      {!!data?.warnings.length && (
        <details className="collection-warnings">
          <summary>{data.warnings.length} 项采集提示</summary>
          <ul>
            {data.warnings.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </details>
      )}
      <Panel>
        <div className="toolbar">
          <div className="search">
            <MagnifyingGlassIcon />
            <input
              aria-label="搜索资产、进程或版本"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="搜索资产、进程或版本"
            />
          </div>
          <select
            aria-label="监听协议"
            value={protocol}
            onChange={(e) => {
              setProtocol(e.target.value);
              setPage(1);
            }}
          >
            <option value="">全部协议</option>
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
            <option value="unix">Unix 套接字</option>
          </select>
        </div>
        <div className="table-wrap" aria-busy={loading}>
          <table>
            <thead>
              <tr>
                <th>服务 / 监听</th>
                <th>绑定范围</th>
                <th>所属进程 / 单元</th>
                <th>软件版本证据</th>
                <th>AI 画像</th>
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
                        ? "本地访问"
                        : a.bind_scope === "loopback"
                          ? "回环绑定，不判断转发可达性"
                          : "外部可达性未验证"}
                    </small>
                  </td>
                  <td>
                    <strong>
                      {a.processes.find((p) => p.unit)?.unit ||
                        "无 systemd 服务归属"}
                    </strong>
                    <small className="mono">
                      PID{" "}
                      {a.processes
                        .map((p) => p.pid)
                        .slice(0, 4)
                        .join(" / ") || "未知"}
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
                        {sourceVersions(a).slice(0, 2).map((v) => <div key={v}><strong>{v}</strong><small>独立运行时版本证据</small></div>)}
                        {!sourceVersions(a).length && <span className="muted">无已核验的软件包 / 运行时版本</span>}
                      </>
                    )}
                  </td>
                  <td>
                    <Pill
                      level={a.profile.status === "ready" ? "success" : "info"}
                    >
                      {a.profile.status === "ready"
                        ? `${services[a.profile.service_type] || a.profile.service_type}`
                        : "等待画像"}
                    </Pill>
                    {a.profile.status === "ready" && !a.profile.inference && (
                      <small>
                        置信度 {(a.profile.confidence * 100).toFixed(0)}%
                      </small>
                    )}
                    {a.profile.inference && (
                      <small className="inference">
                        AI 推断：{a.profile.inference.service} ·{" "}
                        {(a.profile.inference.confidence * 100).toFixed(0)}%
                      </small>
                    )}
                  </td>
                  <td>
                    <button
                      className="btn subtle"
                      onClick={() => setSelected(a.id)}
                    >
                      证据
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
            title="暂无匹配资产"
            detail={
              data?.detail ||
              "采集器正在读取本机监听表与进程归属，通常每分钟更新一次。"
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
        title="资产证据"
        description="采集事实与 AI 解释分别展示，结论可追溯到证据引用。"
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
  if (!data) return <ErrorBox message={error || "读取资产证据…"} />;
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
              停止这个服务…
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
          <dt>绑定范围</dt>
          <dd>{scopes[a.bind_scope]}</dd>
        </div>
        <div>
          <dt>可达性</dt>
          <dd>
            {a.reachability === "local_only"
              ? "仅本地 Unix 套接字"
              : "未做外部可达性测试；全网卡监听不等同公网暴露"}
          </dd>
        </div>
        <div>
          <dt>命名空间</dt>
          <dd>{a.namespace === "host" ? "主机网络命名空间" : "独立网络范围"}；文件系统范围按进程单独核验</dd>
        </div>
        <div>
          <dt>采集时间</dt>
          <dd>{time(data.collected_at)}</dd>
        </div>
      </dl>
      <div className="evidence-summary">
        <h3>
          AI 画像 ·{" "}
          {a.profile.status === "ready" ? "已校验证据引用" : "尚未生成"}
        </h3>
        <p>
          {a.profile.summary ||
            "配置模型并允许脱敏证据外发后，系统自动生成解释。"}
        </p>
        {a.profile.status === "ready" && (
          <small>
            {a.profile.model} · 置信度 {(a.profile.confidence * 100).toFixed(0)}
            % · {time(a.profile.time)}
          </small>
        )}
      </div>
      {a.profile.inference && (
        <div className="evidence-summary inference-box">
          <h3>
            AI 推断 · {a.profile.inference.service}（
            {categories[a.profile.inference.category] ||
              a.profile.inference.category}
            ）
          </h3>
          <p>
            依据进程的 systemd
            单元、命令参数名、脚本文件名或应用清单推断，置信度{" "}
            {(a.profile.inference.confidence * 100).toFixed(0)}%。
            这是模型推断，不是采集事实，不参与漏洞版本匹配或自动处置。
          </p>
          <small className="mono">
            引用证据 {a.profile.inference.evidence_ids.join("、")}
          </small>
        </div>
      )}
      <h3 className="section-title">进程归属</h3>
      {a.processes.map((p) => (
        <div className="receipt" key={p.pid}>
          <strong>{p.unit || "非 systemd 服务单元"}</strong>
          <p className="mono">
            PID {p.pid} · UID {p.uid}
          </p>
          <p className="mono wrap-anywhere">{p.executable}</p>
          <p>{executionScopes[p.execution_scope?.kind || "unknown"] || "执行范围未核验"}</p>
          <small>映射：{p.maps_state === "complete" ? "已读取" : "未完整读取"} · 运行文件：{p.runtime_state === "current" ? "身份已核对" : p.runtime_state === "stale" ? "仍持有旧文件" : "待核验"}{p.execution_scope?.kind === "host_derived" && !p.host_executable ? " · 可执行文件不等于主机同路径文件" : ""}</small>
          {p.source_runtime && <p>{p.source_runtime.component.toUpperCase()} · {p.source_runtime.state === "verified" ? p.source_runtime.version : "版本待核验"} · {p.source_runtime.code_state === "stale" ? "运行代码仍有旧映射" : p.source_runtime.state === "verified" ? "二进制与安装元数据一致；本地安全补丁未核验" : p.source_runtime.reason || "尚无完整版本证据"}</p>}
          <small className="mono wrap-anywhere">{p.cgroup}</small>
        </div>
      ))}
      <h3 className="section-title">软件包 / 应用依赖</h3>
      {a.dependency_conflict && <div className="evidence-summary"><Pill level="medium">依赖证据待核验</Pill><p>该监听的进程依赖证据不完整或不一致。列表保留已发现的各版本，不能用其中一个健康进程替其他进程确认修复。</p></div>}
      {a.packages.map((p) => (
        <div className="software-row" key={p.name}>
          <strong>{p.name}</strong>
          <span className="mono">{p.version}</span>
          <small>系统包已安装版本</small>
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
              ? "已读取实际安装元数据"
              : d.version_kind === "declared_pin"
                ? "声明固定版本，未证明实际安装"
                : "声明版本范围，未证明实际安装"}
          </small>
        </div>
      ))}
      {!a.packages.length && !a.dependencies.length && (
        <p className="muted">未取得软件包或依赖声明证据，保留 unknown。</p>
      )}
      <h3 className="section-title">相同协议 / 端口的近期采样</h3>
      <p className="help">
        这里只关联相同协议与目标端口；当前采样没有目的地址，不能确认命中该监听绑定。
      </p>
      {data.same_port_samples.slice(0, 10).map((e) => (
        <div className="receipt" key={e.id}>
          <strong className="mono">{e.source}</strong>
          <small>
            {time(e.time)} · {e.summary}
          </small>
        </div>
      ))}
      {!data.same_port_samples.length && (
        <p className="muted spaced">保留记录中没有同端口样本</p>
      )}
      <details className="raw-evidence">
        <summary>原始资产证据与引用</summary>
        <pre>{JSON.stringify(data, null, 2)}</pre>
      </details>
    </div>
  );
}
