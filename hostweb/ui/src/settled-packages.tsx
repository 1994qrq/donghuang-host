import { useEffect, useState } from "react";
import { useResource } from "./api";
import { ErrorBox, Pager, time } from "./components";
import type { Props } from "./incidents";
import { labelsForUI, tr } from "./language";

// Advisories the installed packages already answer, one line per package.
export type SettledSummary = {
  packages: number;
  advisories: number;
  fixed: number;
  minor: number;
  headers: number;
  stale: number;
  unverified: number;
  restart?: string[];
  origin_unverified: number;
  checked_at: string;
  retained?: boolean;
};
type SettledPackage = {
  source: string;
  version: string;
  kind: string;
  packages: string[];
  package_count: number;
  advisories: number;
  runtime: string;
  restart?: string[];
  origin_unverified?: boolean;
};
export type SettledMatch = { total: number; complete: boolean; items: SettledPackage[] };

const kinds: Record<string, string> = labelsForUI(() => ({
  fixed: tr("修复已包含在安装版本中", "Fix included in the installed version"),
  unimportant: tr("发行版评为影响轻微", "Rated minor by the distribution"),
  headers: tr("只涉及内核头文件", "Kernel headers only"),
}));

function runtimeText(item: SettledPackage) {
  if (item.kind !== "fixed") return "";
  if (item.runtime === "stale")
    return item.restart?.length
      ? tr("仍在使用旧文件：{0}", "Still using old files: {0}", item.restart.join(tr("、", ", ")))
      : tr("仍有进程在使用旧文件，需要重启相关服务", "Processes still use old files. Restart the related services.");
  if (item.origin_unverified) return tr("安装来源未核对", "Package origin not verified");
  if (item.runtime !== "verified") return tr("运行中的进程尚未核对完整", "Running processes not fully checked");
  return tr("没有进程在使用旧文件", "No process uses old files");
}

function Row({ item }: { item: SettledPackage }) {
  const more = item.package_count - item.packages.length;
  const names = item.packages.join(tr("、", ", ")) + (more > 0 ? tr(" 等 {0} 个", " and {0} more", more) : "");
  const runtime = runtimeText(item);
  return (
    <li>
      <strong>
        {item.source} <span className="mono">{item.version}</span>
      </strong>
      <p>
        {kinds[item.kind] || item.kind} · {tr("{0} 个公告编号", "{0} advisories", item.advisories)}
        {runtime && ` · ${runtime}`}
      </p>
      <small className="wrap-anywhere">{names}</small>
    </li>
  );
}

// A number that is absent from the list may simply be covered already, so a
// search says which package answers it instead of returning nothing.
export function SettledSearchNotice({ value }: { value?: SettledMatch }) {
  if (!value) return null;
  if (!value.total) {
    return value.complete ? null : (
      <p className="help" role="status">
        {tr("部分软件包的编号清单未保存，没有搜索结果不能说明不受影响。", "Some package lists were not stored. An empty result does not mean unaffected.")}
      </p>
    );
  }
  return (
    <div className="evidence-summary" role="status">
      <strong>{tr("{0} 个软件包已经满足搜索到的公告，不在下面的清单里", "{0} packages already answer this search and are not listed below", value.total)}</strong>
      <ul>
        {value.items.map((item) => (
          <Row key={`${item.kind}:${item.source}:${item.version}`} item={item} />
        ))}
      </ul>
    </div>
  );
}

export function SettledPackages({ api, revision, summary }: { api: Props["api"]; revision: number; summary?: SettledSummary }) {
  const [open, setOpen] = useState(false);
  if (!summary) return null;
  return (
    <>
      {summary.stale > 0 && (
        <p className="help" role="status">
          <strong>{tr("{0} 个软件包已经升级，但仍有进程在使用旧文件。", "{0} packages were upgraded, but processes still use the old files.", summary.stale)}</strong>
          {summary.restart?.length
            ? tr("涉及 {0}。请在维护窗口重启，再重新扫描。", " Affected: {0}. Restart them in a maintenance window, then rescan.", summary.restart.join(tr("、", ", ")))
            : tr("请在维护窗口重启相关服务，再重新扫描。", " Restart the related services in a maintenance window, then rescan.")}
        </p>
      )}
      <details className="target-coverage" onToggle={(event) => setOpen(event.currentTarget.open)}>
        <summary>{tr("无需处理的公告 · {0} 个编号，按软件包归并", "Advisories needing no action · {0}, grouped by package", summary.advisories.toLocaleString())}</summary>
        <p className="help">
          {tr("{0} 个的修复已包含在安装版本中，{1} 个被发行版评为影响轻微。", "{0} are fixed in the installed version. {1} are rated minor by the distribution.", summary.fixed.toLocaleString(), summary.minor.toLocaleString())}
          {summary.headers > 0 && tr("{0} 个只涉及内核头文件，不代表正在运行的内核已修复。", " {0} concern kernel headers only and say nothing about the running kernel.", summary.headers.toLocaleString())}
          {summary.unverified > 0 && tr("{0} 个软件包的运行进程尚未核对完整。", " Running processes were not fully checked for {0} packages.", summary.unverified)}
          {summary.origin_unverified > 0 && tr("{0} 个软件包的安装来源未核对。", " Origin not verified for {0} packages.", summary.origin_unverified)}
        </p>
        {summary.retained && <p className="help" role="status">{tr("本轮公告源不可用，这里是 {0} 的核对结果。", "Advisory source unavailable. Showing the result from {0}.", time(summary.checked_at))}</p>}
        {open && <SettledRows api={api} revision={revision} />}
      </details>
    </>
  );
}

function SettledRows({ api, revision }: { api: Props["api"]; revision: number }) {
  const [page, setPage] = useState(1);
  const [text, setText] = useState("");
  const [query, setQuery] = useState("");
  useEffect(() => {
    const timer = setTimeout(() => {
      setQuery(text);
      setPage(1);
    }, 250);
    return () => clearTimeout(timer);
  }, [text]);
  const { data, error } = useResource<{ items: SettledPackage[]; total: number; complete: boolean }>(
    api,
    `/api/v1/vulnerabilities/settled?${new URLSearchParams({ q: query, page: String(page), limit: "20" })}`,
    revision,
  );
  return (
    <div className="coverage-review">
      <div className="coverage-filters">
        <label>
          {tr("查找编号或软件包", "Find an advisory or package")}
          <input value={text} placeholder={tr("完整 CVE 编号或软件包名", "Full CVE number or package name")} onChange={(event) => setText(event.target.value)} />
        </label>
      </div>
      <ErrorBox message={error} />
      {data && !error ? (
        <>
          <ul>
            {data.items.map((item) => (
              <Row key={`${item.kind}:${item.source}:${item.version}`} item={item} />
            ))}
          </ul>
          {data.total === 0 && (
            <p>
              {data.complete
                ? tr("这里没有匹配的软件包。请到上面的清单里搜索，没有记录也不等于没有漏洞。", "No matching package here. Search the list above. An empty result cannot rule out vulnerabilities.")
                : tr("部分软件包的编号清单未保存，没有搜索结果不能说明不受影响。", "Some package lists were not stored. An empty result does not mean unaffected.")}
            </p>
          )}
          <Pager page={page} total={data.total} limit={20} onPage={setPage} />
        </>
      ) : error ? null : (
        <p>{tr("正在读取…", "Loading…")}</p>
      )}
    </div>
  );
}
