import { tr, locale } from "./language";
import { time } from "./components";
import "./snapshot-capacity.css";

export type SnapshotCapacity = {
  state: "available" | "not_scanned" | "unreadable" | "write_failed";
  encoding?: "json" | "gzip";
  logical_bytes: number;
  stored_bytes: number;
  write_limit_bytes: number;
  read_limit_bytes: number;
  item_limit: number;
  findings: number;
  coverage: number;
  sources: number;
  near_limit: boolean;
  requires_extended_reader: boolean;
  last_published_at?: string;
  last_checked_at?: string;
  problem?: string;
};

const mib = (n: number) => `${(n / 1048576).toLocaleString(locale(), { maximumFractionDigits: 2 })} MiB`;
export function capacityWarning(c?: SnapshotCapacity) {
  if (!c) return "";
  if (c.state === "unreadable") return tr("漏洞历史无法核实", "Vulnerability history unverified");
  if (c.state === "write_failed") return tr("本轮漏洞快照保存失败", "Snapshot save failed");
  if (c.requires_extended_reader) return tr("回滚前需核对漏洞历史容量", "Check history size before rollback");
  if (c.near_limit) return tr("漏洞快照接近写入上限", "Snapshot nearing write limit");
  return "";
}

export function CapacityDetails({ value: c }: { value?: SnapshotCapacity }) {
  if (!c) return <p className="help">{tr("暂未取得漏洞快照容量，请核对服务版本与连接。", "Capacity unavailable. Check service version and connection.")}</p>;
  if (c.state === "not_scanned") return <p className="help">{tr("尚无已发布的漏洞快照，初次核对完成后显示容量。", "No published snapshot. Capacity appears after initial checks.")}</p>;
  const warning = capacityWarning(c);
  const readable = c.logical_bytes > 0 && c.stored_bytes > 0 && c.write_limit_bytes > 0 && c.item_limit > 0 && c.read_limit_bytes > 0;
  const percent = (100 * c.logical_bytes / c.write_limit_bytes).toFixed(1);
  const remaining = c.write_limit_bytes - c.logical_bytes;
  return (
    <div className="vuln-capacity">
      {warning && <strong role="status">{warning}</strong>}
      {c.state === "unreadable" && <p>{tr("请保留原文件，核对本机读取错误、备份和可用资源。无法确认当前文件的完整性。", "Keep the original. Check local read errors, backups and resources. File integrity unknown.")}</p>}
      {c.state === "write_failed" && <p>{c.problem === "capacity" ? tr("新结果超过写入预算。", "New results exceed the write budget.") : tr("请查看最近一次扫描错误。", "Review the latest scan error. ")}{tr("本轮结果未发布。先核对旧证据、磁盘和内存余量。", " Results unpublished. Check previous evidence, disk and memory.")}</p>}
      {readable && <>
        <div className="cap-line"><span>{tr("上次确认的证据 · 展开后", "Last confirmed evidence · Expanded size ")}</span><b>{mib(c.logical_bytes)} / {mib(c.write_limit_bytes)} · {percent}%</b></div>
        <progress aria-label={tr("漏洞快照展开后占写入预算", "Expanded snapshot share of write budget")} max={c.write_limit_bytes} value={Math.min(c.logical_bytes,c.write_limit_bytes)} className={c.near_limit ? "near" : ""}/>
        <p>{remaining >= 0 ? tr("写入预算还剩 {0}", "{0} remaining", mib(remaining)) : tr("已超过当前写入预算 {0}", "{0} over current budget", mib(-remaining))}{tr(" · 文件大小 ", " · File size ")}{mib(c.stored_bytes)}{c.encoding === "gzip" ? tr("（已压缩）", " (compressed)") : ""}{tr(" · 读取上限 ", " · Read limit ")}{mib(c.read_limit_bytes)}</p>
        <p>{tr("发现 ", "Findings ")}{c.findings}{tr(" 条 · 覆盖 ", " · Coverage ")}{c.coverage}{tr(" 条 · 来源 ", " · Sources ")}{c.sources}{tr(" 条，每类上限 ", " · Per category limit ")}{tr("{0} 条。", "{0} records.", c.item_limit)}</p>
        <p>{tr("最近保存 ", "Last saved ")}{time(c.last_published_at)}{tr(" · 最近核对 ", " · Last checked ")}{time(c.last_checked_at)}</p>
      </>}
      {c.near_limit && <p>{tr("展开大小或单类记录数已达预算的 90%。请先导出证据并确认恢复方案。压缩能节省磁盘空间，写入仍按展开后的大小检查。", "Expanded size or record count reached 90%. Export evidence and verify recovery. Compression saves disk but limits use expanded size.")}</p>}
      {c.requires_extended_reader && <p>{tr("这份证据超过 128 MiB，旧版可能无法读取。请先核对目标版本的读取能力。", "Evidence exceeds 128 MiB. Verify the target version’s read limit before rollback.")}</p>}
    </div>
  );
}
