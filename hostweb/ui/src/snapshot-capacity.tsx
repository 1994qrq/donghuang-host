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

const mib = (n: number) => `${(n / 1048576).toLocaleString("zh-CN", { maximumFractionDigits: 2 })} MiB`;
export function capacityWarning(c?: SnapshotCapacity) {
  if (!c) return "";
  if (c.state === "unreadable") return "漏洞历史无法核实";
  if (c.state === "write_failed") return "本轮漏洞快照保存失败";
  if (c.requires_extended_reader) return "回滚前需核对漏洞历史容量";
  if (c.near_limit) return "漏洞快照接近写入上限";
  return "";
}

export function CapacityDetails({ value: c }: { value?: SnapshotCapacity }) {
  if (!c) return <p className="help">暂未取得漏洞快照容量，请核对服务版本与连接。</p>;
  if (c.state === "not_scanned") return <p className="help">尚无已发布的漏洞快照，初次核对完成后显示容量。</p>;
  const warning = capacityWarning(c);
  const readable = c.logical_bytes > 0 && c.stored_bytes > 0 && c.write_limit_bytes > 0 && c.item_limit > 0 && c.read_limit_bytes > 0;
  const percent = (100 * c.logical_bytes / c.write_limit_bytes).toFixed(1);
  const remaining = c.write_limit_bytes - c.logical_bytes;
  return (
    <div className="vuln-capacity">
      {warning && <strong role="status">{warning}</strong>}
      {c.state === "unreadable" && <p>请保留原文件，核对本机读取错误、备份和可用资源。无法确认当前文件的完整性。</p>}
      {c.state === "write_failed" && <p>{c.problem === "capacity" ? "新结果超过写入预算。" : "请查看最近一次扫描错误。"}本轮结果未发布。先核对旧证据、磁盘和内存余量。</p>}
      {readable && <>
        <div className="cap-line"><span>上次确认的证据 · 展开后</span><b>{mib(c.logical_bytes)} / {mib(c.write_limit_bytes)} · {percent}%</b></div>
        <progress aria-label="漏洞快照展开后占写入预算" max={c.write_limit_bytes} value={Math.min(c.logical_bytes,c.write_limit_bytes)} className={c.near_limit ? "near" : ""}/>
        <p>{remaining >= 0 ? `写入预算还剩 ${mib(remaining)}` : `已超过当前写入预算 ${mib(-remaining)}`} · 文件大小 {mib(c.stored_bytes)}{c.encoding === "gzip" ? "（已压缩）" : ""} · 读取上限 {mib(c.read_limit_bytes)}</p>
        <p>发现 {c.findings} 条 · 覆盖 {c.coverage} 条 · 来源 {c.sources} 条，每类上限 {c.item_limit} 条。</p>
        <p>最近保存 {time(c.last_published_at)} · 最近核对 {time(c.last_checked_at)}</p>
      </>}
      {c.near_limit && <p>展开大小或单类记录数已达预算的 90%。请先导出证据并确认恢复方案。压缩能节省磁盘空间，写入仍按展开后的大小检查。</p>}
      {c.requires_extended_reader && <p>这份证据超过 128 MiB，旧版可能无法读取。请先核对目标版本的读取能力。</p>}
    </div>
  );
}
