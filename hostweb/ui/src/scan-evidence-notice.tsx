import { time } from "./components";

export const hasScanEvidence = (stamp?: string) => !!stamp && !stamp.startsWith("0001-") && Number.isFinite(Date.parse(stamp));

export function ScanEvidenceNotice({ state, completed, open }: {
  state?: string; completed?: string; open?: () => void;
}) {
  const description: Record<string, string> = {
    error: "本轮漏洞扫描失败", interrupted: "本轮漏洞扫描中断", stale: "漏洞证据待重新核对",
    running: "本轮漏洞扫描尚未完成", not_scanned: "尚未完成首次漏洞扫描",
  };
  if (!state || !description[state]) return null;
  const known = hasScanEvidence(completed);
  return <p className="help" role="status" data-scan-evidence={state}>
    <strong>{description[state]}。</strong>{known
      ? `当前漏洞数和清单来自上次完成的扫描（${time(completed)}），本轮尚未验证。`
      : "暂无已完成的扫描结果，不能据此判断没有漏洞。"}
    {open && <button className="link-btn" onClick={open}>查看漏洞扫描</button>}
  </p>;
}
