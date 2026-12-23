import { tr } from "./language";
import { time } from "./components";

export const hasScanEvidence = (stamp?: string) => !!stamp && !stamp.startsWith("0001-") && Number.isFinite(Date.parse(stamp));

export function ScanEvidenceNotice({ state, completed, open }: {
  state?: string; completed?: string; open?: () => void;
}) {
  const description: Record<string, string> = {
    error: tr("本轮漏洞扫描失败", "Vulnerability scan failed"), interrupted: tr("本轮漏洞扫描中断", "Vulnerability scan interrupted"), stale: tr("漏洞证据待重新核对", "Recheck vulnerability evidence"),
    running: tr("本轮漏洞扫描尚未完成", "Vulnerability scan incomplete"), not_scanned: tr("尚未完成首次漏洞扫描", "First vulnerability scan pending"),
  };
  if (!state || !description[state]) return null;
  const known = hasScanEvidence(completed);
  return <p className="help" role="status" data-scan-evidence={state}>
    <strong>{description[state]}{tr("。", ".")}</strong>{known
      ? tr("当前漏洞数和清单来自上次完成的扫描（{0}），本轮尚未验证。", "Counts and findings are from the last completed scan ({0}). Unverified this round.", time(completed))
      : tr("暂无已完成的扫描结果，不能据此判断没有漏洞。", "No completed scan. Vulnerabilities may exist.")}
    {open && <button className="link-btn" onClick={open}>{tr("查看漏洞扫描", "View scan")}</button>}
  </p>;
}
