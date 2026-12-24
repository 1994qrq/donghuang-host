import { tr } from "./language";
import type { Summary } from "./types";
import { time } from "./components";
import { recordText } from "./record-text";

// How far the defence got, as one line: attacks seen, sources blocked, and the
// packets the kernel dropped from them afterwards. The last figure is counted
// by the kernel, so it is a dash on a host that cannot count rather than a
// guess.
export function OutcomeStrip({ data, snapshotAt }: { data: Summary; snapshotAt?: string }) {
  const out = data.outcomes;
  const stages = [
    { label: tr("条探测与认证类告警", " probe and login alerts"), value: out?.detected_alerts, kind: "seen" },
    { label: tr("个来源被封禁", " sources blocked"), value: out?.blocked_sources, kind: "done" },
    { label: tr("个数据包被拦下", " packets dropped"), value: out?.dropped_packets, kind: "proof" },
  ];
  if (out?.rule_blocked_requests)
    stages.splice(1, 0, { label: tr("次请求被网站规则拦截", " requests blocked by website rules"), value: out.rule_blocked_requests, kind: "held" });
  return (
    <section className="strip" aria-label={snapshotAt ? tr("防御结果快照", "Protection snapshot") : tr("防御结果", "Protection results")}>
      <span className="strip-title">{tr("防御结果", "Protection results ")}{snapshotAt && tr("快照", "Snapshot")}</span>
      <ol>
        {stages.map((s) => (
          <li key={s.label} className={s.kind}>
            <strong>
              {s.value === null || s.value === undefined
                ? "—"
                : s.value.toLocaleString()}
            </strong>
            <span>{s.label}</span>
          </li>
        ))}
      </ol>
      <p title={recordText(out?.verification_detail)}>
        {snapshotAt && `${snapshotAt === "unknown" ? tr("快照时间未知", "Unknown snapshot time") : tr("截至 {0}", "As of {0}", time(snapshotAt))} · `}
        {out?.dropped_packets === null ? recordText(out.verification_detail) : recordText(out?.scope) || (snapshotAt ? tr("按快照保留的记录统计", "From records retained in the snapshot") : tr("按当前保留的记录统计", "From currently retained records"))}
      </p>
    </section>
  );
}
