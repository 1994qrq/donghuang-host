import type { Summary } from "./types";
import { time } from "./components";

// How far the defence got, as one line: attacks seen, sources blocked, and the
// packets the kernel dropped from them afterwards. The last figure is counted
// by the kernel, so it is a dash on a host that cannot count rather than a
// guess.
export function OutcomeStrip({ data, snapshotAt }: { data: Summary; snapshotAt?: string }) {
  const out = data.outcomes;
  const stages = [
    { label: "条探测与认证类告警", value: out?.detected_alerts, kind: "seen" },
    { label: "个来源被封禁", value: out?.blocked_sources, kind: "done" },
    { label: "个数据包被拦下", value: out?.dropped_packets, kind: "proof" },
  ];
  if (out?.rule_blocked_requests)
    stages.splice(1, 0, { label: "次请求被网站规则拦截", value: out.rule_blocked_requests, kind: "held" });
  return (
    <section className="strip" aria-label={snapshotAt ? "防御结果快照" : "防御结果"}>
      <span className="strip-title">防御结果{snapshotAt && "快照"}</span>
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
      <p title={out?.verification_detail}>
        {snapshotAt && `${snapshotAt === "unknown" ? "快照时间未知" : `截至 ${time(snapshotAt)}`} · `}
        {out?.dropped_packets === null ? out.verification_detail : out?.scope || (snapshotAt ? "按快照保留的记录统计" : "按当前保留的记录统计")}
      </p>
    </section>
  );
}
