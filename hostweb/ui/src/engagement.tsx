import { tr, labelsForUI } from "./language";
import { recordText } from "./record-text";
import {
  BinocularsIcon,
  CheckIcon,
  GraphIcon,
  MinusIcon,
  ArrowRightIcon,
} from "@phosphor-icons/react";
import type { API } from "./api";
import { useResource } from "./api";
import { Pill, reviewNames, time } from "./components";
import { useCatalog } from "./strategy";

type Step = {
  key: string;
  title: string;
  state: "done" | "pending" | "unavailable";
  detail: string;
  time?: string;
};
type Engagement = {
  available: boolean;
  alert_id?: string;
  headline?: string;
  source?: string;
  severity?: string;
  review?: string;
  strategies: number[];
  steps: Step[];
  basis: string;
};

const stateText = labelsForUI(() => ({ done: tr("已记录", "Recorded"), pending: tr("待处理", "Inbox"), unavailable: tr("暂无", "None yet") }));

// The latest engagement as a five-stage front line. Each stage shows only what
// the retained records support; the final stage stays unavailable until an
// independent re-test exists.
export function EngagementCard({
  api,
  revision,
  openAlert,
  go,
}: {
  api: API;
  revision: number;
  openAlert: (id: string) => void;
  go: (p: string) => void;
}) {
  const { data } = useResource<Engagement>(api, "/api/v1/engagement", revision, 30000);
  const catalog = useCatalog(api, revision, 60000);
  if (!data) return null;
  const picked = (data.strategies || []).map((id) => ({
    id,
    name: catalog.data?.items.find((s) => s.id === id)?.name || tr("第 {0} 计", "Strategy {0}", id),
  }));
  return (
    <section className="panel engagement" aria-label={tr("最近一场攻防", "Latest incident")}>
      <header className="panel-head">
        <h2>{tr("最近一场攻防", "Latest incident")}</h2>
        {data.available && data.alert_id && (
          <div className="engagement-links">
            <button className="link-btn" onClick={() => go("chain")}>
              <GraphIcon size={16} />
              {tr("在关系图中查看", "View graph")}
            </button>
            <button
              className="link-btn"
              onClick={() => openAlert(data.alert_id!)}
            >
              {tr("查看详情", "View details")}
              <ArrowRightIcon size={16} />
            </button>
          </div>
        )}
      </header>
      <div className="panel-body">
        {!data.available ? (
          <div className="empty-inline">
            <BinocularsIcon size={26} />
            <p>
              {tr("暂无需要复盘的高风险事件。出现探测与版本风险并存的线索后，这里会按 发现、关联、判断、处置、复测五步呈现。", "No high-risk incidents to review. Related probes and version risks will appear as discovery, correlation, assessment, action and retest.")}
            </p>
          </div>
        ) : (
          <>
            <div className="engagement-head">
              <Pill level={data.severity || "info"} />
              <strong>{recordText(data.headline)}</strong>
              <span className="review-state">
                {reviewNames[data.review || "open"] || data.review}
              </span>
            </div>
            <ol className="rail">
              {data.steps.map((s, i) => (
                <li key={s.key} className={`rail-step ${s.state}`}>
                  <span className="rail-node" aria-hidden="true">
                    {s.state === "done" ? (
                      <CheckIcon size={14} weight="bold" />
                    ) : s.state === "unavailable" ? (
                      <MinusIcon size={14} weight="bold" />
                    ) : (
                      <b>{i + 1}</b>
                    )}
                  </span>
                  <h3>{recordText(s.title)}</h3>
                  <p>{recordText(s.detail)}</p>
                  <small>
                    {stateText[s.state]}
                    {s.time ? ` · ${time(s.time)}` : ""}
                  </small>
                </li>
              ))}
            </ol>
            {picked.length > 0 && (
              <div className="engagement-candidates">
                <span>{tr("候选策略", "Suggested strategy")}</span>
                {picked.map((p) => (
                  <button
                    key={p.id}
                    className="seal-chip"
                    onClick={() => go("strategies")}
                    title={tr("在兵法库中查看", "Open strategy library")}
                  >
                    <b>{tr("计 ", " strategy ")}{p.id}</b>
                    {p.name}
                  </button>
                ))}
                <em>{tr("仅为建议，需管理员预览影响并确认后才会执行。", "Recommendation only. An administrator must preview and confirm before execution.")}</em>
              </div>
            )}
          </>
        )}
        <p className="engagement-basis">{recordText(data.basis)}</p>
      </div>
    </section>
  );
}
