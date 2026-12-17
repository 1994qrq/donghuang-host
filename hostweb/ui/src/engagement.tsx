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

const stateText = { done: "已记录", pending: "待处理", unavailable: "暂无" };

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
    name: catalog.data?.items.find((s) => s.id === id)?.name || `第 ${id} 计`,
  }));
  return (
    <section className="panel engagement" aria-label="最近一场攻防">
      <header className="panel-head">
        <h2>最近一场攻防</h2>
        {data.available && data.alert_id && (
          <div className="engagement-links">
            <button className="link-btn" onClick={() => go("chain")}>
              <GraphIcon size={16} />
              在关系图中查看
            </button>
            <button
              className="link-btn"
              onClick={() => openAlert(data.alert_id!)}
            >
              查看详情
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
              暂无需要复盘的高风险事件。出现探测与版本风险并存的线索后，这里会按
              发现、关联、判断、处置、复测五步呈现。
            </p>
          </div>
        ) : (
          <>
            <div className="engagement-head">
              <Pill level={data.severity || "info"} />
              <strong>{data.headline}</strong>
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
                  <h3>{s.title}</h3>
                  <p>{s.detail}</p>
                  <small>
                    {stateText[s.state]}
                    {s.time ? ` · ${time(s.time)}` : ""}
                  </small>
                </li>
              ))}
            </ol>
            {picked.length > 0 && (
              <div className="engagement-candidates">
                <span>候选策略</span>
                {picked.map((p) => (
                  <button
                    key={p.id}
                    className="seal-chip"
                    onClick={() => go("strategies")}
                    title="在兵法库中查看"
                  >
                    <b>计 {p.id}</b>
                    {p.name}
                  </button>
                ))}
                <em>仅为建议，需管理员预览影响并确认后才会执行。</em>
              </div>
            )}
          </>
        )}
        <p className="engagement-basis">{data.basis}</p>
      </div>
    </section>
  );
}
