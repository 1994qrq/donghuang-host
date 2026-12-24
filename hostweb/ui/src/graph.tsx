import { tr, labelsForUI, useLanguage } from "./language";
import { recordText } from "./record-text";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowsOutIcon,
  MinusIcon,
  PlusIcon,
  GraphIcon,
  ListBulletsIcon,
  ArrowRightIcon,
  MagnifyingGlassIcon,
} from "@phosphor-icons/react";
import { useResource } from "./api";
import { Empty, ErrorBox, Modal, PageTitle, Pill } from "./components";
import type { Props } from "./incidents";
import { useCatalog } from "./strategy";
import type { Detail } from "./types";

type Node = {
  id: string;
  kind: string;
  title: string;
  subtitle: string;
  state: string;
  column: number;
  severity?: string;
  alert_id?: string;
  entity_id?: string;
  evidence_ids: string[];
  facts: Record<string, unknown>;
  // The first statement of the title, for the one-line account of an event.
  lead?: string;
  // How many identical nodes were folded into this one for display.
  count?: number;
};
type Edge = {
  id: string;
  source: string;
  target: string;
  relation: string;
  state: string;
  basis: string;
  evidence_ids: string[];
};
type Graph = {
  nodes: Node[];
  edges: Edge[];
  total_alerts: number;
  shown_alerts: number;
  missing_evidence: number;
  omitted_events: number;
  watermark: number;
};
type Folded = { title: string; subtitle: string; severity?: string };
const NODE_W = 208;
const NODE_H = 126;
const PITCH = 248;
const ROW = 148;
// More than this many version risks collapse into one node; the drawer lists
// them all, so nothing is hidden, only grouped.
const GROUP_VULNERABILITIES_OVER = 3;
// Past this size the whole graph no longer reads at once, so keep the node
// text legible and let pan or the minimap reach the rest.
const READABLE_NODES = 26;
const names: Record<string, string> = labelsForUI(() => ({
  source: tr("来源", "Source"),
  event: tr("行为", "Activity"),
  asset: tr("服务", "Service"),
  vulnerability: tr("弱点", "Weakness"),
  inference: tr("AI 推断", "AI inference"),
  judgment: tr("系统判断", "Assessment"),
  strategy: tr("应对建议", "Recommended response"),
  receipt: tr("执行结果", "Outcome"),
}));
const states: Record<string, string> = labelsForUI(() => ({
  observed: tr("采集事实", "Collected fact"),
  assessment: tr("规则关联", "Rule correlation"),
  suggested: tr("候选动作", "Candidate action"),
  recorded: tr("执行记录", "Action record"),
  inferred: tr("模型推测", "Model inference"),
}));
// Each column answers one plain question, read left to right.
const columns = labelsForUI(() => ([
  tr("谁来了", "Who connected"),
  tr("做了什么", "What happened"),
  tr("碰到哪个服务", "Service reached"),
  tr("服务有什么弱点", "Service weaknesses"),
  tr("系统怎么判断", "Assessment"),
  tr("可以怎么应对", "Response options"),
  tr("实际做了什么", "Actual actions"),
]));
const severityOrder = ["critical", "high", "medium", "low", "info"];
const rank = (s?: string) => {
  const i = severityOrder.indexOf(s || "");
  return i < 0 ? severityOrder.length : i;
};

// The host writes titles and reasons in Chinese. They are put into the language
// of the console before anything is folded or drawn.
const written = (graph: Graph): Graph => ({
  ...graph,
  nodes: graph.nodes.map((n) => {
    const title = recordText(n.title);
    return { ...n, title, subtitle: recordText(n.subtitle), lead: title.split(/；|\. /)[0] };
  }),
  edges: graph.edges.map((e) => ({
    ...e,
    relation: recordText(e.relation),
    basis: recordText(e.basis),
  })),
});

// The server draws one node per alert, so a busy host repeats the same source,
// asset or event many times. Folding identical ones (and grouping a long list of
// version risks) keeps the picture readable without dropping any evidence:
// merged nodes carry the union of their evidence references.
// Judgments, receipts and strategies stay per alert because actions bind to one.
function compact(graph: Graph): Graph {
  const folded = new Map<string, Node>();
  const key: Record<string, string> = {};
  for (const n of graph.nodes) {
    const keep = ["judgment", "receipt", "strategy", "inference"].includes(
      n.kind,
    );
    const k = keep ? n.id : `${n.kind}|${n.title}|${n.subtitle}`;
    key[n.id] = k;
    const have = folded.get(k);
    if (!have) {
      folded.set(k, {
        ...n,
        id: k,
        count: 1,
        evidence_ids: [...n.evidence_ids],
      });
      continue;
    }
    have.count = (have.count || 1) + 1;
    for (const id of n.evidence_ids)
      if (!have.evidence_ids.includes(id)) have.evidence_ids.push(id);
    if (rank(n.severity) < rank(have.severity)) have.severity = n.severity;
  }
  const risks = [...folded.values()].filter((n) => n.kind === "vulnerability");
  const grouped = new Set<string>();
  const groupId = "vulnerability|group";
  if (risks.length > GROUP_VULNERABILITIES_OVER) {
    risks.sort((a, b) => rank(a.severity) - rank(b.severity));
    const evidence = [...new Set(risks.flatMap((r) => r.evidence_ids))];
    const group: Node = {
      ...risks[0],
      id: groupId,
      title: tr("已知弱点 ×{0}", "Known weaknesses ×{0}", risks.length),
      subtitle: tr("{0} 等", "{0} and others", risks
        .slice(0, 2)
        .map((r) => r.title)
        .join(tr("、", ", "))),
      count: risks.length,
      evidence_ids: evidence,
      facts: {
        merged: risks.map(
          (r): Folded => ({
            title: r.title,
            subtitle: r.subtitle,
            severity: r.severity,
          }),
        ),
      },
    };
    for (const r of risks) {
      folded.delete(r.id);
      grouped.add(r.id);
    }
    folded.set(groupId, group);
  }
  const final = (id: string) =>
    grouped.has(key[id]) ? groupId : key[id];
  const edges = new Map<string, Edge>();
  for (const e of graph.edges) {
    const source = final(e.source);
    const target = final(e.target);
    if (!source || !target || source === target) continue;
    const k = `${source}|${target}|${e.relation}`;
    const have = edges.get(k);
    if (!have) {
      edges.set(k, { ...e, id: k, source, target });
    } else {
      for (const id of e.evidence_ids)
        if (!have.evidence_ids.includes(id)) have.evidence_ids.push(id);
    }
  }
  return { ...graph, nodes: [...folded.values()], edges: [...edges.values()] };
}

// One sentence for a single engagement, built only from the nodes on screen.
function Story({ graph }: { graph: Graph }) {
  const first = (kind: string) => graph.nodes.find((n) => n.kind === kind);
  const source = first("source");
  const event = first("event");
  const asset = first("asset");
  const judgment = first("judgment");
  const risks = graph.nodes
    .filter((n) => n.kind === "vulnerability")
    .reduce((sum, n) => sum + (n.count || 1), 0);
  const plans = graph.nodes.filter((n) => n.kind === "strategy");
  const done = graph.nodes.filter((n) => n.kind === "receipt").length;
  if (!source || !event) return null;
  return (
    <p className="story">
      <b className="who">{source.title}</b>
      {tr("", ": ")}{event.lead?.replace(/[.。]$/, "")}
      {asset && (
        <>
          {tr("，碰到了服务 ", ". Service reached: ")}<b className="svc">{asset.title}</b>{tr("（", " (")}
          <span className="mono">{asset.subtitle}</span>{tr("）", ")")}
        </>
      )}
      {risks > 0 && (
        <>
          {tr("，该服务有 ", " with ")}<b className="weak">{tr("{0} 项已知弱点", "{0} known weaknesses", risks)}</b>
        </>
      )}
      {judgment?.severity && (
        <>
          {tr("。系统判定为 ", ". Assessment: ")}<Pill level={judgment.severity} />
        </>
      )}
      {plans.length > 0 && (
        <>
          {tr("，建议 ", ". Recommendation: ")}{plans.map((p) => p.title).join(tr("、", ", "))}
        </>
      )}
      {tr("。", ". ")}{done ? tr("已执行 {0} 项处置。", "{0} actions taken.", done) : tr("尚未执行处置。", "No actions taken yet.")}
    </p>
  );
}

export function ChainPage({ api, revision, openAlert, act }: Props) {
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const [reviewStatus, setReviewStatus] = useState("open");
  const [focus, setFocus] = useState(
    () => sessionStorage.getItem("dh-graph-alert") || "",
  );
  const [picked, setPicked] = useState("");
  const [hover, setHover] = useState("");
  const [edgeId, setEdgeId] = useState("");
  // A phone is too narrow to read nodes, so it opens on the evidence list.
  const [mode, setMode] = useState(() =>
    window.matchMedia("(max-width: 700px)").matches ? "list" : "graph",
  );
  useEffect(() => {
    const focusAlert = (event: Event) =>
      setFocus((event as CustomEvent<string>).detail);
    addEventListener("dh-graph-focus", focusAlert);
    return () => removeEventListener("dh-graph-focus", focusAlert);
  }, []);
  const [view, setView] = useState({ x: 24, y: 38, scale: 0.7 });
  const [moves, setMoves] = useState<Record<string, { x: number; y: number }>>(
    {},
  );
  const host = useRef<HTMLDivElement>(null);
  const didDrag = useRef(false);
  const drag = useRef<
    | {
        pointer: number;
        x: number;
        y: number;
        baseX: number;
        baseY: number;
        node?: string;
      }
    | undefined
  >(undefined);
  // A focused alert is shown whatever its review state, so a handled event can
  // still be traced end to end.
  const { data: raw, error } = useResource<Graph>(
    api,
    `/api/v1/graph?q=${encodeURIComponent(query)}&alert_id=${encodeURIComponent(focus)}&status=${focus ? "" : reviewStatus}`,
    revision,
  );
  const language = useLanguage();
  const data = useMemo(() => (raw ? compact(written(raw)) : undefined), [raw, language]);
  const catalog = useCatalog(api, revision);
  const story = useResource<{ available: boolean; alert_id?: string }>(
    api,
    "/api/v1/engagement",
    revision,
  );
  const storyId = story.data?.available ? story.data.alert_id || "" : "";
  const settled = useRef(false);
  // Open on the latest engagement: one chain reads as a story, the whole host
  // as a map. Someone who chose the overview, or arrived from an alert, keeps it.
  useEffect(() => {
    if (settled.current || !story.data) return;
    settled.current = true;
    if (!focus && storyId && !sessionStorage.getItem("dh-graph-all"))
      setFocus(storyId);
  }, [story.data, storyId, focus]);
  const scope = (id: string) => {
    setFocus(id);
    if (id) {
      sessionStorage.setItem("dh-graph-alert", id);
      sessionStorage.removeItem("dh-graph-all");
    } else {
      sessionStorage.removeItem("dh-graph-alert");
      sessionStorage.setItem("dh-graph-all", "1");
    }
  };
  useEffect(() => {
    const t = setTimeout(() => setQuery(q), 250);
    return () => clearTimeout(t);
  }, [q]);
  const model = useMemo(() => {
    const counts = Array(7).fill(0);
    for (const n of data?.nodes || []) counts[n.column]++;
    const used = columns.map((_, i) => i).filter((i) => counts[i] > 0);
    const maxRows = Math.max(1, ...counts);
    const lanes = Array(7).fill(0);
    const positions: Record<string, { x: number; y: number }> = {};
    for (const n of data?.nodes || []) {
      const row = lanes[n.column]++;
      positions[n.id] = moves[n.id] || {
        x: used.indexOf(n.column) * PITCH + 30,
        // Shorter columns sit centered against the tallest, so a single chain
        // reads as one line rather than a staircase.
        y: 70 + ((maxRows - counts[n.column]) * ROW) / 2 + row * ROW,
      };
    }
    return {
      positions,
      width: Math.max(1, used.length) * PITCH + 50,
      columns: used,
      height: Math.max(380, maxRows * ROW + 110),
    };
  }, [data, moves]);
  // Everything upstream and downstream of the node under the pointer: the
  // rest of the graph dims, so one path can be followed through a busy picture.
  const lit = useMemo(() => {
    const start = hover || picked;
    if (!start || !data) return undefined;
    const forward = new Map<string, string[]>();
    const backward = new Map<string, string[]>();
    for (const e of data.edges) {
      forward.set(e.source, [...(forward.get(e.source) || []), e.target]);
      backward.set(e.target, [...(backward.get(e.target) || []), e.source]);
    }
    const seen = new Set([start]);
    for (const next of [forward, backward]) {
      const stack = [start];
      while (stack.length) {
        for (const id of next.get(stack.pop()!) || [])
          if (!seen.has(id)) {
            seen.add(id);
            stack.push(id);
          }
      }
    }
    return seen;
  }, [hover, picked, data]);
  const fit = (all = true) => {
    const width = host.current?.clientWidth || 1100;
    const height = host.current?.clientHeight || 620;
    const byWidth = (width - 40) / model.width;
    const scale = all
      ? Math.max(0.18, Math.min(1, byWidth, (height - 70) / model.height))
      : Math.max(0.6, Math.min(1, byWidth));
    setView({
      x: 16,
      y: all ? Math.max(24, (height - model.height * scale) / 2) : 40,
      scale,
    });
  };
  useEffect(() => {
    setMoves({});
    setPicked("");
    setEdgeId("");
  }, [focus, query, reviewStatus]);
  useEffect(() => {
    if (data) fit((data.nodes.length || 0) <= READABLE_NODES);
  }, [focus, query, reviewStatus, !!data]);
  const node = data?.nodes.find((n) => n.id === picked);
  const folded = (node?.facts.merged as Folded[] | undefined) || undefined;
  const actionKind =
    node?.kind === "strategy"
      ? catalog.data?.items.find((s) => String(s.id) === node.entity_id)
          ?.action_kinds[0]
      : undefined;
  const connection = data?.edges.find((e) => e.id === edgeId);
  const associated = node?.alert_id;
  const detail = useResource<Detail>(
    api,
    associated ? `/api/v1/alerts/${encodeURIComponent(associated)}` : "",
    revision,
  );
  const zoom = (factor: number) =>
    setView((v) => ({
      ...v,
      scale: Math.min(1.6, Math.max(0.15, v.scale * factor)),
    }));
  const start = (e: React.PointerEvent, nodeId?: string) => {
    if (e.button !== 0) return;
    const pos = nodeId ? model.positions[nodeId] : view;
    didDrag.current = false;
    drag.current = {
      pointer: e.pointerId,
      x: e.clientX,
      y: e.clientY,
      baseX: pos.x,
      baseY: pos.y,
      node: nodeId,
    };
    e.currentTarget.setPointerCapture(e.pointerId);
    e.stopPropagation();
  };
  const bigGraph = (data?.nodes.length || 0) > READABLE_NODES;
  return (
    <>
      <PageTitle
        title={tr("攻防关系图", "Incident graph")}
        subtitle={tr("把线索、风险和动作放在同一张图上。每条关联都保留依据。", "Explore signals, risks and actions together. Every link retains its evidence.")}
      >
        <span className="graph-live">
          <i />
          {tr("证据水位 ", "Evidence coverage ")}{data?.watermark || 0}
        </span>
      </PageTitle>
      <ErrorBox message={error} />
      <div className="graph-toolbar">
        <div className="segmented" role="group" aria-label={tr("范围", "Scope")}>
          <button
            className={focus ? "active" : ""}
            disabled={!storyId && !focus}
            onClick={() => scope(focus || storyId)}
          >
            {tr("本场攻防", "This incident")}
          </button>
          <button className={!focus ? "active" : ""} onClick={() => scope("")}>
            {tr("全景", "All activity")}
          </button>
        </div>
        <label className="graph-search">
          <MagnifyingGlassIcon size={16} />
          <input
            aria-label={tr("搜索关系图", "Search graph")}
            placeholder={tr("搜索来源、事件或摘要…", "Search source, event or summary…")}
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
        </label>
        {!focus && (
          <select
            aria-label={tr("处理状态", "Review status")}
            value={reviewStatus}
            onChange={(e) => setReviewStatus(e.target.value)}
          >
            <option value="open">{tr("待处理", "Inbox")}</option>
            <option value="">{tr("全部状态", "All states")}</option>
            <option value="resolved">{tr("已处理", "Resolved")}</option>
            <option value="false_positive">{tr("误报", "False positive")}</option>
            <option value="suppressed">{tr("已忽略", "Suppressed")}</option>
          </select>
        )}
        <div className="segmented push" role="group" aria-label={tr("视图", "View")}>
          <button
            className={mode === "graph" ? "active" : ""}
            onClick={() => setMode("graph")}
          >
            <GraphIcon />
            {tr("关系图", "Graph")}
          </button>
          <button
            className={mode === "list" ? "active" : ""}
            onClick={() => setMode("list")}
          >
            <ListBulletsIcon />
            {tr("证据列表", "Evidence list")}
          </button>
        </div>
      </div>
      <p className="graph-summary">
        {focus ? tr("聚焦单场事件", "Focus on incident") : tr("主机活动全景", "Host activity")}{tr(" · 展示", " · Showing ")}{" "}
        {data?.shown_alerts || 0} / {tr("{0} 条告警", "{0} alerts", data?.total_alerts || 0)}
        {data && data.nodes.length < (raw?.nodes.length || 0)
          ? tr(" · 已合并 {0} 个重复节点", " · {0} duplicate nodes merged", (raw?.nodes.length || 0) - data.nodes.length)
          : ""}
      </p>
      {focus && data && <Story graph={data} />}
      {!data?.nodes.length ? (
        <Empty
          title={tr("暂无匹配关系", "No matching links")}
          detail={tr("调整筛选，或等待采集器保存事件证据。", "Adjust filters or wait for the collector to retain evidence.")}
        />
      ) : mode === "list" ? (
        <div className="graph-evidence-list">
          {data.nodes.map((n) => (
            <button key={n.id} onClick={() => setPicked(n.id)}>
              <Pill>{names[n.kind]}</Pill>
              <strong>{n.title}</strong>
              <small>
                {states[n.state]} · {tr("{0} 条引用", "{0} references", n.evidence_ids.length)}
                {n.count && n.count > 1 ? ` · ×${n.count}` : ""}
              </small>
              <ArrowRightIcon />
            </button>
          ))}
        </div>
      ) : (
        <div
          ref={host}
          className="evidence-canvas"
          style={{ height: Math.min(780, Math.max(420, model.height * 0.72 + 150)) }}
          tabIndex={0}
          aria-label={tr("可缩放拖动的攻防关系图", "Zoomable, draggable incident graph")}
          onKeyDown={(e) => {
            if (e.target !== e.currentTarget) return;
            const keys: Record<string, [number, number]> = {
              ArrowLeft: [40, 0],
              ArrowRight: [-40, 0],
              ArrowUp: [0, 40],
              ArrowDown: [0, -40],
            };
            const delta = keys[e.key];
            if (delta) {
              e.preventDefault();
              setView((v) => ({ ...v, x: v.x + delta[0], y: v.y + delta[1] }));
            } else if (e.key === "+" || e.key === "=") {
              e.preventDefault();
              zoom(1.2);
            } else if (e.key === "-") {
              e.preventDefault();
              zoom(1 / 1.2);
            }
          }}
          onPointerDown={(e) => {
            if (e.target === e.currentTarget) start(e);
          }}
          onPointerMove={(e) => {
            const d = drag.current;
            if (!d || d.pointer !== e.pointerId) return;
            const enlarged = Number(getComputedStyle(document.documentElement).zoom) || 1;
            const dx = (e.clientX - d.x) / enlarged,
              dy = (e.clientY - d.y) / enlarged;
            if (Math.abs(dx) + Math.abs(dy) > 4) didDrag.current = true;
            if (d.node)
              setMoves((m) => ({
                ...m,
                [d.node!]: {
                  x: d.baseX + dx / view.scale,
                  y: d.baseY + dy / view.scale,
                },
              }));
            else setView((v) => ({ ...v, x: d.baseX + dx, y: d.baseY + dy }));
          }}
          onPointerUp={() => {
            drag.current = undefined;
          }}
          onPointerCancel={() => {
            drag.current = undefined;
          }}
        >
          <div className="graph-legend">
            {[
              "source",
              "event",
              "asset",
              "vulnerability",
              "judgment",
              "strategy",
              "receipt",
              "inference",
            ].map((k) => (
              <span key={k}>
                <i className={`legend-dot ${k}`} />
                {names[k]}
              </span>
            ))}
            <em>{tr("实线是采集到的事实，虚线是系统推断的关联", "Solid lines show collected facts. Dashed lines show inferred links.")}</em>
          </div>
          <div
            className="graph-world"
            style={{
              width: model.width,
              height: model.height,
              transform: `translate(${view.x}px, ${view.y}px) scale(${view.scale})`,
            }}
          >
            {model.columns.map((column, i) => (
              <div
                key={column}
                className="graph-column-label"
                style={{ left: i * PITCH + 30 }}
              >
                <b>{String(column + 1).padStart(2, "0")}</b>
                {columns[column]}
              </div>
            ))}
            <svg
              className={`graph-lines ${lit ? "tracing" : ""}`}
              width={model.width}
              height={model.height}
              aria-label={tr("关联连线", "Links")}
            >
              <defs>
                <marker
                  id="graph-arrow"
                  markerWidth="8"
                  markerHeight="8"
                  refX="7"
                  refY="4"
                  orient="auto"
                >
                  <path d="M0,0 L8,4 L0,8" fill="context-stroke" />
                </marker>
              </defs>
              {data.edges.map((e) => {
                const a = model.positions[e.source],
                  b = model.positions[e.target];
                if (!a || !b) return null;
                const x1 = a.x + NODE_W,
                  y1 = a.y + NODE_H / 2,
                  x2 = b.x,
                  y2 = b.y + NODE_H / 2;
                const bend = Math.max(40, Math.abs(x2 - x1) / 2);
                const onPath =
                  !!lit && lit.has(e.source) && lit.has(e.target);
                return (
                  <g
                    key={e.id}
                    className={`graph-edge ${e.state} ${edgeId === e.id ? "selected" : ""} ${onPath ? "lit" : ""}`}
                    role="button"
                    tabIndex={0}
                    aria-label={`${e.relation}${tr("：", ": ")}${e.basis}`}
                    onClick={() => {
                      setEdgeId(e.id);
                      setPicked("");
                    }}
                    onKeyDown={(ev) => {
                      if (ev.key === "Enter" || ev.key === " ") {
                        ev.preventDefault();
                        setEdgeId(e.id);
                        setPicked("");
                      }
                    }}
                  >
                    <path
                      className="hit"
                      d={`M${x1},${y1} C${x1 + bend},${y1} ${x2 - bend},${y2} ${x2},${y2}`}
                    />
                    <path
                      className="line"
                      d={`M${x1},${y1} C${x1 + bend},${y1} ${x2 - bend},${y2} ${x2},${y2}`}
                      markerEnd="url(#graph-arrow)"
                    />
                    <text
                      x={(x1 + x2) / 2}
                      y={(y1 + y2) / 2 - 8}
                      textAnchor="middle"
                    >
                      {e.relation}
                    </text>
                  </g>
                );
              })}
            </svg>
            {data.nodes.map((n) => (
              <button
                key={n.id}
                className={`evidence-node ${n.kind} ${n.state} ${picked === n.id ? "selected" : ""} ${lit && !lit.has(n.id) ? "dim" : ""}`}
                style={{
                  left: model.positions[n.id].x,
                  top: model.positions[n.id].y,
                  width: NODE_W,
                  height: NODE_H,
                }}
                onPointerEnter={() => setHover(n.id)}
                onPointerLeave={() => setHover("")}
                onFocus={() => setHover(n.id)}
                onBlur={() => setHover("")}
                onPointerDown={(e) => start(e, n.id)}
                onClick={() => {
                  if (didDrag.current) {
                    didDrag.current = false;
                    return;
                  }
                  setPicked(n.id);
                  setEdgeId("");
                }}
              >
                <span className="node-top">
                  <span>{names[n.kind]}</span>
                  {n.state === "inferred" && <small>{tr("模型推测", "Model inference")}</small>}
                </span>
                <strong title={n.title}>{n.title || names[n.kind]}</strong>
                <span className="node-subtitle">{n.subtitle}</span>
                <span className="node-bottom">
                  {n.severity ? (
                    <Pill level={n.severity} />
                  ) : (
                    <small>{tr("{0} 条引用", "{0} references", n.evidence_ids.length)}</small>
                  )}
                  {n.count && n.count > 1 && n.kind !== "vulnerability" && (
                    <b className="fold">×{n.count}</b>
                  )}
                  <span>{tr("依据 ↗", "Evidence ↗")}</span>
                </span>
              </button>
            ))}
          </div>
          <div className="graph-controls">
            <button aria-label={tr("放大关系图", "Zoom in")} onClick={() => zoom(1.2)}>
              <PlusIcon />
            </button>
            <span>{Math.round(view.scale * 100)}%</span>
            <button aria-label={tr("缩小关系图", "Zoom out")} onClick={() => zoom(1 / 1.2)}>
              <MinusIcon />
            </button>
            <button aria-label={tr("适应画布", "Fit to view")} onClick={() => fit()}>
              <ArrowsOutIcon />
            </button>
          </div>
          {bigGraph && (
            <svg
              className="graph-minimap"
              viewBox={`0 0 ${model.width} ${model.height}`}
              role="button"
              tabIndex={0}
              aria-label={tr("关系图缩略导航，点击定位，按回车适应画布", "Graph minimap. Click to navigate, press Enter to fit.")}
              onKeyDown={(e) => {
                if (e.key === "Enter") fit();
              }}
              onClick={(e) => {
                const matrix = e.currentTarget.getScreenCTM();
                if (!matrix) return;
                const point = new DOMPoint(
                  e.clientX,
                  e.clientY,
                ).matrixTransform(matrix.inverse());
                const { x, y } = point;
                setView((v) => ({
                  ...v,
                  x: (host.current?.clientWidth || 1100) / 2 - x * v.scale,
                  y: (host.current?.clientHeight || 620) / 2 - y * v.scale,
                }));
              }}
            >
              {data.nodes.map((n) => (
                <rect
                  key={n.id}
                  x={model.positions[n.id].x}
                  y={model.positions[n.id].y}
                  width={NODE_W}
                  height={NODE_H}
                  className={n.kind}
                />
              ))}
              <rect
                className="minimap-viewport"
                x={-view.x / view.scale}
                y={-view.y / view.scale}
                width={(host.current?.clientWidth || 1100) / view.scale}
                height={(host.current?.clientHeight || 620) / view.scale}
              />
            </svg>
          )}
          <span className="graph-help">
            {tr("悬停高亮完整链路 · 拖动 / 方向键平移 · 点击查看依据", "Hover to highlight · Drag or use arrows to pan · Select for evidence")}
          </span>
        </div>
      )}
      <p className="chart-note">
        {tr("{0} 条引用证据已轮转；", "{0} references rotated out. ", data?.missing_evidence || 0)}
        {data?.omitted_events || 0}{" "}
        {tr("条保留事件在图中折叠。完整记录可在原始告警查看。图中关联不等于已确认失陷。", " retained events collapsed. See Raw alerts for the full record. A link does not prove compromise.")}
      </p>
      <Modal
        open={!!node || !!connection}
        onOpenChange={(v) => {
          if (!v) {
            setPicked("");
            setEdgeId("");
          }
        }}
        title={connection ? tr("关联依据", "Link evidence") : tr("节点证据", "Node evidence")}
        description={tr("按保存的身份、时间和证据引用核对关联。", "Check links against saved identities, times and evidence references.")}
        drawer
      >
        <div className="drawer-body form-stack">
          {connection ? (
            <>
              <Pill>{states[connection.state]}</Pill>
              <h2>{connection.relation}</h2>
              <p>{connection.basis}</p>
              <h3>{tr("引用证据", "Evidence references")}</h3>
              {connection.evidence_ids.map((id) => (
                <code key={id} className="wrap-anywhere">
                  {id}
                </code>
              ))}
            </>
          ) : (
            node && (
              <>
                <Pill level={node.state === "inferred" ? "medium" : "info"}>
                  {states[node.state]} · {names[node.kind]}
                </Pill>
                <h2>{node.title}</h2>
                <p>{node.subtitle}</p>
                {node.count && node.count > 1 && !folded && (
                  <p className="muted">
                    {tr("已把 ", "Merged ")}{tr("{0} 个相同节点合并显示，引用证据取并集。", "{0} identical nodes and combined their evidence.", node.count)}
                  </p>
                )}
                {node.kind === "strategy" && (
                  <p>
                    {recordText(
                      catalog.data?.items.find(
                        (s) => String(s.id) === node.entity_id,
                      )?.recovery,
                    )}
                  </p>
                )}
                {folded && (
                  <ul className="folded-list">
                    {folded.map((f) => (
                      <li key={`${f.title}|${f.subtitle}`}>
                        <div>
                          <strong>{f.title}</strong>
                          <small>{f.subtitle}</small>
                        </div>
                        {f.severity && <Pill level={f.severity} />}
                      </li>
                    ))}
                  </ul>
                )}
                <h3>{tr("引用证据", "Evidence references")}</h3>
                {node.evidence_ids.map((id) => (
                  <code key={id} className="wrap-anywhere">
                    {id}
                  </code>
                ))}
                {!folded && (
                  <details>
                    <summary>{tr("采集与判断记录", "Collection and assessment")}</summary>
                    <pre className="evidence-json">
                      {JSON.stringify(node.facts, null, 2)}
                    </pre>
                  </details>
                )}
                {node.alert_id && (
                  <div className="graph-detail-actions">
                    <button
                      className="btn subtle"
                      onClick={() => openAlert(node.alert_id!)}
                    >
                      {tr("查看事件详情", "Event details")}
                    </button>
                    <button
                      className="btn subtle"
                      onClick={() => {
                        scope(node.alert_id!);
                        setPicked("");
                      }}
                    >
                      {tr("聚焦此事件", "Focus on this incident")}
                    </button>
                    {actionKind && (
                      <button
                        className="btn primary"
                        disabled={catalog.data?.read_only}
                        onClick={() =>
                          act({
                            kind: actionKind,
                            source: detail.data?.alert.source || "",
                            alert_id: node.alert_id,
                            asset_id: detail.data?.correlation?.assets[0]?.id,
                          })
                        }
                      >
                        {actionKind === "block"
                          ? tr("预览来源限制", "Preview source restrictions")
                          : tr("预览端口限制", "Preview port restrictions")}
                      </button>
                    )}
                  </div>
                )}
              </>
            )
          )}
        </div>
      </Modal>
    </>
  );
}
