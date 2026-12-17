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
const NODE_H = 112;
const PITCH = 248;
const ROW = 134;
// More than this many version risks collapse into one node; the drawer lists
// them all, so nothing is hidden, only grouped.
const GROUP_VULNERABILITIES_OVER = 3;
// Past this size the whole graph no longer reads at once, so keep the node
// text legible and let pan or the minimap reach the rest.
const READABLE_NODES = 26;
const names: Record<string, string> = {
  source: "来源",
  event: "行为",
  asset: "服务",
  vulnerability: "弱点",
  inference: "AI 推断",
  judgment: "系统判断",
  strategy: "应对建议",
  receipt: "执行结果",
};
const states: Record<string, string> = {
  observed: "采集事实",
  assessment: "规则关联",
  suggested: "候选动作",
  recorded: "执行记录",
  inferred: "模型推测",
};
// Each column answers one plain question, read left to right.
const columns = [
  "谁来了",
  "做了什么",
  "碰到哪个服务",
  "服务有什么弱点",
  "系统怎么判断",
  "可以怎么应对",
  "实际做了什么",
];
const severityOrder = ["critical", "high", "medium", "low", "info"];
const rank = (s?: string) => {
  const i = severityOrder.indexOf(s || "");
  return i < 0 ? severityOrder.length : i;
};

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
      title: `已知弱点 ×${risks.length}`,
      subtitle: `${risks
        .slice(0, 2)
        .map((r) => r.title)
        .join("、")} 等`,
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
      {event.title.split("；")[0]}
      {asset && (
        <>
          ，碰到了服务 <b className="svc">{asset.title}</b>（
          <span className="mono">{asset.subtitle}</span>）
        </>
      )}
      {risks > 0 && (
        <>
          ，该服务有 <b className="weak">{risks} 项已知弱点</b>
        </>
      )}
      {judgment?.severity && (
        <>
          。系统判定为 <Pill level={judgment.severity} />
        </>
      )}
      {plans.length > 0 && (
        <>
          ，建议 {plans.map((p) => p.title).join("、")}
        </>
      )}
      。{done ? `已执行 ${done} 项处置。` : "尚未执行处置。"}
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
  const data = useMemo(() => (raw ? compact(raw) : undefined), [raw]);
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
        title="攻防关系图"
        subtitle="把线索、风险和动作放在同一张图上。每条关联都保留依据。"
      >
        <span className="graph-live">
          <i />
          证据水位 {data?.watermark || 0}
        </span>
      </PageTitle>
      <ErrorBox message={error} />
      <div className="graph-toolbar">
        <div className="segmented" role="group" aria-label="范围">
          <button
            className={focus ? "active" : ""}
            disabled={!storyId && !focus}
            onClick={() => scope(focus || storyId)}
          >
            本场攻防
          </button>
          <button className={!focus ? "active" : ""} onClick={() => scope("")}>
            全景
          </button>
        </div>
        <label className="graph-search">
          <MagnifyingGlassIcon size={16} />
          <input
            aria-label="搜索关系图"
            placeholder="搜索来源、事件或摘要…"
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
        </label>
        {!focus && (
          <select
            aria-label="处理状态"
            value={reviewStatus}
            onChange={(e) => setReviewStatus(e.target.value)}
          >
            <option value="open">待处理</option>
            <option value="">全部状态</option>
            <option value="resolved">已处理</option>
            <option value="false_positive">误报</option>
            <option value="suppressed">已忽略</option>
          </select>
        )}
        <div className="segmented push" role="group" aria-label="视图">
          <button
            className={mode === "graph" ? "active" : ""}
            onClick={() => setMode("graph")}
          >
            <GraphIcon />
            关系图
          </button>
          <button
            className={mode === "list" ? "active" : ""}
            onClick={() => setMode("list")}
          >
            <ListBulletsIcon />
            证据列表
          </button>
        </div>
      </div>
      <p className="graph-summary">
        {focus ? "聚焦单场事件" : "主机活动全景"} · 展示{" "}
        {data?.shown_alerts || 0} / {data?.total_alerts || 0} 条告警
        {data && data.nodes.length < (raw?.nodes.length || 0)
          ? ` · 已合并 ${(raw?.nodes.length || 0) - data.nodes.length} 个重复节点`
          : ""}
      </p>
      {focus && data && <Story graph={data} />}
      {!data?.nodes.length ? (
        <Empty
          title="暂无匹配关系"
          detail="调整筛选，或等待采集器保存事件证据。"
        />
      ) : mode === "list" ? (
        <div className="graph-evidence-list">
          {data.nodes.map((n) => (
            <button key={n.id} onClick={() => setPicked(n.id)}>
              <Pill>{names[n.kind]}</Pill>
              <strong>{n.title}</strong>
              <small>
                {states[n.state]} · {n.evidence_ids.length} 条引用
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
          aria-label="可缩放拖动的攻防关系图"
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
            <em>实线是采集到的事实，虚线是系统推断的关联</em>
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
              aria-label="关联连线"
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
                    aria-label={`${e.relation}：${e.basis}`}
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
                  {n.state === "inferred" && <small>模型推测</small>}
                </span>
                <strong title={n.title}>{n.title || names[n.kind]}</strong>
                <span className="node-subtitle">{n.subtitle}</span>
                <span className="node-bottom">
                  {n.severity ? (
                    <Pill level={n.severity} />
                  ) : (
                    <small>{n.evidence_ids.length} 条引用</small>
                  )}
                  {n.count && n.count > 1 && n.kind !== "vulnerability" && (
                    <b className="fold">×{n.count}</b>
                  )}
                  <span>依据 ↗</span>
                </span>
              </button>
            ))}
          </div>
          <div className="graph-controls">
            <button aria-label="放大关系图" onClick={() => zoom(1.2)}>
              <PlusIcon />
            </button>
            <span>{Math.round(view.scale * 100)}%</span>
            <button aria-label="缩小关系图" onClick={() => zoom(1 / 1.2)}>
              <MinusIcon />
            </button>
            <button aria-label="适应画布" onClick={() => fit()}>
              <ArrowsOutIcon />
            </button>
          </div>
          {bigGraph && (
            <svg
              className="graph-minimap"
              viewBox={`0 0 ${model.width} ${model.height}`}
              role="button"
              tabIndex={0}
              aria-label="关系图缩略导航，点击定位，按回车适应画布"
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
            悬停高亮完整链路 · 拖动 / 方向键平移 · 点击查看依据
          </span>
        </div>
      )}
      <p className="chart-note">
        {data?.missing_evidence || 0} 条引用证据已轮转；
        {data?.omitted_events || 0}{" "}
        条保留事件在图中折叠。完整记录可在原始告警查看。图中关联不等于已确认失陷。
      </p>
      <Modal
        open={!!node || !!connection}
        onOpenChange={(v) => {
          if (!v) {
            setPicked("");
            setEdgeId("");
          }
        }}
        title={connection ? "关联依据" : "节点证据"}
        description="按保存的身份、时间和证据引用核对关联。"
        drawer
      >
        <div className="drawer-body form-stack">
          {connection ? (
            <>
              <Pill>{states[connection.state]}</Pill>
              <h2>{connection.relation}</h2>
              <p>{connection.basis}</p>
              <h3>引用证据</h3>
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
                    已把 {node.count} 个相同节点合并显示，引用证据取并集。
                  </p>
                )}
                {node.kind === "strategy" && (
                  <p>
                    {
                      catalog.data?.items.find(
                        (s) => String(s.id) === node.entity_id,
                      )?.recovery
                    }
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
                <h3>引用证据</h3>
                {node.evidence_ids.map((id) => (
                  <code key={id} className="wrap-anywhere">
                    {id}
                  </code>
                ))}
                {!folded && (
                  <details>
                    <summary>采集与判断记录</summary>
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
                      查看事件详情
                    </button>
                    <button
                      className="btn subtle"
                      onClick={() => {
                        scope(node.alert_id!);
                        setPicked("");
                      }}
                    >
                      聚焦此事件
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
                          ? "预览来源限制"
                          : "预览端口限制"}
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
