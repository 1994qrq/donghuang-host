import { useState } from "react";
import type { ModelProfile, ReasoningSettings } from "./types";

export type Capability = { supported?: boolean; levels?: string[]; unsupported_levels?: string[]; adaptive?: boolean };
export type Catalog = { models: string[]; truncated?: boolean; requests?: number; reasoning?: Record<string, Capability> };
export type ProbeResult = { state: "accepted" | "rejected" | "unknown"; detail: string; requests?: number; reasoning_tokens?: number };

export function reasoningLabel(settings?: ReasoningSettings) {
  return [settings?.effort || "服务商默认", ...(settings?.adaptive ? ["自适应思考"] : [])].join(" · ");
}

const levels = {
  openai: ["none", "minimal", "low", "medium", "high", "xhigh", "max"],
  anthropic: ["low", "medium", "high", "xhigh", "max"],
};
const labels: Record<string, string> = { none: "无", minimal: "最低", low: "低", medium: "中", high: "高", xhigh: "更高", max: "最高" };

export function ModelReasoning({ model, catalog, result, busy, canFetch, onChange, onFetch, onProbe }: {
  model: ModelProfile; catalog?: Catalog; result?: ProbeResult; busy: string; canFetch: boolean;
  onChange: (s: ReasoningSettings) => void; onFetch: () => void; onProbe: () => void;
}) {
  const [manual, setManual] = useState(false);
  const anthropic = model.protocol === "anthropic";
  const settings = model.reasoning || {};
  const effort = settings.effort || "";
  const cap = catalog?.reasoning && Object.hasOwn(catalog.reasoning, model.model) ? catalog.reasoning[model.model] : undefined;
  const declared = cap?.levels || [];
  const unavailable = cap?.unsupported_levels || [];
  const common = (anthropic ? levels.anthropic : levels.openai).filter(v => !declared.includes(v) && !unavailable.includes(v));
  const custom = manual || (!!effort && !common.includes(effort) && !declared.includes(effort) && !unavailable.includes(effort));
  const canProbe = canFetch && !!model.model && (!!effort || !!settings.adaptive) && (!custom || /^[a-zA-Z][a-zA-Z0-9_-]{0,31}$/.test(effort));
  const option = (v: string) => <option key={v} value={v}>{Object.hasOwn(labels, v) ? `${v} · ${labels[v]}` : v}</option>;
  const declaration = !catalog ? "点击「获取推理等级」可查看服务商为这个模型列出的档位。"
    : !model.model ? "已读取目录，输入或选择模型名即可查看。"
    : !catalog.models.includes(model.model) ? "本次目录未列出此模型，仍可手填并探测。"
    : cap?.supported === false ? "服务商目录声明此模型不支持设置等级。"
    : declared.length ? `服务商声明的档位：${declared.join("、")}。`
    : cap?.supported ? "服务商声明支持调节等级，但未列出具体档位。"
    : unavailable.length ? "目录没有列出已支持的档位。"
    : "目录未声明此模型的推理等级；可以选择常见值或手填后探测。";
  return (
    <div className="form-stack reasoning-settings">
      <label>推理等级
        <select aria-label="推理等级" value={custom ? ":custom" : effort} onChange={e => {
          const v = e.target.value;
          setManual(v === ":custom");
          onChange({ ...settings, effort: v === ":custom" ? "" : v });
        }}>
          <option value="">服务商默认（不发送等级）</option>
          {declared.length > 0 && <optgroup label="服务商声明">{declared.map(option)}</optgroup>}
          {common.length > 0 && <optgroup label={cap?.supported === false ? "目录声明不支持调节 · 仍可手动探测" : "协议常见值 · 尚未核实"}>{common.map(option)}</optgroup>}
          {unavailable.length > 0 && <optgroup label="目录声明不支持的档位">{unavailable.map(option)}</optgroup>}
          <option value=":custom">手动填写其他值…</option>
        </select>
      </label>
      {custom && <label>自定义推理等级
        <input aria-label="自定义推理等级" value={effort} required maxLength={32} pattern="[A-Za-z][A-Za-z0-9_\-]{0,31}" onChange={e => onChange({ ...settings, effort: e.target.value })} />
        <small className="help">按服务商文档填写，区分大小写。</small>
      </label>}
      {anthropic && <label className="check"><input type="checkbox" checked={!!settings.adaptive} onChange={e => onChange({ ...settings, adaptive: e.target.checked })} />
        <span>请求自适应思考<small className="help">与等级独立。{cap?.adaptive === false ? "目录声明此模型不支持 adaptive。" : cap?.adaptive === true ? "目录声明此模型支持 adaptive。" : "需要模型支持 adaptive；旧模型的固定思考预算不等于推理等级。"}</small></span>
      </label>}
      <small className="help" role="status">{declaration}{unavailable.length > 0 && ` 目录明确不支持：${unavailable.join("、")}。`}</small>
      <div className="input-row">
        <button type="button" className="btn subtle" disabled={!canFetch || !!busy} onClick={onFetch}>{busy === "catalog" ? "读取中…" : "获取推理等级"}</button>
        <button type="button" className="btn subtle" disabled={!canProbe || !!busy} onClick={onProbe}>{busy === "reasoning" ? "探测中…" : "探测当前设置"}</button>
      </div>
      {result && <div className={`test-line ${result.state === "accepted" ? "ok" : result.state === "rejected" ? "bad" : ""}`} role="status"><div>
        <strong>{result.state === "accepted" ? "请求已接受" : result.state === "rejected" ? "参数被拒绝" : "未能判定"}</strong>
        <p>{result.detail}{result.requests === 0 ? " 未发送请求。" : result.requests !== undefined && ` 本次 ${result.requests} 次请求。`}{result.reasoning_tokens !== undefined ? ` 服务商上报 ${result.reasoning_tokens} 个推理 token。` : result.state === "accepted" ? " 服务商未单独上报推理 token。" : ""}</p>
      </div></div>}
      <small className="help">默认不代表没有推理。更高档位可能增加耗时和用量。探测只在点击时发送固定测试题，不含主机数据，也不会保存设置；每次回复上限 2048 token，与连接测试共用每分钟 12 次请求额度。</small>
    </div>
  );
}
