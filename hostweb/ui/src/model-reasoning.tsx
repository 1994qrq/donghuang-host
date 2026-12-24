import { tr, labelsForUI } from "./language";
import { useState } from "react";
import type { ModelProfile, ReasoningSettings } from "./types";
import { recordText } from "./record-text";

export type Capability = { supported?: boolean; levels?: string[]; unsupported_levels?: string[]; adaptive?: boolean };
export type Catalog = { models: string[]; truncated?: boolean; requests?: number; reasoning?: Record<string, Capability> };
export type ProbeResult = { state: "accepted" | "rejected" | "unknown"; detail: string; requests?: number; reasoning_tokens?: number };

export function reasoningLabel(settings?: ReasoningSettings) {
  return [settings?.effort || tr("服务商默认", "Provider default"), ...(settings?.adaptive ? [tr("自适应思考", "Adaptive thinking")] : [])].join(" · ");
}

const levels = {
  openai: ["none", "minimal", "low", "medium", "high", "xhigh", "max"],
  anthropic: ["low", "medium", "high", "xhigh", "max"],
};
const labels: Record<string, string> = labelsForUI(() => ({ none: tr("无", "None"), minimal: tr("最低", "Minimal"), low: tr("低", "Low"), medium: tr("中", "Medium"), high: tr("高", "High"), xhigh: tr("更高", "Higher"), max: tr("最高", "Maximum") }));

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
  const declaration = !catalog ? tr("点击「获取推理等级」可查看服务商为这个模型列出的档位。", "Select Get reasoning levels for provider options.")
    : !model.model ? tr("已读取目录，输入或选择模型名即可查看。", "Catalogue loaded. Enter or select a model.")
    : !catalog.models.includes(model.model) ? tr("本次目录未列出此模型，仍可手填并探测。", "Model absent from catalogue. Enter manually to test.")
    : cap?.supported === false ? tr("服务商目录声明此模型不支持设置等级。", "Provider lists levels as unsupported.")
    : declared.length ? tr("服务商声明的档位：{0}。", "Provider levels: {0}.", declared.join(tr("、", ", ")))
    : cap?.supported ? tr("服务商声明支持调节等级，但未列出具体档位。", "Adjustable according to provider, but levels unspecified.")
    : unavailable.length ? tr("目录没有列出已支持的档位。", "No supported levels listed.")
    : tr("目录未声明此模型的推理等级；可以选择常见值或手填后探测。", "Reasoning unspecified. Test a standard or custom value.");
  return (
    <div className="form-stack reasoning-settings">
      <label>{tr("推理等级", "Reasoning effort")}
        <select aria-label={tr("推理等级", "Reasoning effort")} value={custom ? ":custom" : effort} onChange={e => {
          const v = e.target.value;
          setManual(v === ":custom");
          onChange({ ...settings, effort: v === ":custom" ? "" : v });
        }}>
          <option value="">{tr("服务商默认（不发送等级）", "Provider default (omit level)")}</option>
          {declared.length > 0 && <optgroup label={tr("服务商声明", "Provider declaration")}>{declared.map(option)}</optgroup>}
          {common.length > 0 && <optgroup label={cap?.supported === false ? tr("目录声明不支持调节 · 仍可手动探测", "Reported unsupported · Manual test available") : tr("协议常见值 · 尚未核实", "Common protocol values · Unverified")}>{common.map(option)}</optgroup>}
          {unavailable.length > 0 && <optgroup label={tr("目录声明不支持的档位", "Reported unsupported levels")}>{unavailable.map(option)}</optgroup>}
          <option value=":custom">{tr("手动填写其他值…", "Other value…")}</option>
        </select>
      </label>
      {custom && <label>{tr("自定义推理等级", "Custom reasoning level")}
        <input aria-label={tr("自定义推理等级", "Custom reasoning level")} value={effort} required maxLength={32} pattern="[A-Za-z][A-Za-z0-9_\-]{0,31}" onChange={e => onChange({ ...settings, effort: e.target.value })} />
        <small className="help">{tr("按服务商文档填写，区分大小写。", "Case sensitive. Follow provider documentation.")}</small>
      </label>}
      {anthropic && <label className="check"><input type="checkbox" checked={!!settings.adaptive} onChange={e => onChange({ ...settings, adaptive: e.target.checked })} />
        <span>{tr("请求自适应思考", "Request adaptive thinking")}<small className="help">{tr("与等级独立。", "Independent of level. ")}{cap?.adaptive === false ? tr("目录声明此模型不支持 adaptive。", "Adaptive mode reported unsupported.") : cap?.adaptive === true ? tr("目录声明此模型支持 adaptive。", "Adaptive mode supported according to catalogue.") : tr("需要模型支持 adaptive；旧模型的固定思考预算不等于推理等级。", "Requires adaptive support. Legacy fixed thinking budgets differ from reasoning levels.")}</small></span>
      </label>}
      <small className="help" role="status">{declaration}{unavailable.length > 0 && tr(" 目录明确不支持：{0}。", " Explicitly unsupported: {0}.", unavailable.join(tr("、", ", ")))}</small>
      <div className="input-row">
        <button type="button" className="btn subtle" disabled={!canFetch || !!busy} onClick={onFetch}>{busy === "catalog" ? tr("读取中…", "Loading…") : tr("获取推理等级", "Get reasoning levels")}</button>
        <button type="button" className="btn subtle" disabled={!canProbe || !!busy} onClick={onProbe}>{busy === "reasoning" ? tr("探测中…", "Testing…") : tr("探测当前设置", "Test current settings")}</button>
      </div>
      {result && <div className={`test-line ${result.state === "accepted" ? "ok" : result.state === "rejected" ? "bad" : ""}`} role="status"><div>
        <strong>{result.state === "accepted" ? tr("请求已接受", "Request accepted") : result.state === "rejected" ? tr("参数被拒绝", "Parameter rejected") : tr("未能判定", "Inconclusive")}</strong>
        <p>{recordText(result.detail)}{result.requests === 0 ? tr(" 未发送请求。", " No request sent.") : result.requests !== undefined && tr(" 本次 {0} 次请求。", " {0} requests in this test.", result.requests)}{result.reasoning_tokens !== undefined ? tr(" 服务商上报 {0} 个推理 token。", " Provider reported {0} reasoning tokens.", result.reasoning_tokens) : result.state === "accepted" ? tr(" 服务商未单独上报推理 token。", " Reasoning tokens not reported separately.") : ""}</p>
      </div></div>}
      <small className="help">{tr("默认不代表没有推理。更高档位可能增加耗时和用量。探测只在点击时发送固定测试题，不含主机数据，也不会保存设置；每次回复上限 2048 token，与连接测试共用每分钟 12 次请求额度。", "Defaults may include reasoning. Higher levels may increase latency and cost. Manual tests send a fixed question without host data or saving settings. Limit: 2,048 tokens per reply and 12 requests/minute shared with connection tests.")}</small>
    </div>
  );
}
