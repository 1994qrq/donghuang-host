import { tr, labelsForUI } from "./language";
import { recordText } from "./record-text";
import { useEffect, useState } from "react";
import {
  ArrowDownIcon,
  ArrowUpIcon,
  ArrowsClockwiseIcon,
  CheckCircleIcon,
  PlusIcon,
  TrashIcon,
  WarningCircleIcon,
  XIcon,
} from "@phosphor-icons/react";
import type { API } from "./api";
import { useResource } from "./api";
import { Empty, ErrorBox, Modal, PageTitle, Panel, time } from "./components";
import type { Config, ModelProfile } from "./types";
import { protocols, protocolLabel, endpointProtocol, requestEndpoint, switchEndpoint, testTimeout, type ModelProtocol } from "./model-protocols";
import { ModelReasoning, reasoningLabel, type Catalog, type ProbeResult } from "./model-reasoning";

type Health = {
  state: "ok" | "degraded" | "cooling" | "unknown";
  failures: number;
  cooldown_until?: string;
  last_error?: string;
  last_ok?: string;
};
type ModelView = ModelProfile & {
  key_source: "stored" | "env" | "missing";
  key_hint?: string;
  health: Health;
  purposes: string[];
};
type Purpose = {
  id: "assets" | "vulnerabilities" | "analysis";
  name: string;
  chain: string[];
  active?: string;
  model?: string;
  state: string;
  fallback: boolean;
  inherited?: boolean;
};
type Usage = {
  profile: string;
  purpose: string;
  calls: number;
  ok: number;
  errors: number;
  tokens_in: number;
  tokens_out: number;
  avg_latency_ms: number;
  last_call: string;
  requests?: number;
  usage_unknown?: number;
};
type Call = {
  time: string;
  profile: string;
  purpose: string;
  model: string;
  reasoning?: ModelProfile["reasoning"];
  reasoning_tokens?: number;
  ok: boolean;
  kind?: string;
  error?: string;
  latency_ms: number;
  tokens_in: number;
  tokens_out: number;
  attempts?: number;
  usage_reported?: boolean;
};
type Overview = {
  legacy: boolean;
  allow_evidence_export: boolean;
  no_investigation?: boolean;
  models: ModelView[];
  routes: { assets: string[] | null; vulnerabilities: string[] | null; analysis?: string[] | null };
  purposes: Purpose[];
  usage: Usage[];
  recent: Call[];
  since: string;
  revision: number;
  replay: boolean;
};
type TestResult = {
  ok: boolean;
  latency_ms?: number;
  model?: string;
  reply?: string;
  error?: string;
  kind?: string;
  attempts?: number;
  usage_reported?: boolean;
  model_responded?: boolean;
};

const purposeText: Record<string, string> = labelsForUI(() => ({
  assets: tr("资产画像", "Asset profiling"),
  vulnerabilities: tr("漏洞分析", "Vulnerability analysis"),
  analysis: tr("AI 解析", "AI analysis"),
}));
const purposeHelp: Record<string, string> = labelsForUI(() => ({
  assets: tr("识别未知监听服务是什么。结果只作参考，不用于漏洞匹配或处置授权。", "Identify unknown listeners. Results are advisory and cannot authorise actions or determine vulnerability matches."),
  vulnerabilities: tr("判断一条安全公告是否真的影响这台主机的版本和运行条件。", "Check whether an advisory applies to this host’s version and runtime conditions."),
  analysis: tr("「AI 解析」对话：结合告警证据和实时状态给出分析与建议。未单独设置时沿用漏洞分析的模型。", "AI analysis uses alert evidence and current status to suggest next steps. By default it shares the vulnerability analysis model."),
}));
const stateText: Record<string, string> = labelsForUI(() => ({
  ready: tr("正常服务", "Healthy"),
  not_configured: tr("未指定模型", "No model selected"),
  key_missing: tr("缺少密钥", "Missing key"),
  cooling: tr("全部熔断冷却中", "All models cooling down"),
  awaiting_consent: tr("等待外发授权", "Sharing consent required"),
}));
const healthText: Record<string, string> = labelsForUI(() => ({
  ok: tr("正常", "Healthy"),
  degraded: tr("近期失败", "Recent failure"),
  cooling: tr("已熔断", "Circuit open"),
  half_open: tr("等待连通性复核", "Awaiting connection check"),
  unknown: tr("尚未调用", "No calls yet"),
}));
const kindText: Record<string, string> = labelsForUI(() => ({
  hard: tr("密钥 / 余额 / 地址错误", "Key, balance or endpoint error"),
  transient: tr("超时或服务端错误", "Timeout or server error"),
  request: tr("请求被拒绝", "Request rejected"),
  output: tr("模型输出不合格", "Invalid model output"),
  refused: tr("模型以内容安全为由拒绝回答", "Model declined on safety grounds"),
}));
// Loopback HTTP is always allowed; any other plain-HTTP address needs the
// operator's explicit opt-in because the key travels unencrypted.
const plainHTTP = (endpoint: string) => {
  try {
    const u = new URL(endpoint);
    return u.protocol === "http:" && !["localhost", "127.0.0.1", "[::1]"].includes(u.hostname) && !u.hostname.startsWith("127.");
  } catch {
    return false;
  }
};
const blank = (): ModelProfile => ({
  id: "",
  name: "",
  enabled: true,
  protocol: "openai_chat",
  endpoint: "",
  model: "",
  key_env: "",
  timeout_ms: 60000,
  per_minute: 6,
});
const slug = (name: string, taken: string[]) => {
  let base =
    name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 24) || "model";
  if (!/^[a-z0-9]/.test(base)) base = "m-" + base;
  let id = base;
  for (let i = 2; taken.includes(id); i++) id = `${base}-${i}`;
  return id;
};

function TestLine({ result }: { result?: TestResult }) {
  if (!result) return null;
  return result.ok ? (
    <div className="test-line ok" role="status">
      <CheckCircleIcon size={18} weight="fill" />
      <div>
        <strong>
          {tr("连接成功 · ", "Connected · ")}{result.latency_ms} ms · {result.model}
          {!!result.attempts && result.attempts > 1 && tr(" · {0} 次请求尝试", " · {0} request attempts", result.attempts)}
        </strong>
        {result.reply && <p>{tr("模型回复：", "Model response: ")}{result.reply}</p>}
      </div>
    </div>
  ) : (
    <div className="test-line bad" role="alert">
      <WarningCircleIcon size={18} weight="fill" />
      <div>
        <strong>
          {result.model_responded ? tr("接口已响应，结果未通过校验", "Endpoint responded, validation failed") : tr("连接失败", "Connection failed ")}{result.kind ? ` · ${kindText[result.kind] || result.kind}` : ""}
        </strong>
        <p>{recordText(result.error)}</p>
      </div>
    </div>
  );
}

function ModelCard({
  m,
  busy,
  locked,
  onEdit,
  onTest,
  onReset,
  test,
}: {
  m: ModelView;
  busy: boolean;
  locked: boolean;
  onEdit: () => void;
  onTest: () => void;
  onReset: () => void;
  test?: TestResult;
}) {
  const h = m.health;
  return (
    <article className={`model-card ${m.enabled ? "" : "off"} ${h.state}`}>
      <header>
        <span className={`health-dot ${h.state}`} />
        <div>
          <h3>{m.name}</h3>
          <code>{m.model || tr("未填写模型名", "Model name missing")}</code>
        </div>
        <span className={`health-tag ${h.state}`}>
          {m.enabled ? healthText[h.state] : tr("已停用", "Disabled")}
        </span>
      </header>
      <dl>
        <div>
          <dt>{tr("协议", "Protocol")}</dt>
          <dd>{protocolLabel(m.protocol)}</dd>
        </div>
        <div><dt>{tr("推理等级", "Reasoning effort")}</dt><dd>{reasoningLabel(m.reasoning)}</dd></div>
        <div>
          <dt>{tr("接口", "Endpoint")}</dt>
          <dd className="mono" title={m.endpoint}>
            {m.endpoint.replace(/^https?:\/\//, "") || "—"}
          </dd>
        </div>
        <div>
          <dt>{tr("密钥", "Key")}</dt>
          <dd className={m.key_source === "missing" ? "warn" : ""}>
            {m.key_source === "stored"
              ? tr("已保存 {0}", "Saved {0}", m.key_hint || "")
              : m.key_source === "env"
                ? tr("环境变量 {0}", "Environment variable {0}", m.key_env)
                : tr("未设置", "Not set")}
          </dd>
        </div>
        <div>
          <dt>{tr("用途", "Task")}</dt>
          <dd>
            {m.purposes.length
              ? m.purposes.map((p) => purposeText[p]).join(tr("、", ", "))
              : tr("未分配", "Unassigned")}
          </dd>
        </div>
        <div>
          <dt>{tr("限额", "Quota")}</dt>
          <dd>
            {m.per_minute}{tr(" 次/分 · 超时 ", "/min · Timeout ")}{tr("{0} 秒", "{0} seconds", Math.round(m.timeout_ms / 1000))}
          </dd>
        </div>
      </dl>
      {plainHTTP(m.endpoint) && (
        <p className="card-alert soft">{tr("明文 HTTP：密钥和证据不加密传输", "Plain HTTP sends keys and evidence unencrypted")}</p>
      )}
      {h.state === "cooling" && (
        <p className="card-alert">
          {tr("冷却到 ", "Cooling down until ")}{time(h.cooldown_until)}{tr("：", ": ")}{recordText(h.last_error)}
        </p>
      )}
      {h.state === "degraded" && (
        <p className="card-alert soft">
          {tr("连续失败 ", "Consecutive failures: ")}{tr("{0} 次：", "{0} times: ", h.failures)}{recordText(h.last_error)}
        </p>
      )}
      <TestLine result={test} />
      <footer>
        <button className="btn subtle" onClick={onTest} disabled={locked}>
          {busy ? tr("测试中…", "Testing…") : tr("测试连接", "Test connection")}
        </button>
        {h.state === "cooling" && (
          <button className="btn subtle" onClick={onReset}>
            <ArrowsClockwiseIcon />
            {tr("解除熔断", "Reset circuit")}
          </button>
        )}
        <button className="btn subtle push" onClick={onEdit} disabled={locked}>
          {tr("编辑", "Edit")}
        </button>
      </footer>
    </article>
  );
}

function ModelForm({
  api,
  initial,
  saved,
  view,
  taken,
  onClose,
  onSave,
  onDelete,
  askConsent,
}: {
  api: API;
  initial: ModelProfile;
  saved: boolean;
  view?: ModelView;
  taken: string[];
  onClose: () => void;
  onSave: (m: ModelProfile, key: string, consent: boolean) => Promise<void>;
  onDelete?: () => Promise<void>;
  askConsent: boolean;
}) {
  const [m, setM] = useState(initial);
  const [consent, setConsent] = useState(false);
  const [key, setKey] = useState("");
  const [catalog, setCatalog] = useState<Catalog>();
  const models = catalog?.models || [];
  const [reasoningResult, setReasoningResult] = useState<ProbeResult>();
  const [protocolChosen, setProtocolChosen] = useState(saved);
  const [test, setTest] = useState<TestResult>();
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const set = (patch: Partial<ModelProfile>) => {
    const next = { ...m, ...patch };
    if ("protocol" in patch && next.protocol !== m.protocol && next.reasoning?.adaptive) {
      next.reasoning = { effort: next.reasoning.effort };
    }
    setM(next);
    setTest(undefined);
    setReasoningResult(undefined);
    if ("protocol" in patch || "endpoint" in patch || "key_env" in patch || "allow_http" in patch) setCatalog(undefined);
  };
  let preview = "", endpointError = "";
  if (m.endpoint) {
    try { preview = requestEndpoint(m.endpoint, m.protocol); }
    catch (e) { endpointError = e instanceof Error ? e.message : tr("接口地址无效", "Invalid endpoint"); }
  }
  const legacyBaseChanged = saved && !m.protocol && m.endpoint.trim() !== initial.endpoint.trim() && endpointProtocol(m.endpoint) !== "openai_chat";
  if (legacyBaseChanged) endpointError = tr("旧配置地址已改变，请先选择一种标准协议；选择后将使用该协议的标准请求参数。", "The legacy endpoint changed. Choose a standard protocol to use its request parameters.");
  const probe = {
    profile: saved ? m.id : "",
    protocol: m.protocol || "",
    endpoint: m.endpoint,
    model: m.model,
    reasoning: m.reasoning,
    key_env: m.key_env || "",
    key,
    timeout_ms: m.timeout_ms,
    allow_http: !!m.allow_http,
  };
  const fetchCatalog = async () => {
    setError(""); setBusy("catalog"); setCatalog(undefined);
    try {
      const r = await api<Catalog>("/api/v1/ai/catalog", { method: "POST", timeoutMs: 40000, body: JSON.stringify({ ...probe, reasoning: undefined }) });
      setCatalog(r);
      if (!r.models.length) setError(tr("接口返回的模型列表为空；可以手工填写模型名和推理等级", "Empty model list. Enter the model name and reasoning level manually."));
    } catch (e) { setError((e as Error).message); }
    finally { setBusy(""); }
  };
  const probeReasoning = async () => {
    setError(""); setBusy("reasoning"); setReasoningResult(undefined);
    try {
      setReasoningResult(await api<ProbeResult>("/api/v1/ai/reasoning/probe", { method: "POST", timeoutMs: testTimeout(m.timeout_ms), body: JSON.stringify(probe) }));
    } catch (e) { setReasoningResult({ state: "unknown", detail: (e as Error).message }); }
    finally { setBusy(""); }
  };
  return (
    <form
      className="drawer-body form-stack model-form"
      onSubmit={async (e) => {
        e.preventDefault();
        if (endpointError) { setError(endpointError); return; }
        setError("");
        setBusy("save");
        try {
          const id = m.id || slug(m.name, taken);
          // Keep the same identity even if the server commits but its reply is
          // lost. A manual retry must not create a second profile.
          setM({ ...m, id });
          await onSave({ ...m, id }, key, consent);
        } catch (e) {
          setError((e as Error).message);
        } finally {
          setBusy("");
        }
      }}
    >
      <fieldset className="form-stack model-fields" disabled={busy !== ""} aria-label={tr("模型接口设置", "Model connection")}>
      <label>
        {tr("名称", "Name")}
        <input
          required
          maxLength={64}
          value={m.name}
          placeholder={tr("例如：DeepSeek 主力", "e.g. DeepSeek primary")}
          onChange={(e) => set({ name: e.target.value })}
        />
      </label>
      <label>
        {tr("接口协议", "API protocol")}
        <select
          value={m.protocol || ""}
          onChange={(e) => {
            const protocol = e.target.value as ModelProtocol | "";
            setProtocolChosen(true);
            set({ protocol, endpoint: !protocol && saved && !initial.protocol ? initial.endpoint : switchEndpoint(m.endpoint, protocol) });
          }}
        >
          {!initial.protocol && saved && <option value="">{tr("OpenAI Chat（保留旧配置参数）", "OpenAI Chat (keep legacy parameters)")}</option>}
          {protocols.map((p) => <option key={p.value} value={p.value}>{p.label}</option>)}
        </select>
        <small className="help">{tr("按服务商提供的 API 协议选择，模型品牌不决定协议。旧配置只改名称时，原地址和请求参数保持不变。", "Choose the API protocol specified by your provider. Renaming a legacy entry keeps its endpoint and parameters.")}</small>
      </label>
      <label>
        {tr("接口地址", "Endpoint URL")}
        <input
          required
          value={m.endpoint}
          placeholder={m.protocol === "anthropic" ? "https://api.anthropic.com" : "https://api.example.com/v1"}
          onChange={(e) => {
            const endpoint = e.target.value.trim();
            const inferred = !protocolChosen ? endpointProtocol(endpoint) : undefined;
            set({ endpoint, ...(inferred ? { protocol: inferred } : {}) });
          }}
        />
        <small className="help">
          {tr("可填写基础地址（例如 …/v1），也可粘贴完整接口地址。系统按协议补全路径，保留代理前缀，不会重复追加。带 api-version 等查询参数的 Azure 专用入口不适用。", "Enter a base URL such as …/v1 or a full endpoint. The protocol path is added once, preserving proxy prefixes. Azure URLs requiring query parameters such as api-version are unsupported.")}
        </small>
        {preview && !endpointError && <small className="help">{tr("实际请求地址：", "Request URL: ")}<code className="model-endpoint-preview">{preview}</code></small>}
        {endpointError && <small className="warn" role="alert">{endpointError}</small>}
      </label>
      {plainHTTP(m.endpoint) && (
        <label className="check insecure-check">
          <input
            type="checkbox"
            checked={!!m.allow_http}
            onChange={(e) => set({ allow_http: e.target.checked })}
          />
          <span>
            {tr("允许明文 HTTP", "Allow plain HTTP")}
            <small className="help">
              {tr("密钥和发送给模型的脱敏证据会不加密传输，同一网络里的人可以看到。只建议用于可信内网。", "The key and redacted evidence travel unencrypted and may be visible to others on the network. Use only on a trusted private network.")}
            </small>
          </span>
        </label>
      )}
      <label>
        {tr("密钥", "Key")}
        <input
          type="password"
          autoComplete="off"
          value={key}
          placeholder={
            view?.key_source === "stored"
              ? tr("已保存（{0}），留空保持不变", "Saved ({0}). Leave blank to keep.", view.key_hint)
              : tr("粘贴 API Key", "Paste API key")
          }
          onChange={(e) => {
            setKey(e.target.value);
            setTest(undefined);
            setCatalog(undefined);
            setReasoningResult(undefined);
          }}
        />
        <small className="help">
          {tr("只写不读：保存到主机私有文件（仅 root 可读），不写入配置文件，页面只显示末 4 位。", "Write only. Stored in a private root-only host file, outside the configuration. Only the last four characters are shown.")}
        </small>
      </label>
      <label>
        {tr("模型名", "Model ID")}
        <div className="input-row">
          <input
            required
            list="model-catalog"
            value={m.model}
            placeholder="deepseek-chat"
            onChange={(e) => set({ model: e.target.value.trim() })}
          />
          <button
            type="button"
            className="btn subtle"
            disabled={!m.endpoint || !!endpointError || busy !== ""}
            onClick={fetchCatalog}
          >
            {busy === "catalog" ? tr("读取中…", "Loading…") : tr("获取列表", "List models")}
          </button>
        </div>
        <datalist id="model-catalog">
          {models.map((id) => (
            <option key={id} value={id} />
          ))}
        </datalist>
        {models.length > 0 && (
          <small className="help">{tr("已读取 ", "Loaded ")}{tr("{0} 个模型，可选择或直接填写模型名。", "{0} models. Select one or enter an ID. ", models.length)}{catalog?.truncated && tr("列表尚未全部读取，不在列表中的模型也可手工填写。", "List incomplete. You can enter other model IDs manually.")}</small>
        )}
      </label>
      <ModelReasoning key={m.protocol || "legacy"} model={m} catalog={catalog} result={reasoningResult} busy={busy} canFetch={!!m.endpoint && !endpointError}
        onChange={reasoning => set({ reasoning })} onFetch={fetchCatalog} onProbe={probeReasoning} />
      <div className="form-pair">
        <label>
          {tr("每分钟最多调用", "Max calls per minute")}
          <input
            type="number"
            min={1}
            max={600}
            value={m.per_minute}
            onChange={(e) => set({ per_minute: Number(e.target.value) })}
          />
        </label>
        <label>
          {tr("单次超时（秒）", "Request timeout (seconds)")}
          <input
            type="number"
            min={1}
            max={120}
            value={Math.round(m.timeout_ms / 1000)}
            onChange={(e) => set({ timeout_ms: Number(e.target.value) * 1000 })}
          />
        </label>
      </div>
      <details>
        <summary>{tr("高级：从环境变量读取密钥", "Advanced: read key from environment")}</summary>
        <label>
          {tr("环境变量名", "Variable name")}
          <input
            value={m.key_env || ""}
            placeholder="DONGHUANG_LLM_KEY"
            onChange={(e) => set({ key_env: e.target.value.trim() })}
          />
          <small className="help">
            {tr("由 systemd 私有 EnvironmentFile 注入。页面保存的密钥优先于环境变量。", "Supplied by a private systemd EnvironmentFile. A key saved here takes precedence.")}
          </small>
        </label>
      </details>
      <label className="check">
        <input
          type="checkbox"
          checked={m.enabled}
          onChange={(e) => set({ enabled: e.target.checked })}
        />
        {tr("启用此模型", "Enable this model")}
      </label>
      {askConsent && (
        <label className="check consent-check">
          <input
            type="checkbox"
            checked={consent}
            onChange={(e) => setConsent(e.target.checked)}
          />
          <span>
            {tr("同时允许发送脱敏证据，并把此模型分配给资产画像和漏洞分析", "Also allow redacted evidence sharing and assign to asset profiling and vulnerability analysis")}
            <small className="help">
              {tr("不勾选也能保存，模型只是不被调用。外发内容可在页面下方「数据外发」查看。", "You can save without enabling calls. See Data sharing below for what is sent.")}
            </small>
          </span>
        </label>
      )}
      </fieldset>
      <TestLine result={test} />
      <ErrorBox message={error} />
      <div className="dialog-actions">
        {onDelete && (
          <button
            type="button"
            className="btn subtle danger-text"
            disabled={busy !== ""}
            onClick={async () => {
              setBusy("delete");
              try {
                await onDelete();
              } catch (e) {
                setError((e as Error).message);
                setBusy("");
              }
            }}
          >
            <TrashIcon />
            {tr("删除", "Delete")}
          </button>
        )}
        <button
          type="button"
          className="btn subtle push"
          disabled={!m.endpoint || !m.model || !!endpointError || busy !== ""}
          onClick={async () => {
            setBusy("test");
            try {
              setTest(
                await api<TestResult>("/api/v1/ai/test", {
                  method: "POST",
                  timeoutMs: testTimeout(m.timeout_ms),
                  body: JSON.stringify(probe),
                }),
              );
            } catch (e) {
              setTest({ ok: false, error: (e as Error).message });
            } finally {
              setBusy("");
            }
          }}
        >
          {busy === "test" ? tr("测试中…", "Testing…") : tr("测试连接", "Test connection")}
        </button>
        <button type="button" className="btn subtle" onClick={onClose} disabled={busy === "save"}>
          {tr("取消", "Cancel")}
        </button>
        <button className="btn primary" disabled={!!endpointError || busy !== ""}>
          {busy === "save" ? tr("保存中…", "Saving…") : tr("保存", "Save")}
        </button>
      </div>
    </form>
  );
}

function Chain({
  purpose,
  models,
  onChange,
}: {
  purpose: Purpose;
  models: ModelView[];
  onChange: (chain: string[]) => void;
}) {
  const chain = purpose.chain;
  const unused = models.filter((m) => !chain.includes(m.id));
  const name = (id: string) => models.find((m) => m.id === id)?.name || id;
  const move = (i: number, d: number) => {
    const next = [...chain];
    [next[i], next[i + d]] = [next[i + d], next[i]];
    onChange(next);
  };
  return (
    <section className={`route ${purpose.state}`}>
      <header>
        <div>
          <h3>{recordText(purpose.name)}</h3>
          <p>{purposeHelp[purpose.id]}</p>
          {purpose.inherited && (
            <p className="route-inherit">{tr("未单独设置，当前沿用「漏洞分析」的模型；调整这里的顺序或增删模型即可单独指定。", "Inherits the vulnerability analysis model. Reorder, add or remove models here to override it.")}</p>
          )}
        </div>
        <span className={`route-state ${purpose.state}`}>
          {purpose.state === "ready"
            ? purpose.fallback
              ? tr("备用接管 · {0}", "Fallback active · {0}", name(purpose.active || ""))
              : tr("正常 · {0}", "Healthy · {0}", name(purpose.active || ""))
            : stateText[purpose.state] || purpose.state}
        </span>
      </header>
      <ol>
        {chain.map((id, i) => {
          const m = models.find((x) => x.id === id);
          return (
            <li key={id} className={purpose.active === id ? "serving" : ""}>
              <b>{i === 0 ? tr("主用", "Primary") : tr("备用 {0}", "Fallback {0}", i)}</b>
              <span className={`health-dot ${m?.enabled ? m.health.state : "off"}`} />
              <strong>{name(id)}</strong>
              <code>{m?.model}</code>
              <div className="route-tools">
                <button
                  type="button"
                  className="icon-btn"
                  aria-label={tr("上移", "Move up")}
                  disabled={i === 0}
                  onClick={() => move(i, -1)}
                >
                  <ArrowUpIcon size={16} />
                </button>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label={tr("下移", "Move down")}
                  disabled={i === chain.length - 1}
                  onClick={() => move(i, 1)}
                >
                  <ArrowDownIcon size={16} />
                </button>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label={tr("移出", "Remove")}
                  onClick={() => onChange(chain.filter((x) => x !== id))}
                >
                  <XIcon size={16} />
                </button>
              </div>
            </li>
          );
        })}
        {!chain.length && <li className="route-empty">{tr("尚未指定模型，此用途不会调用 AI。", "No model assigned. AI is off for this task.")}</li>}
      </ol>
      {unused.length > 0 && (
        <select
          aria-label={tr("为{0}添加模型", "Add a model for {0}", recordText(purpose.name))}
          value=""
          onChange={(e) => e.target.value && onChange([...chain, e.target.value])}
        >
          <option value="">{tr("＋ 添加", "＋ Add ")}{chain.length ? tr("备用", "Fallback") : ""}{tr("模型…", " Model…")}</option>
          {unused.map((m) => (
            <option key={m.id} value={m.id}>
              {m.name} · {m.model}
            </option>
          ))}
        </select>
      )}
    </section>
  );
}

export function AIPage({ api, revision, refresh }: { api: API; revision: number; refresh: () => void }) {
  const { data, error } = useResource<Overview>(api, "/api/v1/ai", revision);
  const config = useResource<{ config: Config; revision: number }>(api, "/api/config", revision);
  const [editing, setEditing] = useState<{ model: ModelProfile; saved: boolean } | null>(null);
  const [tests, setTests] = useState<Record<string, TestResult>>({});
  const [testing, setTesting] = useState("");
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState("");
  const [problem, setProblem] = useState("");
  // A card's old connection test is not evidence for a newly saved model.
  useEffect(() => { setTests({}); }, [data?.revision]);
  useEffect(() => {
    if (!notice) return;
    const t = setTimeout(() => setNotice(""), 5000);
    return () => clearTimeout(t);
  }, [notice]);
  if (!data || !config.data) {
    return (
      <>
        <PageTitle title={tr("AI 模型", "AI models")} subtitle={tr("配置模型、分配用途、查看调用情况。", "Configure models, assign tasks and review usage.")} />
        <ErrorBox message={error || config.error} />
        {!error && !config.error && <div className="loading">{tr("正在读取模型配置…", "Loading model settings…")}</div>}
      </>
    );
  }
  const models = data.models;
  // Saves always write the explicit list form; a legacy single model becomes
  // the "primary" profile with both purposes routed to it.
  const save = async (patch: {
    models?: ModelProfile[];
    routes?: { assets: string[]; vulnerabilities: string[]; analysis?: string[] };
    allow_evidence_export?: boolean;
    no_investigation?: boolean;
  }) => {
    const current = config.data!.config;
    const nextModels = (patch.models ?? models).map((m) => ({
      id: m.id,
      name: m.name,
      enabled: m.enabled,
      protocol: m.protocol || undefined,
      endpoint: m.endpoint,
      model: m.model,
      reasoning: m.reasoning,
      key_env: m.key_env || undefined,
      timeout_ms: m.timeout_ms,
      per_minute: m.per_minute,
      allow_http: plainHTTP(m.endpoint) ? !!m.allow_http : undefined,
    }));
    const routes = patch.routes ?? {
      assets: data.routes.assets || [],
      vulnerabilities: data.routes.vulnerabilities || [],
      analysis: data.routes.analysis || [],
    };
    const ids = nextModels.map((m) => m.id);
    const body: Config = {
      ...current,
      ai: {
        allow_evidence_export: patch.allow_evidence_export ?? data.allow_evidence_export,
        no_investigation: (patch.no_investigation ?? data.no_investigation) || undefined,
        llm: { enabled: false, endpoint: "", model: "", key_env: "", timeout_ms: 0, per_minute: 0 },
        models: nextModels,
        routes: {
          assets: routes.assets.filter((id) => ids.includes(id)),
          vulnerabilities: routes.vulnerabilities.filter((id) => ids.includes(id)),
          analysis: (routes.analysis || []).filter((id) => ids.includes(id)),
        },
      },
    };
    await api("/api/config", {
      method: "PUT",
      headers: { "If-Match": String(config.data!.revision) },
      body: JSON.stringify(body),
    });
  };
  const run = async (task: () => Promise<void>, done: string) => {
    setProblem("");
    try {
      await task();
      setNotice(done);
      refresh();
    } catch (e) {
      setProblem((e as Error).message);
    }
  };
  const usage = data.usage;
  const total = usage.reduce(
    (s, u) => ({
      calls: s.calls + u.calls,
      ok: s.ok + u.ok,
      tin: s.tin + u.tokens_in,
      tout: s.tout + u.tokens_out,
      requests: s.requests + (u.requests ?? u.calls),
      unknown: s.unknown + (u.usage_unknown || 0),
    }),
    { calls: 0, ok: 0, tin: 0, tout: 0, requests: 0, unknown: 0 },
  );
  const name = (id: string) => models.find((m) => m.id === id)?.name || id;
  return (
    <>
      <PageTitle title={tr("AI 模型", "AI models")} subtitle={tr("配置接口协议和模型、分配用途、查看调用情况。实际修复由管理员确认或自主授权范围内的执行器完成。", "Choose protocols and models, assign tasks and review usage. Repairs require administrator confirmation or a scoped, authorised executor.")}>
        <button
          className="btn primary"
          disabled={data.replay || models.length >= 8}
          onClick={() => setEditing({ model: blank(), saved: false })}
        >
          <PlusIcon />
          {tr("添加模型", "Add model")}
        </button>
      </PageTitle>
      {data.legacy && (
        <div className="legacy-note">
          {tr("当前沿用旧版单模型配置，已显示为「主模型」并同时服务两个用途。任何修改保存后会转为新的多模型格式。", "Legacy single-model setup. The primary serves both tasks. Saving any changes converts to the multi-model format.")}
        </div>
      )}
      <ErrorBox message={problem} />
      {notice && (
        <p className="success-note" role="status">
          <CheckCircleIcon />
          {notice}
        </p>
      )}
      <div className="ai-strip">
        {data.purposes.map((p) => (
          <div key={p.id} className={`ai-strip-item ${p.state} ${p.fallback ? "fallback" : ""}`}>
            <small>{recordText(p.name)}</small>
            <strong>{p.state === "ready" ? name(p.active || "") : stateText[p.state] || p.state}</strong>
            <span>{p.state === "ready" ? (p.fallback ? tr("主用不可用，备用接管中", "Primary unavailable, fallback active") : p.model) : tr("此用途暂不调用 AI", "AI disabled for this task")}</span>
          </div>
        ))}
        <div className="ai-strip-item">
          <small>{tr("本次运行调用", "Calls since startup")}</small>
          <strong>{total.calls.toLocaleString()}</strong>
          <span>
            {tr("成功 ", "Succeeded ")}{total.ok}{tr(" · 失败 ", " · Failed ")}{total.calls - total.ok}
            {tr(" · HTTP 尝试 {0}", " · {0} HTTP attempts", total.requests)}
          </span>
        </div>
        <div className="ai-strip-item">
          <small>{total.unknown ? tr("已上报 Token（不完整）", "Reported tokens (partial)") : tr("Token", "Tokens")}</small>
          <strong>{(total.tin + total.tout).toLocaleString()}</strong>
          <span>
            {tr("输入 ", "Input ")}{total.tin.toLocaleString()}{tr(" · 输出 ", " · Output ")}{total.tout.toLocaleString()}
            {!!total.unknown && tr(" · {0} 次未上报用量", " · Usage missing for {0} calls", total.unknown)}
          </span>
        </div>
      </div>

      <div className="cols ai-cols">
        <Panel title={tr("模型", "Models")}>
          <div className="panel-body">
            {models.length ? (
              <div className="model-grid">
                {models.map((m) => (
                  <ModelCard
                    key={m.id}
                    m={m}
                    busy={testing === m.id}
                    locked={testing !== ""}
                    test={tests[m.id]}
                    onEdit={() => setEditing({ model: m, saved: true })}
                    onReset={() =>
                      run(
                        () => api("/api/v1/ai/reset", { method: "POST", body: JSON.stringify({ profile: m.id }) }),
                        tr("已解除 {0} 的熔断", "Circuit reset for {0}", m.name),
                      )
                    }
                    onTest={async () => {
                      setTesting(m.id);
                      try {
                        const r = await api<TestResult>("/api/v1/ai/test", {
                          method: "POST",
                          timeoutMs: testTimeout(m.timeout_ms),
                          body: JSON.stringify({ profile: m.id, protocol: m.protocol || "", endpoint: m.endpoint, model: m.model, reasoning: m.reasoning, key_env: m.key_env || "", key: "", timeout_ms: m.timeout_ms, allow_http: !!m.allow_http }),
                        });
                        setTests((t) => ({ ...t, [m.id]: r }));
                        if (r.ok) refresh();
                      } catch (e) {
                        setTests((t) => ({ ...t, [m.id]: { ok: false, error: (e as Error).message } }));
                      } finally {
                        setTesting("");
                      }
                    }}
                  />
                ))}
              </div>
            ) : (
              <Empty title={tr("还没有配置模型", "No models configured")} detail={tr("点右上角「添加模型」，填写接口地址、密钥和模型名，测试通过后保存。", "Choose Add model, enter an endpoint, key and model ID, then test before saving.")}>
                <button className="btn primary" onClick={() => setEditing({ model: blank(), saved: false })}>
                  <PlusIcon />
                  {tr("添加第一个模型", "Add first model")}
                </button>
              </Empty>
            )}
          </div>
        </Panel>

        <Panel title={tr("用途分配", "Task assignment")}>
          <div className="panel-body">
            <p className="help routing-help">
              {tr("每个用途按顺序使用模型：主用不可用（密钥错误、余额不足、连续超时）时自动切到下一个，冷却结束后自动回到主用。", "Models run in priority order. If the primary has an invalid key, insufficient funds or repeated timeouts, the next model takes over. The primary resumes after cooldown.")}
            </p>
            <div className="route-grid">
              {data.purposes.map((p) => (
                <Chain
                  key={p.id}
                  purpose={p}
                  models={models}
                  onChange={(chain) => {
                    const routes = {
                      assets: data.routes.assets || [],
                      vulnerabilities: data.routes.vulnerabilities || [],
                      analysis: data.routes.analysis || [],
                      [p.id]: chain,
                    };
                    if (chain.length > 0 && !data.allow_evidence_export) {
                      setProblem(tr("请先在下方「数据外发」开启授权，再给用途分配模型。", "Enable Data sharing before assigning models."));
                      return;
                    }
                    run(() => save({ routes }), tr("{0}用途链已保存", "Saved model order for {0}", recordText(p.name)));
                  }}
                />
              ))}
            </div>
          </div>
        </Panel>

        <Panel title={tr("数据外发", "Data sharing")}>
          <div className="panel-body consent">
            <label className="switch-row">
              <input
                type="checkbox"
                role="switch"
                checked={data.allow_evidence_export}
                onChange={(e) =>
                  run(
                    () => save({ allow_evidence_export: e.target.checked, ...(e.target.checked ? {} : { routes: { assets: [], vulnerabilities: [], analysis: [] } }) }),
                    e.target.checked ? tr("已允许发送脱敏证据", "Redacted evidence sharing allowed") : tr("已关闭外发，并清空所有用途链", "Sharing disabled and task assignments cleared"),
                  )
                }
              />
              <span>
                <strong>{tr("允许发送脱敏证据到上面配置的模型", "Allow sending redacted evidence to configured models")}</strong>
                <small>
  {tr("资产画像和漏洞分析发送可执行文件名、软件包版本、依赖声明、端口类型和证据引用，不发送原始 IP、PID、UID、绝对路径、日志正文和环境变量。AI 解析对话另外发送这件事的告警证据，IP 和账号名换成代号。关闭后所有用途停止调用 AI。", "Asset and vulnerability analysis send executable names, package versions, dependency declarations, port types and evidence references. They omit raw IPs, PIDs, UIDs, absolute paths, log bodies and environment variables. Chat also sends alert evidence with aliases for addresses and accounts. Disabling this stops AI calls for all tasks.")}
                </small>
              </span>
            </label>
            <label className="switch-row">
              <input
                type="checkbox"
                role="switch"
                checked={!data.no_investigation}
                disabled={!data.allow_evidence_export}
                onChange={(e) =>
                  run(
                    () => save({ no_investigation: !e.target.checked }),
                    e.target.checked ? tr("AI 可以自己核查了", "AI can now inspect evidence") : tr("已关闭：AI 只能看到告警本身", "Off: AI sees only the alert"),
                  )
                }
              />
              <span>
                <strong>{tr("允许 AI 自己查看服务器来核实（只读）", "Allow read-only AI inspection of the host")}</strong>
                <small>
                  {tr("分析一件事时，AI 可以查看相关的文件内容、进程、服务定义、定时任务和登录记录，查清楚再下结论，而不是让你去查。它只能看，不能改动任何东西，也不能执行命令。密码、密钥和令牌会先遮住，存放密钥的文件不会打开，IP 和账号名以代号发送；每次查了什么都列在回答里。关闭后 AI 只能看到告警本身。", "During analysis AI can inspect related files, processes, service definitions, scheduled jobs and login records. It cannot modify the host or run commands through this inspection. Secrets are masked where recognised, key files are excluded and addresses and users use aliases. The answer lists checks. When disabled AI sees only the alert.")}
                </small>
              </span>
            </label>
            <a className="link-btn" href="/api/v1/ai/export-preview" onClick={async (e) => {
              e.preventDefault();
              const preview = await api<unknown>("/api/v1/ai/export-preview");
              const w = window.open("", "_blank");
              if (w) {
                w.document.title = tr("服务器清单预览", "Server inventory preview");
                w.document.body.replaceChildren();
                const pre = w.document.createElement("pre");
                pre.textContent = JSON.stringify(preview, null, 2);
                w.document.body.appendChild(pre);
              }
            }}>
              {tr("预览会发送的服务器清单", "Preview the server inventory that is sent")}
            </a>
          </div>
        </Panel>
      </div>

      <Panel title={tr("调用记录", "Call history")} action={<span className="muted">{tr("自代理启动 ", "Since agent start ")}{time(data.since)}{tr(" 起", " ")}</span>}>
        {usage.length ? (
          <div className="table-wrap">
            <table className="usage-table">
              <thead>
                <tr>
                  <th>{tr("模型", "Model")}</th>
                  <th>{tr("用途", "Task")}</th>
                  <th>{tr("调用", "Calls")}</th>
                  <th>{tr("成功率", "Success rate")}</th>
                  <th>{tr("平均延迟", "Mean latency")}</th>
                  <th>{tr("Token 输入 / 输出", "Input / output tokens")}</th>
                  <th>{tr("最近调用", "Last call")}</th>
                </tr>
              </thead>
              <tbody>
                {usage.map((u) => (
                  <tr key={u.profile + u.purpose}>
                    <td>{name(u.profile)}</td>
                    <td>{purposeText[u.purpose] || u.purpose}</td>
                    <td className="mono">{u.calls}<small className="help">{tr("HTTP 尝试 ", "HTTP attempts ")}{u.requests ?? u.calls}</small></td>
                    <td className={`mono ${u.errors ? "warn" : ""}`}>{Math.round((u.ok / Math.max(1, u.calls)) * 100)}%</td>
                    <td className="mono">{u.avg_latency_ms} ms</td>
                    <td className="mono">
                      {u.tokens_in.toLocaleString()} / {u.tokens_out.toLocaleString()}
                      {!!u.usage_unknown && <small className="help">{tr("另有 ", "Plus ")}{u.usage_unknown}{tr(" 次未上报", " unreported")}</small>}
                    </td>
                    <td className="mono">{time(u.last_call)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Empty title={tr("本次运行还没有调用", "No calls this session")} detail={tr("代理按计划分批调用模型；测试连接不计入用途统计。", "Calls run in scheduled batches. Connection tests are excluded from task statistics.")} />
        )}
        {data.recent.length > 0 && (
          <details className="recent-calls">
            <summary>{tr("最近 ", "Last ")}{tr("{0} 次调用明细", "{0} calls", data.recent.length)}</summary>
            <ol>
              {data.recent.map((c, i) => (
                <li key={i} className={c.ok ? "ok" : "bad"}>
                  <span className="mono">{time(c.time)}</span>
                  <span>{name(c.profile)}<small className="help">{tr("请求设置：", "Request settings: ")}{reasoningLabel(c.reasoning)}{c.reasoning_tokens !== undefined && tr(" · 上报推理 {0} token", " · {0} reasoning tokens reported", c.reasoning_tokens)}</small></span>
                  <span>{purposeText[c.purpose] || c.purpose}</span>
                  <span className="mono">{c.latency_ms} ms</span>
                  <span>{c.ok ? tr("成功 · {0}", "Success · {0}", c.usage_reported === false ? tr("用量未上报", "Usage unavailable") : `${c.tokens_in + c.tokens_out} token`) : `${kindText[c.kind || ""] || tr("失败", "Failed")}${tr("：", ": ")}${recordText(c.error)}`}{(c.attempts || 0) > 1 && tr(" · {0} 次 HTTP 尝试", " · {0} HTTP attempts", c.attempts)}</span>
                </li>
              ))}
            </ol>
          </details>
        )}
      </Panel>

      <Modal
        open={!!editing}
        onOpenChange={(v) => !v && !saving && setEditing(null)}
        title={editing?.saved ? tr("编辑 {0}", "Edit {0}", editing.model.name) : tr("添加模型", "Add model")}
        description={tr("先测试连接，确认能拿到模型回复再保存。", "Test that the model responds before saving.")}
        drawer
      >
        {editing && (
          <ModelForm
            api={api}
            initial={editing.model}
            saved={editing.saved}
            view={models.find((m) => m.id === editing.model.id)}
            taken={models.map((m) => m.id)}
            onClose={() => !saving && setEditing(null)}
            onDelete={
              editing.saved
                ? async () => {
                    const id = editing.model.id;
                    await save({
                      models: models.filter((m) => m.id !== id),
                      routes: {
                        assets: (data.routes.assets || []).filter((x) => x !== id),
                        vulnerabilities: (data.routes.vulnerabilities || []).filter((x) => x !== id),
                        analysis: (data.routes.analysis || []).filter((x) => x !== id),
                      },
                    });
                    await api(`/api/v1/ai/keys/${id}`, { method: "DELETE" }).catch(() => undefined);
                    setEditing(null);
                    setNotice(tr("模型已删除，密钥已清除", "Model removed and key cleared"));
                    refresh();
                  }
                : undefined
            }
            askConsent={!data.allow_evidence_export}
            onSave={async (m, key, consent) => {
              setSaving(true);
              try {
                const exists = models.some((x) => x.id === m.id);
                const nextModels = exists ? models.map((x) => (x.id === m.id ? { ...x, ...m } : x)) : [...models, m];
                // With the operator's explicit consent, an otherwise unrouted
                // model is put to work on both purposes in the same save.
                const assign = consent && !data.allow_evidence_export;
                const empty = !(data.routes.assets || []).length && !(data.routes.vulnerabilities || []).length;
                await save({
                  models: nextModels,
                  ...(assign
                    ? { allow_evidence_export: true, ...(empty ? { routes: { assets: [m.id], vulnerabilities: [m.id] } } : {}) }
                    : {}),
                });
                if (key.trim()) {
                  try {
                    await api(`/api/v1/ai/keys/${m.id}`, { method: "PUT", body: JSON.stringify({ key: key.trim() }) });
                  } catch (e) {
                    throw Error(tr("模型配置已保存，密钥尚未确认保存：{0}。重试会继续保存同一个模型。", "Model settings saved but key storage is unconfirmed: {0}. Retry to continue with the same model.", e instanceof Error ? e.message : tr("写入失败", "Write failed")));
                  }
                }
                setEditing(null);
                setNotice(assign && empty ? tr("模型已保存，已开启外发并分配给两个用途", "Model saved, sharing enabled and both tasks assigned") : tr("模型已保存", "Model saved"));
              } finally {
                setSaving(false);
                // Refresh even after partial or uncertain saves. useResource
                // retains its data while reading; the open form stays intact.
                refresh();
              }
            }}
          />
        )}
      </Modal>
    </>
  );
}
