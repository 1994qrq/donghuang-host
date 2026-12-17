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

const purposeText: Record<string, string> = {
  assets: "资产画像",
  vulnerabilities: "漏洞分析",
  analysis: "AI 解析",
};
const purposeHelp: Record<string, string> = {
  assets: "识别未知监听服务是什么。结果只作参考，不用于漏洞匹配或处置授权。",
  vulnerabilities: "判断一条安全公告是否真的影响这台主机的版本和运行条件。",
  analysis: "「AI 解析」对话：结合告警证据和实时状态给出分析与建议。未单独设置时沿用漏洞分析的模型。",
};
const stateText: Record<string, string> = {
  ready: "正常服务",
  not_configured: "未指定模型",
  key_missing: "缺少密钥",
  cooling: "全部熔断冷却中",
  awaiting_consent: "等待外发授权",
};
const healthText: Record<string, string> = {
  ok: "正常",
  degraded: "近期失败",
  cooling: "已熔断",
  half_open: "等待连通性复核",
  unknown: "尚未调用",
};
const kindText: Record<string, string> = {
  hard: "密钥 / 余额 / 地址错误",
  transient: "超时或服务端错误",
  request: "请求被拒绝",
  output: "模型输出不合格",
  refused: "模型以内容安全为由拒绝回答",
};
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
          连接成功 · {result.latency_ms} ms · {result.model}
          {!!result.attempts && result.attempts > 1 && ` · ${result.attempts} 次请求尝试`}
        </strong>
        {result.reply && <p>模型回复：{result.reply}</p>}
      </div>
    </div>
  ) : (
    <div className="test-line bad" role="alert">
      <WarningCircleIcon size={18} weight="fill" />
      <div>
        <strong>
          {result.model_responded ? "接口已响应，结果未通过校验" : "连接失败"}{result.kind ? ` · ${kindText[result.kind] || result.kind}` : ""}
        </strong>
        <p>{result.error}</p>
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
          <code>{m.model || "未填写模型名"}</code>
        </div>
        <span className={`health-tag ${h.state}`}>
          {m.enabled ? healthText[h.state] : "已停用"}
        </span>
      </header>
      <dl>
        <div>
          <dt>协议</dt>
          <dd>{protocolLabel(m.protocol)}</dd>
        </div>
        <div><dt>推理等级</dt><dd>{reasoningLabel(m.reasoning)}</dd></div>
        <div>
          <dt>接口</dt>
          <dd className="mono" title={m.endpoint}>
            {m.endpoint.replace(/^https?:\/\//, "") || "—"}
          </dd>
        </div>
        <div>
          <dt>密钥</dt>
          <dd className={m.key_source === "missing" ? "warn" : ""}>
            {m.key_source === "stored"
              ? `已保存 ${m.key_hint || ""}`
              : m.key_source === "env"
                ? `环境变量 ${m.key_env}`
                : "未设置"}
          </dd>
        </div>
        <div>
          <dt>用途</dt>
          <dd>
            {m.purposes.length
              ? m.purposes.map((p) => purposeText[p]).join("、")
              : "未分配"}
          </dd>
        </div>
        <div>
          <dt>限额</dt>
          <dd>
            {m.per_minute} 次/分 · 超时 {Math.round(m.timeout_ms / 1000)} 秒
          </dd>
        </div>
      </dl>
      {plainHTTP(m.endpoint) && (
        <p className="card-alert soft">明文 HTTP：密钥和证据不加密传输</p>
      )}
      {h.state === "cooling" && (
        <p className="card-alert">
          冷却到 {time(h.cooldown_until)}：{h.last_error}
        </p>
      )}
      {h.state === "degraded" && (
        <p className="card-alert soft">
          连续失败 {h.failures} 次：{h.last_error}
        </p>
      )}
      <TestLine result={test} />
      <footer>
        <button className="btn subtle" onClick={onTest} disabled={locked}>
          {busy ? "测试中…" : "测试连接"}
        </button>
        {h.state === "cooling" && (
          <button className="btn subtle" onClick={onReset}>
            <ArrowsClockwiseIcon />
            解除熔断
          </button>
        )}
        <button className="btn subtle push" onClick={onEdit} disabled={locked}>
          编辑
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
    catch (e) { endpointError = e instanceof Error ? e.message : "接口地址无效"; }
  }
  const legacyBaseChanged = saved && !m.protocol && m.endpoint.trim() !== initial.endpoint.trim() && endpointProtocol(m.endpoint) !== "openai_chat";
  if (legacyBaseChanged) endpointError = "旧配置地址已改变，请先选择一种标准协议；选择后将使用该协议的标准请求参数。";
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
      if (!r.models.length) setError("接口返回的模型列表为空；可以手工填写模型名和推理等级");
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
      <fieldset className="form-stack model-fields" disabled={busy !== ""} aria-label="模型接口设置">
      <label>
        名称
        <input
          required
          maxLength={64}
          value={m.name}
          placeholder="例如：DeepSeek 主力"
          onChange={(e) => set({ name: e.target.value })}
        />
      </label>
      <label>
        接口协议
        <select
          value={m.protocol || ""}
          onChange={(e) => {
            const protocol = e.target.value as ModelProtocol | "";
            setProtocolChosen(true);
            set({ protocol, endpoint: !protocol && saved && !initial.protocol ? initial.endpoint : switchEndpoint(m.endpoint, protocol) });
          }}
        >
          {!initial.protocol && saved && <option value="">OpenAI Chat（保留旧配置参数）</option>}
          {protocols.map((p) => <option key={p.value} value={p.value}>{p.label}</option>)}
        </select>
        <small className="help">按服务商提供的 API 协议选择，模型品牌不决定协议。旧配置只改名称时，原地址和请求参数保持不变。</small>
      </label>
      <label>
        接口地址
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
          可填写基础地址（例如 …/v1），也可粘贴完整接口地址。系统按协议补全路径，保留代理前缀，不会重复追加。带 api-version 等查询参数的 Azure 专用入口不适用。
        </small>
        {preview && !endpointError && <small className="help">实际请求地址：<code className="model-endpoint-preview">{preview}</code></small>}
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
            允许明文 HTTP
            <small className="help">
              密钥和发送给模型的脱敏证据会不加密传输，同一网络里的人可以看到。只建议用于可信内网。
            </small>
          </span>
        </label>
      )}
      <label>
        密钥
        <input
          type="password"
          autoComplete="off"
          value={key}
          placeholder={
            view?.key_source === "stored"
              ? `已保存（${view.key_hint}），留空保持不变`
              : "粘贴 API Key"
          }
          onChange={(e) => {
            setKey(e.target.value);
            setTest(undefined);
            setCatalog(undefined);
            setReasoningResult(undefined);
          }}
        />
        <small className="help">
          只写不读：保存到主机私有文件（仅 root 可读），不写入配置文件，页面只显示末 4 位。
        </small>
      </label>
      <label>
        模型名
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
            {busy === "catalog" ? "读取中…" : "获取列表"}
          </button>
        </div>
        <datalist id="model-catalog">
          {models.map((id) => (
            <option key={id} value={id} />
          ))}
        </datalist>
        {models.length > 0 && (
          <small className="help">已读取 {models.length} 个模型，可选择或直接填写模型名。{catalog?.truncated && "列表尚未全部读取，不在列表中的模型也可手工填写。"}</small>
        )}
      </label>
      <ModelReasoning key={m.protocol || "legacy"} model={m} catalog={catalog} result={reasoningResult} busy={busy} canFetch={!!m.endpoint && !endpointError}
        onChange={reasoning => set({ reasoning })} onFetch={fetchCatalog} onProbe={probeReasoning} />
      <div className="form-pair">
        <label>
          每分钟最多调用
          <input
            type="number"
            min={1}
            max={600}
            value={m.per_minute}
            onChange={(e) => set({ per_minute: Number(e.target.value) })}
          />
        </label>
        <label>
          单次超时（秒）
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
        <summary>高级：从环境变量读取密钥</summary>
        <label>
          环境变量名
          <input
            value={m.key_env || ""}
            placeholder="DONGHUANG_LLM_KEY"
            onChange={(e) => set({ key_env: e.target.value.trim() })}
          />
          <small className="help">
            由 systemd 私有 EnvironmentFile 注入。页面保存的密钥优先于环境变量。
          </small>
        </label>
      </details>
      <label className="check">
        <input
          type="checkbox"
          checked={m.enabled}
          onChange={(e) => set({ enabled: e.target.checked })}
        />
        启用此模型
      </label>
      {askConsent && (
        <label className="check consent-check">
          <input
            type="checkbox"
            checked={consent}
            onChange={(e) => setConsent(e.target.checked)}
          />
          <span>
            同时允许发送脱敏证据，并把此模型分配给资产画像和漏洞分析
            <small className="help">
              不勾选也能保存，模型只是不被调用。外发内容可在页面下方「数据外发」查看。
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
            删除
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
          {busy === "test" ? "测试中…" : "测试连接"}
        </button>
        <button type="button" className="btn subtle" onClick={onClose} disabled={busy === "save"}>
          取消
        </button>
        <button className="btn primary" disabled={!!endpointError || busy !== ""}>
          {busy === "save" ? "保存中…" : "保存"}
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
          <h3>{purpose.name}</h3>
          <p>{purposeHelp[purpose.id]}</p>
          {purpose.inherited && (
            <p className="route-inherit">未单独设置，当前沿用「漏洞分析」的模型；调整这里的顺序或增删模型即可单独指定。</p>
          )}
        </div>
        <span className={`route-state ${purpose.state}`}>
          {purpose.state === "ready"
            ? purpose.fallback
              ? `备用接管 · ${name(purpose.active || "")}`
              : `正常 · ${name(purpose.active || "")}`
            : stateText[purpose.state] || purpose.state}
        </span>
      </header>
      <ol>
        {chain.map((id, i) => {
          const m = models.find((x) => x.id === id);
          return (
            <li key={id} className={purpose.active === id ? "serving" : ""}>
              <b>{i === 0 ? "主用" : `备用 ${i}`}</b>
              <span className={`health-dot ${m?.enabled ? m.health.state : "off"}`} />
              <strong>{name(id)}</strong>
              <code>{m?.model}</code>
              <div className="route-tools">
                <button
                  type="button"
                  className="icon-btn"
                  aria-label="上移"
                  disabled={i === 0}
                  onClick={() => move(i, -1)}
                >
                  <ArrowUpIcon size={16} />
                </button>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label="下移"
                  disabled={i === chain.length - 1}
                  onClick={() => move(i, 1)}
                >
                  <ArrowDownIcon size={16} />
                </button>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label="移出"
                  onClick={() => onChange(chain.filter((x) => x !== id))}
                >
                  <XIcon size={16} />
                </button>
              </div>
            </li>
          );
        })}
        {!chain.length && <li className="route-empty">尚未指定模型，此用途不会调用 AI。</li>}
      </ol>
      {unused.length > 0 && (
        <select
          aria-label={`为${purpose.name}添加模型`}
          value=""
          onChange={(e) => e.target.value && onChange([...chain, e.target.value])}
        >
          <option value="">＋ 添加{chain.length ? "备用" : ""}模型…</option>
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
        <PageTitle title="AI 模型" subtitle="配置模型、分配用途、查看调用情况。" />
        <ErrorBox message={error || config.error} />
        {!error && !config.error && <div className="loading">正在读取模型配置…</div>}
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
      <PageTitle title="AI 模型" subtitle="配置接口协议和模型、分配用途、查看调用情况。实际修复由管理员确认或自主授权范围内的执行器完成。">
        <button
          className="btn primary"
          disabled={data.replay || models.length >= 8}
          onClick={() => setEditing({ model: blank(), saved: false })}
        >
          <PlusIcon />
          添加模型
        </button>
      </PageTitle>
      {data.legacy && (
        <div className="legacy-note">
          当前沿用旧版单模型配置，已显示为「主模型」并同时服务两个用途。任何修改保存后会转为新的多模型格式。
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
            <small>{p.name}</small>
            <strong>{p.state === "ready" ? name(p.active || "") : stateText[p.state] || p.state}</strong>
            <span>{p.state === "ready" ? (p.fallback ? "主用不可用，备用接管中" : p.model) : "此用途暂不调用 AI"}</span>
          </div>
        ))}
        <div className="ai-strip-item">
          <small>本次运行调用</small>
          <strong>{total.calls.toLocaleString()}</strong>
          <span>
            成功 {total.ok} · 失败 {total.calls - total.ok}
            {` · HTTP 尝试 ${total.requests}`}
          </span>
        </div>
        <div className="ai-strip-item">
          <small>{total.unknown ? "已上报 Token（不完整）" : "Token"}</small>
          <strong>{(total.tin + total.tout).toLocaleString()}</strong>
          <span>
            输入 {total.tin.toLocaleString()} · 输出 {total.tout.toLocaleString()}
            {!!total.unknown && ` · ${total.unknown} 次未上报用量`}
          </span>
        </div>
      </div>

      <div className="cols ai-cols">
        <Panel title="模型">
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
                        `已解除 ${m.name} 的熔断`,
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
              <Empty title="还没有配置模型" detail="点右上角「添加模型」，填写接口地址、密钥和模型名，测试通过后保存。">
                <button className="btn primary" onClick={() => setEditing({ model: blank(), saved: false })}>
                  <PlusIcon />
                  添加第一个模型
                </button>
              </Empty>
            )}
          </div>
        </Panel>

        <Panel title="用途分配">
          <div className="panel-body">
            <p className="help routing-help">
              每个用途按顺序使用模型：主用不可用（密钥错误、余额不足、连续超时）时自动切到下一个，冷却结束后自动回到主用。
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
                      setProblem("请先在下方「数据外发」开启授权，再给用途分配模型。");
                      return;
                    }
                    run(() => save({ routes }), `${p.name}用途链已保存`);
                  }}
                />
              ))}
            </div>
          </div>
        </Panel>

        <Panel title="数据外发">
          <div className="panel-body consent">
            <label className="switch-row">
              <input
                type="checkbox"
                role="switch"
                checked={data.allow_evidence_export}
                onChange={(e) =>
                  run(
                    () => save({ allow_evidence_export: e.target.checked, ...(e.target.checked ? {} : { routes: { assets: [], vulnerabilities: [], analysis: [] } }) }),
                    e.target.checked ? "已允许发送脱敏证据" : "已关闭外发，并清空所有用途链",
                  )
                }
              />
              <span>
                <strong>允许发送脱敏证据到上面配置的模型</strong>
                <small>
  资产画像和漏洞分析发送可执行文件名、软件包版本、依赖声明、端口类型和证据引用，不发送原始 IP、PID、UID、绝对路径、日志正文和环境变量。AI 解析对话另外发送这件事的告警证据，IP 和账号名换成代号。关闭后所有用途停止调用 AI。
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
                    e.target.checked ? "AI 可以自己核查了" : "已关闭：AI 只能看到告警本身",
                  )
                }
              />
              <span>
                <strong>允许 AI 自己查看服务器来核实（只读）</strong>
                <small>
                  分析一件事时，AI 可以查看相关的文件内容、进程、服务定义、定时任务和登录记录，查清楚再下结论，而不是让你去查。它只能看，不能改动任何东西，也不能执行命令。密码、密钥和令牌会先遮住，存放密钥的文件不会打开，IP 和账号名以代号发送；每次查了什么都列在回答里。关闭后 AI 只能看到告警本身。
                </small>
              </span>
            </label>
            <a className="link-btn" href="/api/v1/ai/export-preview" onClick={async (e) => {
              e.preventDefault();
              const preview = await api<unknown>("/api/v1/ai/export-preview");
              const w = window.open("", "_blank");
              if (w) {
                w.document.title = "外发内容预览";
                w.document.body.replaceChildren();
                const pre = w.document.createElement("pre");
                pre.textContent = JSON.stringify(preview, null, 2);
                w.document.body.appendChild(pre);
              }
            }}>
              查看实际外发内容
            </a>
          </div>
        </Panel>
      </div>

      <Panel title="调用记录" action={<span className="muted">自代理启动 {time(data.since)} 起</span>}>
        {usage.length ? (
          <div className="table-wrap">
            <table className="usage-table">
              <thead>
                <tr>
                  <th>模型</th>
                  <th>用途</th>
                  <th>调用</th>
                  <th>成功率</th>
                  <th>平均延迟</th>
                  <th>Token 输入 / 输出</th>
                  <th>最近调用</th>
                </tr>
              </thead>
              <tbody>
                {usage.map((u) => (
                  <tr key={u.profile + u.purpose}>
                    <td>{name(u.profile)}</td>
                    <td>{purposeText[u.purpose] || u.purpose}</td>
                    <td className="mono">{u.calls}<small className="help">HTTP 尝试 {u.requests ?? u.calls}</small></td>
                    <td className={`mono ${u.errors ? "warn" : ""}`}>{Math.round((u.ok / Math.max(1, u.calls)) * 100)}%</td>
                    <td className="mono">{u.avg_latency_ms} ms</td>
                    <td className="mono">
                      {u.tokens_in.toLocaleString()} / {u.tokens_out.toLocaleString()}
                      {!!u.usage_unknown && <small className="help">另有 {u.usage_unknown} 次未上报</small>}
                    </td>
                    <td className="mono">{time(u.last_call)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Empty title="本次运行还没有调用" detail="代理按计划分批调用模型；测试连接不计入用途统计。" />
        )}
        {data.recent.length > 0 && (
          <details className="recent-calls">
            <summary>最近 {data.recent.length} 次调用明细</summary>
            <ol>
              {data.recent.map((c, i) => (
                <li key={i} className={c.ok ? "ok" : "bad"}>
                  <span className="mono">{time(c.time)}</span>
                  <span>{name(c.profile)}<small className="help">请求设置：{reasoningLabel(c.reasoning)}{c.reasoning_tokens !== undefined && ` · 上报推理 ${c.reasoning_tokens} token`}</small></span>
                  <span>{purposeText[c.purpose] || c.purpose}</span>
                  <span className="mono">{c.latency_ms} ms</span>
                  <span>{c.ok ? `成功 · ${c.usage_reported === false ? "用量未上报" : `${c.tokens_in + c.tokens_out} token`}` : `${kindText[c.kind || ""] || "失败"}：${c.error}`}{(c.attempts || 0) > 1 && ` · ${c.attempts} 次 HTTP 尝试`}</span>
                </li>
              ))}
            </ol>
          </details>
        )}
      </Panel>

      <Modal
        open={!!editing}
        onOpenChange={(v) => !v && !saving && setEditing(null)}
        title={editing?.saved ? `编辑 ${editing.model.name}` : "添加模型"}
        description="先测试连接，确认能拿到模型回复再保存。"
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
                    setNotice("模型已删除，密钥已清除");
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
                    throw Error(`模型配置已保存，密钥尚未确认保存：${e instanceof Error ? e.message : "写入失败"}。重试会继续保存同一个模型。`);
                  }
                }
                setEditing(null);
                setNotice(assign && empty ? "模型已保存，已开启外发并分配给两个用途" : "模型已保存");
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
