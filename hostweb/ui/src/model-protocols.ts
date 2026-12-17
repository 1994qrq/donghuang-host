export type ModelProtocol = "openai_chat" | "anthropic" | "openai_responses";

export const protocols: { value: ModelProtocol; label: string }[] = [
  { value: "openai_chat", label: "OpenAI Chat Completions" },
  { value: "anthropic", label: "Anthropic Messages" },
  { value: "openai_responses", label: "OpenAI Responses" },
];
const suffixes: Record<ModelProtocol, string> = {
  openai_chat: "/chat/completions",
  anthropic: "/messages",
  openai_responses: "/responses",
};
export const protocolLabel = (protocol?: ModelProtocol | "") =>
  protocols.find((p) => p.value === protocol)?.label || "OpenAI Chat · 旧配置兼容";

function address(value: string) {
  let u: URL;
  try { u = new URL(value.trim()); }
  catch { throw Error("请填写以 https:// 或 http:// 开头的接口地址"); }
  if (!["https:", "http:"].includes(u.protocol) || !u.hostname || u.username || u.password || u.search || u.hash || value.trim().includes("?") || value.trim().includes("#"))
    throw Error("请填写不含账号、查询串或片段的 HTTP / HTTPS 接口地址");
  return u;
}

export function endpointProtocol(value: string): ModelProtocol | undefined {
  try {
    const path = address(value).pathname.replace(/\/+$/, "");
    return protocols.find((p) => path.endsWith(suffixes[p.value]))?.value;
  } catch { return undefined; }
}

export function requestEndpoint(value: string, protocol?: ModelProtocol | ""): string {
  if (!protocol) return value;
  const u = address(value);
  const rawPath = value.trim().replace(/^[a-z][a-z\d+.-]*:\/\/[^/]+/i, "");
  let segments: string[];
  try { segments = rawPath.split("/").map((s) => decodeURIComponent(s)); }
  catch { throw Error("接口路径的百分号编码无效，请重新粘贴服务商给出的地址"); }
  if (value.includes("\\") || segments.some((s) => [".", ".."].includes(s)))
    throw Error("接口路径不能包含点目录或反斜杠，请填写服务商给出的基础地址");
  let path = u.pathname.replace(/\/+$/, "");
  const suffix = suffixes[protocol];
  if (!suffix) throw Error("请选择受支持的接口协议");
  const known = ["/chat/completions", "/responses", "/messages", "/models", "/completions"].find((s) => path.endsWith(s));
  if (known && known !== suffix) throw Error("完整接口地址与所选协议不一致，请选择对应协议或填写基础地址");
  if (!known) {
    if (protocol === "anthropic" && !path.endsWith("/v1")) path += "/v1";
    else if (protocol !== "anthropic" && !path) path = "/v1";
    path += suffix;
  }
  u.pathname = path;
  return u.toString();
}

export function switchEndpoint(value: string, protocol: ModelProtocol | ""): string {
  if (!protocol || !endpointProtocol(value)) return value;
  const u = address(value);
  const path = u.pathname.replace(/\/+$/, "");
  const previous = endpointProtocol(value)!;
  u.pathname = path.slice(0, -suffixes[previous].length) + suffixes[protocol];
  return u.toString();
}

export function testTimeout(value: number): number {
  return (value >= 1000 && value <= 120000 ? value : 30000) + 10000;
}
