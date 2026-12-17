import { tr } from "./language";
import { APIError, RequestTimeoutError, type API } from "./api";
import type { Config } from "./types";

export type ConfigSnapshot = { config: Config; revision: number };
export type ConfigPreview = {
  revision: number;
  withdrawn_sources: string[];
  mode: string;
  next: Config;
};

// A bare address always means one host. The server validates CIDRs; never
// silently mask host bits to turn an invalid entry into a wider exemption.
export function asCIDR(value: string) {
  const s = value.trim();
  return !s || s.includes("/") ? s : s + (s.includes(":") ? "/128" : "/32");
}

export async function previewConfig(
  api: API,
  next: Config,
  revision: number,
): Promise<ConfigPreview> {
  const impact = await api<Omit<ConfigPreview, "next">>(
    "/api/v1/config/preview",
    {
      method: "POST",
      timeoutMs: 10000,
      body: JSON.stringify(next),
    },
  );
  if (impact.revision !== revision)
    throw Error(tr("配置已变化，请重新读取后再预览。", "Settings changed. Reload and preview again."));
  if (!Array.isArray(impact.withdrawn_sources))
    throw Error(tr("未取得完整的配置影响，不能应用本次修改。", "Incomplete impact assessment. Cannot apply changes."));
  return { ...impact, next };
}

// reviewShrink is set only after the operator has been told which port the
// removed address will lose. The host refuses that edit otherwise.
export async function applyConfig(
  api: API,
  preview: ConfigPreview,
  reviewShrink = false,
): Promise<ConfigSnapshot> {
  const headers: Record<string, string> = { "If-Match": String(preview.revision) };
  if (reviewShrink) headers["X-Donghuang-Confirm"] = "allowlist-shrink";
  const saved = await api<ConfigSnapshot & { saved: boolean }>("/api/config", {
    method: "PUT",
    timeoutMs: 30000,
    headers,
    body: JSON.stringify(preview.next),
  }).catch((err: unknown) => {
    if (err instanceof APIError || err instanceof RequestTimeoutError)
      throw err;
    throw Error(tr("没有收到保存回执，修改结果尚未确认。请先重新读取名单。", "Save receipt missing. Refresh the list to check the outcome."));
  });
  if (
    saved?.saved !== true ||
    saved.revision !== preview.revision + 1 ||
    !Array.isArray(saved.config?.management_allowlist) ||
    JSON.stringify(saved.config.management_allowlist) !==
      JSON.stringify(preview.next.management_allowlist)
  )
    throw Error(tr("未取得有效的保存回执，请重新读取配置核对结果。", "Invalid save receipt. Reload settings and check."));
  return saved;
}
