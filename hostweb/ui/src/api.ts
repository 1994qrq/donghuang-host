import { tr } from "./language";
import { useEffect, useRef, useState } from "react";
import type { SummaryRead } from "./types";
export type APIInit = RequestInit & { timeoutMs?: number };
export type API = <T>(path: string, init?: APIInit) => Promise<T>;
export class APIError extends Error {
  constructor(message: string, public readonly status: number, public readonly payload: Record<string, unknown>, public readonly retryAfterMs = 0) {
    super(message);
    this.name = "APIError";
  }
}
export class RequestTimeoutError extends Error {
  constructor(public readonly outcomeUnknown: boolean) {
    super(
      outcomeUnknown
        ? tr("操作响应超时，执行结果尚未确认。请先重新读取当前状态，不要重复提交。", "The request timed out and the result is unknown. Refresh status before retrying to avoid duplicate actions.")
        : tr("读取超时，保留上次结果，请重试。", "Read timed out. Showing the last result. Try again."),
    );
    this.name = "RequestTimeoutError";
  }
}
export function client(token: string, onExpired: () => void): API {
  return async <T>(path: string, init?: APIInit) => {
    const { timeoutMs = 30000, signal, ...request } = init || {};
    const controller = new AbortController();
    const abort = () => controller.abort(signal?.reason);
    if (signal?.aborted) abort();
    else signal?.addEventListener("abort", abort, { once: true });
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);
    try {
      const response = await fetch(path, {
        ...request,
        signal: controller.signal,
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
          ...init?.headers,
        },
        cache: "no-store",
      });
      if (!response.ok) {
        if (response.status === 401) onExpired();
        const text = await response.text();
        let message = tr("请求失败（HTTP {0}），请重试。", "Request failed (HTTP {0}). Try again.", response.status);
        let serverError = false;
        let payload: Record<string, unknown> = {};
        try {
          const value = JSON.parse(text);
          if (value && typeof value === "object") payload = value;
          if (typeof value.error === "string") {
            message = value.error;
            serverError = true;
          }
        } catch {}
        if (!serverError && [502, 503, 504].includes(response.status))
          message = tr("服务暂时未响应（HTTP {0}），正在保留上次结果，请重试。", "Service unavailable (HTTP {0}). Keeping the last result. Try again.", response.status);
        const retrySeconds = Number(response.headers.get("Retry-After"));
        const retryAfterMs = Number.isFinite(retrySeconds) ? Math.max(0, Math.min(60000, retrySeconds * 1000)) : 0;
        throw new APIError(message.slice(0, 600), response.status, payload, retryAfterMs);
      }
      if (!response.headers.get("Content-Type")?.includes("application/json")) {
        throw Error(tr("服务返回了无法识别的数据，请重试。", "Unrecognised response. Try again."));
      }
      return (await response.json()) as T;
    } catch (error) {
      if (timedOut)
        throw new RequestTimeoutError(
          !["GET", "HEAD"].includes((init?.method || "GET").toUpperCase()),
        );
      throw error;
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", abort);
    }
  };
}
// minRefreshMs spaces background invalidations after the previous read ends.
// Explicit retries stay immediate; existing callers retain their loading API.
export function useResource<T>(api: API, path: string, revision = 0, minRefreshMs = 0, summaryRead = false) {
  const [record, setRecord] = useState<{ api: API; path: string; data: T; receivedAt: string; receivedAtMonotonic: number; requestDurationMs: number }>();
  const [readRecord, setReadRecord] = useState<{ api: API; path: string; data?: SummaryRead }>();
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [deferred, setDeferred] = useState(false);
  const [retrying, setRetrying] = useState(false);
  const [busySince, setBusySince] = useState("");
  const refresh = useRef<() => void>(() => {});
  const backgroundRefresh = useRef<() => void>(() => {});
  const lastRevision = useRef(revision);
  useEffect(() => {
    if (!path) {
      setLoading(false);
      setError("");
      setDeferred(false);
      setRetrying(false);
      setBusySince("");
      setReadRecord(undefined);
      return;
    }
    let disposed = false,
      busy = false,
      dirty = false,
      urgent = false;
    let lastCompleted = -Infinity;
    let retryDelay = 0;
    let retryBackoff = 0;
    let scheduled: ReturnType<typeof setTimeout> | undefined;
    const hiddenAbort = Symbol("resource-hidden");
    setError("");
    setDeferred(false);
    setRetrying(false);
    setBusySince("");
    setReadRecord(undefined);
    let current: AbortController | undefined;
    const metadata = (value: unknown): SummaryRead | undefined => {
      if (!summaryRead || !value || typeof value !== "object") return;
      const read = (value as { summary_read?: SummaryRead }).summary_read;
      return read && typeof read === "object" && !Array.isArray(read) ? read : undefined;
    };
    const backoff = (seconds = 0, headerMs = 0) => {
      const suggested = Number.isFinite(seconds) ? Math.max(0, Math.min(60000, seconds * 1000)) : 0;
      retryBackoff = Math.min(retryBackoff ? retryBackoff * 2 : 3000, 15000);
      retryDelay = Math.max(retryBackoff, suggested, headerMs);
      setRetrying(true);
      dirty = true;
      urgent = false;
    };
    const recheckCached = (read: SummaryRead) => {
      // Fresh cached data still needs an eventual read when SSE is quiet. Use
      // server timestamps for the next business boundary, not the client clock;
      // only the server decides whether the returned snapshot is stale.
      const boundary = Date.parse(read.valid_until || "") - Date.parse(read.served_at || "");
      const suggested = Number.isFinite(read.retry_after_seconds) ? Math.max(0, Math.min(60000, read.retry_after_seconds! * 1000)) : 0;
      retryBackoff = 0;
      retryDelay = Math.max(suggested, Number.isFinite(boundary) ? Math.min(30000, Math.max(0, boundary)) : 30000);
      setRetrying(true);
      dirty = true;
      urgent = false;
    };
    async function load() {
      if (disposed) return;
      if (document.hidden && !urgent) { dirty = true; return; }
      if (busy) {
        dirty = true;
        return;
      }
      busy = true;
      dirty = false;
      urgent = false;
      const c = new AbortController();
      current = c;
      const timeout = setTimeout(() => c.abort(), 15000);
      setLoading(true);
      const requestStarted = performance.now();
      try {
        const v = await api<T>(path, { signal: c.signal });
        if (!disposed && c.signal.reason === hiddenAbort) {
          dirty = true;
        } else if (!disposed) {
          const read = metadata(v);
          const refreshing = !!read && (read.stale || read.refresh_state === "running" || read.refresh_state === "failed");
          const receivedAtMonotonic = performance.now();
          setRecord({ api, path, data: v, receivedAt: new Date().toISOString(), receivedAtMonotonic,
            requestDurationMs: Math.max(0, receivedAtMonotonic - requestStarted) });
          setReadRecord({ api, path, data: read });
          setError(read?.refresh_state === "failed" ? read.last_error || tr("总览刷新失败，保留上次完整快照。", "Could not refresh the overview. Keeping the last complete snapshot.") : "");
          setDeferred(read?.refresh_state === "running");
          setBusySince("");
          if (refreshing) backoff(read?.retry_after_seconds);
          else if (read?.cached) recheckCached(read);
          else { retryDelay = 0; retryBackoff = 0; setRetrying(false); }
        }
      } catch (e) {
        if (!disposed && c.signal.reason === hiddenAbort) {
          // Hiding a tab is deliberate suspension, not a failed or timed-out
          // read. Keep the last result and any busy status until a fresh read.
          dirty = true;
        } else if (!disposed) {
          const hostBusy = e instanceof APIError && e.status === 503 && e.payload.busy === true;
          const read = e instanceof APIError ? metadata(e.payload) : undefined;
          if (summaryRead) setReadRecord({ api, path, data: read });
          setDeferred(hostBusy && (!read || read.refresh_state === "running"));
          const since = hostBusy && typeof e.payload.busy_since === "string" ? e.payload.busy_since : "";
          setBusySince(since && Number.isFinite(Date.parse(since)) ? since : "");
          const retrySummary = summaryRead && !(e instanceof APIError && [400, 401, 403, 404].includes(e.status));
          if (hostBusy || retrySummary) backoff(read?.retry_after_seconds, e instanceof APIError ? e.retryAfterMs : 0);
          else { retryDelay = 0; retryBackoff = 0; setRetrying(false); }
          setError(
            read?.refresh_state === "failed" && read.last_error
              ? read.last_error
              : c.signal.aborted
              ? tr("读取超时，保留上次结果，请重试。", "Read timed out. Showing the last result. Try again.")
              : e instanceof Error
                ? e.message
                : tr("读取失败，请重试。", "Read failed. Try again."),
          );
        }
      } finally {
        clearTimeout(timeout);
        busy = false;
        if (current === c) current = undefined;
        lastCompleted = performance.now();
        if (!disposed) {
          setLoading(false);
          if (dirty) queueRefresh(urgent);
        }
      }
    }
    function queueRefresh(force: boolean) {
      if (disposed) return;
      dirty = true;
      urgent = urgent || force;
      if (busy) return;
      if (document.hidden && !urgent) return;
      if (scheduled !== undefined) {
        // New SSE messages must not keep moving the deadline forward.
        if (!urgent) return;
        clearTimeout(scheduled);
        scheduled = undefined;
      }
      const wait = urgent ? 0 : Math.max(0, Math.max(minRefreshMs, retryDelay) - (performance.now() - lastCompleted));
      if (wait > 0) {
        scheduled = setTimeout(() => { scheduled = undefined; void load(); }, wait);
      } else void load();
    }
    refresh.current = () => queueRefresh(true);
    backgroundRefresh.current = () => queueRefresh(false);
    const becameVisible = () => {
      if (document.hidden) {
        clearTimeout(scheduled);
        scheduled = undefined;
        if (busy) {
          dirty = true;
          urgent = false;
          current?.abort(hiddenAbort);
        }
      } else if (dirty) queueRefresh(false);
    };
    document.addEventListener("visibilitychange", becameVisible);
    queueRefresh(true);
    return () => {
      disposed = true;
      refresh.current = () => {};
      backgroundRefresh.current = () => {};
      clearTimeout(scheduled);
      current?.abort();
      document.removeEventListener("visibilitychange", becameVisible);
    };
  }, [api, path, minRefreshMs, summaryRead]);
  useEffect(() => {
    if (lastRevision.current !== revision) {
      lastRevision.current = revision;
      backgroundRefresh.current();
    }
  }, [revision]);
  return {
    data: record?.api === api && record.path === path ? record.data : undefined,
    receivedAt: record?.api === api && record.path === path ? record.receivedAt : undefined,
    receivedAtMonotonic: record?.api === api && record.path === path ? record.receivedAtMonotonic : undefined,
    requestDurationMs: record?.api === api && record.path === path ? record.requestDurationMs : undefined,
    summaryRead: readRecord?.api === api && readRecord.path === path ? readRecord.data : undefined,
    error,
    loading,
    busy: deferred,
    retrying,
    busySince,
    retry: () => refresh.current(),
  };
}
export function useStream(token: string, onChange: (kind: "change" | "status") => void) {
  const [status, setStatus] = useState("connecting");
  useEffect(() => {
    const c = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function run() {
      try {
        setStatus("connecting");
        const r = await fetch("/api/v1/stream", {
          headers: { Authorization: `Bearer ${token}` },
          signal: c.signal,
        });
        if (!r.ok || !r.body) throw Error("stream");
        setStatus("connected");
        const reader = r.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        while (!c.signal.aborted) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          let idx;
          while ((idx = buffer.indexOf("\n\n")) >= 0) {
            const item = buffer.slice(0, idx);
            buffer = buffer.slice(idx + 2);
            // "change" means something a page shows has moved. "status" means
            // only the counters moved — the console may catch up later.
            if (item.startsWith("event: change")) onChange("change");
            else if (item.startsWith("event: status")) onChange("status");
          }
          if (buffer.length > 8192) throw Error("invalid stream");
        }
      } catch {
      } finally {
        if (!c.signal.aborted) {
          setStatus("reconnecting");
          timer = setTimeout(run, 3000);
        }
      }
    }
    run();
    return () => {
      c.abort();
      clearTimeout(timer);
    };
  }, [token, onChange]);
  return status;
}
