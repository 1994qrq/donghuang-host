import { useState } from "react";
import type { API } from "./api";
import { RequestTimeoutError, useResource } from "./api";
import { ErrorBox, Modal, PageTitle, Panel } from "./components";
import {
  applyConfig,
  asCIDR,
  previewConfig,
  type ConfigPreview,
  type ConfigSnapshot,
} from "./config-change";
import "./allowlist.css";

type Edit = { kind: "add" | "remove"; source: string; preview: ConfigPreview };

function sameSource(a: string, b: string) {
  const key = (s: string) => {
    const [addr, bits, extra] = s.split("/");
    if (extra !== undefined) return s;
    if (addr.includes(":") && /^[\da-f:.]+$/i.test(addr)) {
      try {
        return `${new URL(`http://[${addr}]/`).hostname}/${bits}`;
      } catch {
        /* validated by the host */
      }
    }
    return s;
  };
  return key(a) === key(b);
}

export function AllowlistPage({
  api,
  revision,
  refresh,
  readOnly,
}: {
  api: API;
  revision: number;
  refresh: () => void;
  readOnly: boolean;
}) {
  const config = useResource<ConfigSnapshot>(
    api,
    "/api/config",
    revision,
    5000,
  );
  const [receipt, setReceipt] = useState<ConfigSnapshot>();
  const [input, setInput] = useState("");
  const [edit, setEdit] = useState<Edit>();
  const [working, setWorking] = useState<"preview" | "save">();
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  // The one refusal that needs the operator's explicit answer: this address is
  // what keeps them able to reach a port they just restricted.
  const [shrink, setShrink] = useState<{ preview: ConfigPreview; message: string; source: string }>();
  const snapshot =
    receipt && receipt.revision > (config.data?.revision ?? 0)
      ? receipt
      : config.data;
  const sources = snapshot?.config.management_allowlist;
  const canEdit = !!sources && !readOnly && !config.error && !working;

  async function prepare(kind: Edit["kind"], value: string, index?: number) {
    if (!canEdit || !snapshot || !sources) return;
    setNotice("");
    setError("");
    const source = kind === "add" ? asCIDR(value) : value;
    setWorking("preview");
    try {
      // Preview a single edit against the current config. Another operation
      // may have advanced the revision since the displayed list was read.
      const current = await api<ConfigSnapshot>("/api/config");
      const entries = current.config.management_allowlist;
      setReceipt(current);
      if (kind === "add" && entries.some((s) => sameSource(s, source))) {
        setError("这个地址已在 IP 白名单中，无需重复添加。");
        return;
      }
      if (
        kind === "remove" &&
        (index === undefined || entries[index] !== source)
      ) {
        setError("名单已变化，请在最新列表中重新选择要移除的来源。");
        return;
      }
      const next = {
        ...current.config,
        management_allowlist:
          kind === "add"
            ? [...entries, source]
            : entries.filter((_, i) => i !== index),
      };
      setEdit({
        kind,
        source,
        preview: await previewConfig(api, next, current.revision),
      });
    } catch (e) {
      setError(
        e instanceof RequestTimeoutError
          ? "预览超时，尚未提交修改。请重试。"
          : (e as Error).message,
      );
      config.retry();
    } finally {
      setWorking(undefined);
    }
  }

  function done(saved: ConfigSnapshot, kind: Edit["kind"], source: string) {
    setReceipt(saved);
    if (kind === "add") setInput("");
    setNotice(`${source} 已${kind === "add" ? "加入" : "移出"} IP 白名单。`);
    refresh();
  }

  async function confirm() {
    if (!edit || !canEdit || snapshot?.revision !== edit.preview.revision)
      return;
    setWorking("save");
    setError("");
    const editAt = edit;
    try {
      done(await applyConfig(api, editAt.preview), editAt.kind, editAt.source);
    } catch (e) {
      const message = (e as Error).message;
      if (message.includes("无法再访问受限端口")) {
        // Keep the preview: the operator's next click applies exactly this edit.
        setShrink({ preview: editAt.preview, message, source: editAt.source });
      } else {
        setError(message);
      }
      config.retry();
    } finally {
      setEdit(undefined);
      setWorking(undefined);
    }
  }

  async function confirmShrink() {
    if (!shrink || !canEdit) return;
    setWorking("save");
    setError("");
    try {
      done(await applyConfig(api, shrink.preview, true), "remove", shrink.source);
      setShrink(undefined);
    } catch (e) {
      setError((e as Error).message);
      setShrink(undefined);
      config.retry();
    } finally {
      setWorking(undefined);
    }
  }

  return (
    <div className="allowlist-page">
      <PageTitle
        title="IP 白名单"
        subtitle="按服务器实际看到的来源 IP 匹配，例如办公室或运维跳板机的出口 IP。"
      />
      <p className="quiet">白名单来源不受东皇钟的封 IP、入站端口来源限制和限速影响。传感器仍会记录能识别的探测，可在告警详情查看证据。白名单不会修复服务漏洞，也不改变云安全组或其他防火墙的规则。</p>
      {readOnly && <p className="quiet">离线回放：仅可查看已保存的名单。</p>}
      <ErrorBox message={config.error} />
      {!sources ? (
        <p className="quiet" role="status">
          {config.error ? "未能读取 IP 白名单。" : "正在读取 IP 白名单…"}{" "}
          {config.error && (
            <button className="btn subtle" onClick={config.retry}>
              重新读取
            </button>
          )}
        </p>
      ) : (
        <>
          <Panel title="添加管理来源">
            <form
              className="panel-body"
              onSubmit={(e) => {
                e.preventDefault();
                void prepare("add", input);
              }}
            >
              <label htmlFor="allowlist-source">IP 地址或网段</label>
              <div className="allowlist-entry">
                <input
                  id="allowlist-source"
                  className="mono"
                  value={input}
                  disabled={readOnly || !!working}
                  required
                  maxLength={80}
                  autoComplete="off"
                  spellCheck={false}
                  aria-describedby="allowlist-help"
                  onChange={(e) => {
                    setInput(e.target.value);
                    setError("");
                    setNotice("");
                  }}
                />
                <button
                  className="btn primary"
                  disabled={!canEdit || !input.trim()}
                >
                  {working === "preview" ? "正在预览…" : "预览添加"}
                </button>
              </div>
              <p className="help" id="allowlist-help">
                单个 IPv4 或 IPv6 地址可直接填写；整个网段请用 CIDR，例如
                192.0.2.0/24。加入名单不会授予控制台登录权限。
              </p>
            </form>
          </Panel>
          <ErrorBox message={error} />
          {shrink && (
            <div className="shrink-confirm" role="alert">
              <strong>这一步会把一个管理地址锁在端口限制之外</strong>
              <p>{shrink.message}</p>
              <p className="quiet">
                如果 {shrink.source} 已经是旧地址（比如换了办公室或换了云主机），可以确认移除；
                如果这台机器还要用它管理服务，请先去防护页回滚对应的端口限制。
              </p>
              <div className="shrink-actions">
                <button
                  className="btn"
                  disabled={!!working}
                  onClick={() => (location.hash = "protect")}
                >
                  去回滚端口限制
                </button>
                <button
                  className="btn subtle"
                  disabled={!!working}
                  onClick={() => void confirmShrink()}
                >
                  {working === "save" ? "正在保存…" : "这是旧地址，仍然移除"}
                </button>
                <button className="btn ghost" onClick={() => setShrink(undefined)}>
                  先不改
                </button>
              </div>
            </div>
          )}
          {notice && (
            <p className="success-note" role="status">
              {notice}
            </p>
          )}
          <Panel
            title={config.error ? "上次读取的管理来源" : "已保存的管理来源"}
            action={<span className="muted">{sources.length} 项</span>}
          >
            {sources.length ? (
              <ul className="allowlist-rows">
                {sources.map((s, i) => (
                  <li key={`${s}:${i}`}>
                    <div>
                      <code>{s}</code>
                      <small>
                        {s.includes(":") ? "IPv6" : "IPv4"} ·{" "}
                        {s.endsWith(s.includes(":") ? "/128" : "/32")
                          ? "单个地址"
                          : "网段"}
                      </small>
                    </div>
                    <button
                      type="button"
                      className="btn subtle"
                      aria-label={`移除 ${s}`}
                      disabled={!canEdit}
                      onClick={() => void prepare("remove", s, i)}
                    >
                      移除
                    </button>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="quiet">尚未添加自定义管理来源。</p>
            )}
            {config.error && (
              <button className="btn subtle" onClick={config.retry}>
                重新读取
              </button>
            )}
          </Panel>
        </>
      )}
      <Modal
        open={!!edit}
        onOpenChange={(v) => {
          if (!v && !working) setEdit(undefined);
        }}
        title={
          edit?.kind === "remove" ? "确认移出 IP 白名单" : "确认加入 IP 白名单"
        }
        description="预览不会修改规则，确认后才应用到当前主机。"
      >
        {edit && (
          <div className="dialog-body">
            <p>
              {edit.kind === "add" ? "加入" : "移除"}：
              <strong className="mono">{edit.source}</strong>
            </p>
            <p>
              {edit.kind === "add"
                ? "匹配此地址或网段的来源将免于东皇钟的封 IP、入站端口来源限制和限速。可识别的探测仍会留证。"
                : "移除本身不会封禁地址。仍命中其他白名单网段的来源会继续受到保护。"}
            </p>
            <p>
              将撤销的现有来源封禁：
              {edit.preview.withdrawn_sources.join("、") || "无"}
            </p>
            <details>
              <summary>
                变更后的名单（{edit.preview.next.management_allowlist.length}{" "}
                项）
              </summary>
              <p className="mono">
                {edit.preview.next.management_allowlist.join("、") ||
                  "无自定义管理来源"}
              </p>
            </details>
            {snapshot?.revision !== edit.preview.revision && (
              <ErrorBox message="配置已变化，请返回后重新预览。" />
            )}
            <div className="dialog-actions">
              <button
                className="btn subtle"
                disabled={!!working}
                onClick={() => setEdit(undefined)}
              >
                返回
              </button>
              <button
                className="btn primary"
                disabled={
                  !canEdit || snapshot?.revision !== edit.preview.revision
                }
                onClick={() => void confirm()}
              >
                {working === "save" ? "正在应用…" : "确认应用"}
              </button>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
