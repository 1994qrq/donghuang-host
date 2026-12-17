import { useState } from "react";
import { ProhibitIcon, TrashIcon } from "@phosphor-icons/react";
import type { API } from "./api";
import { useResource } from "./api";
import { Empty, ErrorBox, Modal, isAddress, kindNames, time } from "./components";
import type { Alert, Detail } from "./types";

export type Suppression = {
  id: string;
  kind: string;
  source?: string;
  asset_id?: string;
  reason: string;
  created_at: string;
  expires: string;
  hits: number;
};

// Mirrors the server rule: possible compromise, correlated vulnerability and
// critical alerts always require individual review.
const protectedKinds = [
  "web_shell",
  "web_script_write",
  "ssh_success_after_failures",
];
export function canSuppress(detail: Detail) {
  return (
    !protectedKinds.includes(detail.alert.kind) &&
    detail.alert.severity !== "critical" &&
    !detail.correlation?.at_event?.length
  );
}

async function serverRevision(api: API) {
  return (await api<{ revision: number }>("/api/v1/suppressions")).revision;
}

const bulkLabels: Record<string, string> = {
  resolve: "标记已处理",
  false_positive: "标记误报",
};

export function BulkReviewDialog({
  ids,
  status,
  api,
  close,
  onDone,
}: {
  ids: string[];
  status: string;
  api: API;
  close: () => void;
  onDone: () => void;
}) {
  const [reason, setReason] = useState(
    status === "false_positive" ? "已核对为测试或授权流量" : "已核对并完成处理",
  );
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <Modal
      open={!!status}
      onOpenChange={(v) => {
        if (!v) close();
      }}
      title={`批量${bulkLabels[status] || "处理"}`}
      description={`将更新 ${ids.length} 条告警的处理状态；告警和原始证据继续保留，可随时重新打开。`}
    >
      <form
        className="dialog-body form-stack"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError("");
          try {
            await api("/api/v1/alerts/review", {
              method: "POST",
              headers: { "If-Match": String(await serverRevision(api)) },
              body: JSON.stringify({ ids, status, reason }),
            });
            onDone();
            close();
          } catch (err) {
            setError((err as Error).message);
          } finally {
            setBusy(false);
          }
        }}
      >
        <label>
          处理原因
          <textarea
            value={reason}
            maxLength={500}
            required
            onChange={(e) => setReason(e.target.value)}
          />
        </label>
        <ErrorBox message={error} />
        <div className="dialog-actions">
          <button className="btn subtle" type="button" onClick={close}>
            取消
          </button>
          <button className="btn primary" disabled={busy || !reason.trim()}>
            {busy ? "处理中…" : `确认${bulkLabels[status] || ""}`}
          </button>
        </div>
      </form>
    </Modal>
  );
}

export function SuppressDialog({
  alert,
  api,
  close,
  onDone,
}: {
  alert: Alert | null;
  api: API;
  close: () => void;
  onDone: () => void;
}) {
  return (
    <Modal
      open={!!alert}
      onOpenChange={(v) => {
        if (!v) close();
      }}
      title="忽略同类告警"
      description="匹配的后续告警自动归为“已忽略”，仍保留记录与证据，不计入待处理。"
    >
      {alert && (
        <SuppressForm alert={alert} api={api} close={close} onDone={onDone} />
      )}
    </Modal>
  );
}

function SuppressForm({
  alert,
  api,
  close,
  onDone,
}: {
  alert: Alert;
  api: API;
  close: () => void;
  onDone: () => void;
}) {
  const external = isAddress(alert.source);
  const singleAsset = alert.asset_ids?.length === 1;
  const [matchSource, setMatchSource] = useState(external);
  const [matchAsset, setMatchAsset] = useState(singleAsset);
  const [ttl, setTTL] = useState(7 * 86400);
  const [reason, setReason] = useState("");
  const [applyExisting, setApplyExisting] = useState(true);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const scope = [
    `类型为“${kindNames[alert.kind] || alert.kind}”`,
    matchSource ? `来源为 ${alert.source}` : "任意来源",
    matchAsset ? "仅限该服务资产" : "任意资产",
  ].join("、");
  return (
    <form
      className="dialog-body form-stack"
      onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        setError("");
        try {
          await api("/api/v1/suppressions", {
            method: "POST",
            headers: { "If-Match": String(await serverRevision(api)) },
            body: JSON.stringify({
              alert_id: alert.id,
              match_source: matchSource,
              match_asset: matchAsset,
              ttl_seconds: ttl,
              reason,
              apply_existing: applyExisting,
            }),
          });
          onDone();
          close();
        } catch (err) {
          setError((err as Error).message);
        } finally {
          setBusy(false);
        }
      }}
    >
      {external && (
        <label className="check">
          <input
            type="checkbox"
            checked={matchSource}
            onChange={(e) => setMatchSource(e.target.checked)}
          />
          仅匹配来源 <span className="mono">{alert.source}</span>
        </label>
      )}
      {singleAsset && (
        <label className="check">
          <input
            type="checkbox"
            checked={matchAsset}
            onChange={(e) => setMatchAsset(e.target.checked)}
          />
          仅匹配该服务资产
        </label>
      )}
      <label>
        有效期
        <select value={ttl} onChange={(e) => setTTL(Number(e.target.value))}>
          <option value={86400}>1 天</option>
          <option value={7 * 86400}>7 天</option>
          <option value={30 * 86400}>30 天</option>
        </select>
      </label>
      <label>
        忽略原因
        <textarea
          value={reason}
          maxLength={500}
          required
          placeholder="例如：内部漏洞扫描器每日巡检，已与运维确认"
          onChange={(e) => setReason(e.target.value)}
        />
      </label>
      <label className="check">
        <input
          type="checkbox"
          checked={applyExisting}
          onChange={(e) => setApplyExisting(e.target.checked)}
        />
        同时归档当前已存在的同类待处理告警
      </label>
      <div className="impact-preview">
        <h3>匹配范围</h3>
        <p>{scope}</p>
        <p>
          可能失陷（Web 服务派生 shell、Web
          脚本写入、失败后的成功登录）、关联漏洞或严重级别的告警永远不会被忽略。
          {!matchSource &&
            external &&
            " 未限定来源时，所有来源的同类告警都会被忽略，请确认这是预期行为。"}
        </p>
      </div>
      <ErrorBox message={error} />
      <div className="dialog-actions">
        <button className="btn subtle" type="button" onClick={close}>
          取消
        </button>
        <button className="btn primary" disabled={busy || !reason.trim()}>
          {busy ? "处理中…" : "创建忽略规则"}
        </button>
      </div>
    </form>
  );
}

export function SuppressionList({
  api,
  revision,
  onDone,
}: {
  api: API;
  revision: number;
  onDone: () => void;
}) {
  const { data, error } = useResource<{ items: Suppression[]; limit: number }>(
    api,
    "/api/v1/suppressions",
    revision,
  );
  const [revoking, setRevoking] = useState<Suppression | null>(null);
  const [actionError, setActionError] = useState("");
  return (
    <>
      <ErrorBox message={error || actionError} />
      {data && !data.items.length && (
        <Empty
          title="没有生效的忽略规则"
          detail="在事件详情里选择“以后忽略同类”，可归档已确认的巡检或测试流量。"
        />
      )}
      {!!data?.items.length && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>匹配范围</th>
                <th>原因</th>
                <th>已忽略</th>
                <th>到期</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data.items.map((r) => (
                <tr key={r.id}>
                  <td>
                    <strong>{kindNames[r.kind] || r.kind}</strong>
                    <small className="mono">
                      {r.source ? `来源 ${r.source}` : "任意来源"}
                      {r.asset_id ? " · 指定资产" : ""}
                    </small>
                  </td>
                  <td>{r.reason}</td>
                  <td>{r.hits} 条</td>
                  <td className="nowrap">{time(r.expires)}</td>
                  <td>
                    <button
                      className="btn subtle"
                      onClick={() => setRevoking(r)}
                    >
                      <TrashIcon size={15} />
                      撤销
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="muted">
            最多 {data.limit}{" "}
            条规则；撤销后新告警恢复为待处理，已忽略的历史记录不会自动重开。
          </p>
        </div>
      )}
      <Modal
        open={!!revoking}
        onOpenChange={(v) => {
          if (!v) setRevoking(null);
        }}
        title="撤销忽略规则"
        description="之后出现的同类告警将重新进入待处理。"
      >
        {revoking && (
          <div className="dialog-body form-stack">
            <p>
              <ProhibitIcon size={16} />{" "}
              {kindNames[revoking.kind] || revoking.kind}
              {revoking.source ? ` · ${revoking.source}` : ""}
            </p>
            <div className="dialog-actions">
              <button className="btn subtle" onClick={() => setRevoking(null)}>
                取消
              </button>
              <button
                className="btn primary"
                onClick={async () => {
                  setActionError("");
                  try {
                    await api("/api/v1/suppressions", {
                      method: "POST",
                      headers: {
                        "If-Match": String(await serverRevision(api)),
                      },
                      body: JSON.stringify({
                        revoke_id: revoking.id,
                        reason: "管理员撤销",
                      }),
                    });
                    onDone();
                  } catch (err) {
                    setActionError((err as Error).message);
                  }
                  setRevoking(null);
                }}
              >
                确认撤销
              </button>
            </div>
          </div>
        )}
      </Modal>
    </>
  );
}
