import { tr, labelsForUI } from "./language";
import { recordText } from "./record-text";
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
  "web_login_after_failures",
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

const bulkLabels: Record<string, string> = labelsForUI(() => ({
  resolve: tr("标记已处理", "Mark resolved"),
  false_positive: tr("标记误报", "Mark false positive"),
}));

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
    status === "false_positive" ? tr("已核对为测试或授权流量", "Verified test or authorised traffic") : tr("已核对并完成处理", "Verified and resolved"),
  );
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <Modal
      open={!!status}
      onOpenChange={(v) => {
        if (!v) close();
      }}
      title={tr("批量{0}", "Bulk {0}", bulkLabels[status] || tr("处理", "Resolve"))}
      description={tr("将更新 {0} 条告警的处理状态；告警和原始证据继续保留，可随时重新打开。", "Update the status of {0} alerts. All alerts and evidence are retained and can be reopened.", ids.length)}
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
          {tr("处理原因", "Reason")}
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
            {tr("取消", "Cancel")}
          </button>
          <button className="btn primary" disabled={busy || !reason.trim()}>
            {busy ? tr("处理中…", "Working…") : tr("确认{0}", "Confirm {0}", bulkLabels[status] || "")}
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
      title={tr("忽略同类告警", "Suppress similar alerts")}
      description={tr("匹配的后续告警自动归为“已忽略”，仍保留记录与证据，不计入待处理。", "New matches are marked ignored and kept with evidence outside the inbox.")}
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
    tr("类型为“{0}”", "Type “{0}”", kindNames[alert.kind] || alert.kind),
    matchSource ? tr("来源为 {0}", "Source {0}", alert.source) : tr("任意来源", "Any source"),
    matchAsset ? tr("仅限该服务资产", "This service only") : tr("任意资产", "Any asset"),
  ].join(tr("、", ", "));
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
          {tr("仅匹配来源 ", "Match source only ")}<span className="mono">{alert.source}</span>
        </label>
      )}
      {singleAsset && (
        <label className="check">
          <input
            type="checkbox"
            checked={matchAsset}
            onChange={(e) => setMatchAsset(e.target.checked)}
          />
          {tr("仅匹配该服务资产", "Match this service only")}
        </label>
      )}
      <label>
        {tr("有效期", "Duration")}
        <select value={ttl} onChange={(e) => setTTL(Number(e.target.value))}>
          <option value={86400}>{tr("1 天", "1 day")}</option>
          <option value={7 * 86400}>{tr("7 天", "7 days")}</option>
          <option value={30 * 86400}>{tr("30 天", "30 days")}</option>
        </select>
      </label>
      <label>
        {tr("忽略原因", "Suppression reason")}
        <textarea
          value={reason}
          maxLength={500}
          required
          placeholder={tr("例如：内部漏洞扫描器每日巡检，已与运维确认", "e.g. Scheduled internal scan confirmed with operations")}
          onChange={(e) => setReason(e.target.value)}
        />
      </label>
      <label className="check">
        <input
          type="checkbox"
          checked={applyExisting}
          onChange={(e) => setApplyExisting(e.target.checked)}
        />
        {tr("同时归档当前已存在的同类待处理告警", "Also archive existing matching pending alerts")}
      </label>
      <div className="impact-preview">
        <h3>{tr("匹配范围", "Matches")}</h3>
        <p>{scope}</p>
        <p>
          {tr("可能失陷（Web 服务派生 shell、Web 脚本写入、失败后的成功登录）、关联漏洞或严重级别的告警永远不会被忽略。", "Potential compromise, linked vulnerabilities and critical alerts cannot be suppressed. Examples include web shells, script writes and successful login after failures.")}
          {!matchSource &&
            external &&
            tr(" 未限定来源时，所有来源的同类告警都会被忽略，请确认这是预期行为。", " Without a source filter, matching alerts from every source will be suppressed. Confirm this scope.")}
        </p>
      </div>
      <ErrorBox message={error} />
      <div className="dialog-actions">
        <button className="btn subtle" type="button" onClick={close}>
          {tr("取消", "Cancel")}
        </button>
        <button className="btn primary" disabled={busy || !reason.trim()}>
          {busy ? tr("处理中…", "Working…") : tr("创建忽略规则", "Create suppression")}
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
          title={tr("没有生效的忽略规则", "No active suppression rules")}
          detail={tr("在事件详情里选择“以后忽略同类”，可归档已确认的巡检或测试流量。", "Use Suppress similar alerts in event details for verified inspections or tests.")}
        />
      )}
      {!!data?.items.length && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{tr("匹配范围", "Matches")}</th>
                <th>{tr("原因", "Reason")}</th>
                <th>{tr("已忽略", "Suppressed")}</th>
                <th>{tr("到期", "Expires ")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data.items.map((r) => (
                <tr key={r.id}>
                  <td>
                    <strong>{kindNames[r.kind] || r.kind}</strong>
                    <small className="mono">
                      {r.source ? tr("来源 {0}", "Source {0}", r.source) : tr("任意来源", "Any source")}
                      {r.asset_id ? tr(" · 指定资产", " · Selected asset") : ""}
                    </small>
                  </td>
                  <td>{recordText(r.reason)}</td>
                  <td>{tr("{0} 条", "{0} records", r.hits)}</td>
                  <td className="nowrap">{time(r.expires)}</td>
                  <td>
                    <button
                      className="btn subtle"
                      onClick={() => setRevoking(r)}
                    >
                      <TrashIcon size={15} />
                      {tr("撤销", "Revoke")}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="muted">
            {tr("最多 ", "Up to ")}{data.limit}{" "}
            {tr("条规则；撤销后新告警恢复为待处理，已忽略的历史记录不会自动重开。", " rules. Revocation restores new alerts to the inbox. Historical ignored items remain closed.")}
          </p>
        </div>
      )}
      <Modal
        open={!!revoking}
        onOpenChange={(v) => {
          if (!v) setRevoking(null);
        }}
        title={tr("撤销忽略规则", "Remove suppression")}
        description={tr("之后出现的同类告警将重新进入待处理。", "New matching alerts will return to the inbox.")}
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
                {tr("取消", "Cancel")}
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
                {tr("确认撤销", "Confirm revocation")}
              </button>
            </div>
          </div>
        )}
      </Modal>
    </>
  );
}
