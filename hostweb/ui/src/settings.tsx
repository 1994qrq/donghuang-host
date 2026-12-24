import { tr } from "./language";
import { useEffect, useState } from "react";
import { CheckCircleIcon } from "@phosphor-icons/react";
import { RequestTimeoutError, useResource } from "./api";
import { ErrorBox, Modal, PageTitle, Panel } from "./components";
import type { Config, Summary } from "./types";
import { EmergencyPanel, NotifyPanel } from "./guard";
import type { Props } from "./incidents";
import { SensorFields, SensorStatusPanel, MaintenancePanel } from "./sensors";
import { applyConfig, asCIDR, previewConfig, type ConfigPreview } from "./config-change";
export function SettingsPage({ api, revision, refresh, summary, summarySnapshotAt, section }: Props & { summary?: Summary; summarySnapshotAt?: string; section?: string }) {
  const config = useResource<{ config: Config; revision: number }>(
    api,
    "/api/config",
    revision,
  );
  const [form, setForm] = useState<Config>();
  const [base, setBase] = useState(0);
  const [allow, setAllow] = useState("");
  const [dirty, setDirty] = useState(false);
  const [preview, setPreview] = useState<ConfigPreview>();
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [phase, setPhase] = useState<"preview" | "saving">();
  const loaded = !!form || !!config.error;
  useEffect(() => {
    if (!loaded || !section) return;
    const target = document.getElementById(`settings-${section}`);
    target?.focus({ preventScroll: true });
    target?.scrollIntoView({ block: "start" });
  }, [section, loaded]);
  useEffect(() => {
    if (config.data && !dirty && config.data.revision >= base) {
      setForm(config.data.config);
      setAllow(config.data.config.management_allowlist.join("\n"));
      setBase(config.data.revision);
    }
  }, [config.data, dirty, base]);
  const update = (patch: Partial<Config>) => {
    if (form) setForm({ ...form, ...patch });
    setDirty(true);
    setPreview(undefined);
    setNotice("");
  };
  return (
    <>
      <PageTitle
        title={tr("设置", "Settings")}
        subtitle={tr("默认观察。启用规则封禁前，先核对管理来源、白名单和业务影响；AI 处置权限单独设置。", "Observe by default. Check management access, allowlists and business impact before enabling rule-based blocking. AI actions need separate permission.")}
      />
      {form ? (
        <form
          className="cols"
          onSubmit={async (e) => {
            e.preventDefault();
            setError("");
            setBusy(true);
            setPhase("preview");
            try {
              const next = { ...form, management_allowlist: allow.split(/[\s,，]+/).map(asCIDR).filter(Boolean) };
              setPreview(await previewConfig(api, next, base));
            } catch (e) {
              setError(
                e instanceof RequestTimeoutError
                  ? tr("预览超时，尚未提交配置。保留你的修改，请稍后重试。", "Preview timed out. No changes were submitted. Your edits are still here. Try again later.")
                  : (e as Error).message,
              );
            } finally {
              setBusy(false);
              setPhase(undefined);
            }
          }}
        >
          <div className="settings-grid">
            <Panel title={tr("防护模式", "Protection mode")} action={<a href="#allowlist" className="link-btn" onClick={e => {
              if (dirty && !e.ctrlKey && !e.metaKey && !e.shiftKey && !window.confirm(tr("设置有未保存的修改。离开设置并打开 IP 白名单？", "You have unsaved settings. Leave this page and open the IP allowlist?"))) e.preventDefault();
            }}>{tr("管理 IP 白名单 →", "Manage IP allowlist →")}</a>}>
              <div className="panel-body form-stack">
                <label>
                  {tr("自动处置", "Automatic response")}
                  <select
                    value={form.mode}
                    onChange={(e) => update({ mode: e.target.value })}
                  >
                    <option value="observe">{tr("关闭 · 只提醒，不自动封禁", "Off · Alert only, no automatic blocks")}</option>
                    <option value="enforce">{tr("开启 · 自动临时封禁攻击来源", "On · Temporarily block attack sources")}</option>
                  </select>
                </label>
                <label className="check">
                  <input
                    type="checkbox"
                    checked={!!form.auto_block_web}
                    disabled={form.mode !== "enforce"}
                    onChange={(e) =>
                      update({ auto_block_web: e.target.checked })
                    }
                  />
                  <span>
                    {tr("除了猜 SSH 密码的地址，也封禁扫描端口、反复试探网站、长时间踩点的公网地址", "Also block public IPs that scan ports, repeatedly probe websites or conduct sustained reconnaissance")}
                  </span>
                </label>
                <p className="help">
                  {tr("人工确认的封禁独立生效；关闭自动处置不会撤销人工封禁。网站前面有 CDN 或其他主机上的反向代理时，不要勾选上面这一项。", "Manual blocks remain in effect when automatic response is off. Leave the option above unchecked if a CDN or a reverse proxy on another host fronts your site.")}
                </p>
                <label className="check">
                  <input
                    type="checkbox"
                    checked={form.network_monitor}
                    onChange={(e) =>
                      update({
                        network_monitor: e.target.checked,
                        forward_monitor:
                          e.target.checked && form.forward_monitor,
                      })
                    }
                  />
                  {tr("采集本机入站连接线索", "Collect inbound connection signals")}
                </label>
                <label className="check">
                  <input
                    type="checkbox"
                    checked={form.forward_monitor}
                    disabled={!form.network_monitor}
                    onChange={(e) =>
                      update({ forward_monitor: e.target.checked })
                    }
                  />
                  {tr("采集 FORWARD 转发路径线索", "Collect FORWARD traffic signals")}
                </label>
                <label>
                  {tr("管理来源白名单（IP 或网段，一行一项）", "Management allowlist (one IP or CIDR per line)")}
                  <textarea
                    className="mono"
                    value={allow}
                    onChange={(e) => {
                      setAllow(e.target.value);
                      update({});
                    }}
                    placeholder="192.0.2.10/32"
                    rows={4}
                  />
                </label>
                <p className="help">
                  {tr("开启自动封禁前，必须填写真实管理来源。白名单会覆盖该来源的现有封禁。", "Enter your actual management source before enabling automatic blocks. An allowlist entry overrides existing blocks on that source.")}
                </p>
              </div>
            </Panel>
            <Panel title={tr("检测阈值", "Detection thresholds")}>
              <div className="panel-body form-stack">
                {(
                  [
                    ["failure_threshold", tr("SSH 失败次数", "SSH failures"), 5, 100],
                    ["scan_ports", tr("不同探测端口数", "Distinct ports probed"), 8, 100],
                    ["window_seconds", tr("检测窗口（秒）", "Detection window (seconds)"), 30, 3600],
                    ["block_seconds", tr("第一次自动封禁时长（秒）", "First automatic block (seconds)"), 30, 3600],
                  ] as const
                ).map(([k, label, min, max]) => (
                  <label key={k}>
                    {label}
                    <input
                      type="number"
                      min={min}
                      max={max}
                      value={form[k]}
                      onChange={(e) => update({ [k]: Number(e.target.value) })}
                    />
                  </label>
                ))}
              </div>
            </Panel>
          </div>
          {form.sensors && (
            <SensorFields
              options={form.sensors}
              onChange={(sensors) => update({ sensors })}
            />
          )}
          <section id="settings-emergency" tabIndex={-1} aria-label={tr("AI 紧急停服设置", "AI emergency stop settings")}>
          <EmergencyPanel
            enabled={!!form.emergency_stop}
            summary={summary}
            snapshotAt={summarySnapshotAt}
            onChange={(v) => update({ emergency_stop: v || undefined })}
          />
          </section>
          <Panel title={tr("AI 模型", "AI models")} className="spaced">
            <div className="panel-body">
              <p className="help">
                {tr("模型、密钥、用途分配和数据外发授权已移到独立的「AI 模型」页面。", "Models, keys, task assignments and data sharing are now on the AI models page.")}
              </p>
              <a className="link-btn" href="#ai">
                {tr("前往 AI 模型", "Go to AI models")}
              </a>
            </div>
          </Panel>
          <ErrorBox message={error || config.error} />
          {notice && (
            <p className="success-note" role="status">
              <CheckCircleIcon />
              {notice}
            </p>
          )}
          <div className="save-bar">
            <span>
              {dirty ? tr("有未保存的修改", "Unsaved changes") : tr("配置已同步", "Configuration synced")}{tr(" · 版本 ", " · Revision ")}{base}
            </span>
            <div>
              <button
                className="btn subtle"
                type="button"
                onClick={() => {
                  setDirty(false);
                  setPreview(undefined);
                  refresh();
                }}
              >
                {tr("重新载入", "Reload")}
              </button>
              <button className="btn primary" disabled={!dirty || busy}>
                {busy
                  ? phase === "saving"
                    ? tr("正在应用配置…", "Applying settings…")
                    : tr("正在预览影响…", "Previewing impact…")
                  : tr("预览并保存", "Preview and save")}
              </button>
            </div>
          </div>
          <Modal
            open={!!preview}
            onOpenChange={(v) => {
              if (!v) setPreview(undefined);
            }}
            title={tr("确认配置影响", "Confirm impact")}
            description={tr("此变更会立即应用到当前主机。", "This change takes effect immediately on this host.")}
          >
            <div className="dialog-body">
              <p>{tr("自动处置：", "Automatic response: ")}{preview?.mode === "enforce" ? tr("开启", "On") : tr("关闭", "Off")}</p>
              <p>
                {tr("将撤销的来源限制：", "Source restrictions to remove:")}
                {preview?.withdrawn_sources.length
                  ? preview.withdrawn_sources.join(tr("、", ", "))
                  : tr("无", "None")}
              </p>
              <p className="help">
                {tr("关闭网络监测会撤销全部人工封禁和端口来源限制；只更新东皇钟管理的规则。", "Disabling network monitoring removes all manual blocks and port restrictions managed by Donghuang. Other rules stay in place.")}
              </p>
              <div className="dialog-actions">
                <button
                  type="button"
                  className="btn subtle"
                  onClick={() => setPreview(undefined)}
                >
                  {tr("返回编辑", "Back to editing")}
                </button>
                <button
                  type="button"
                  className="btn primary"
                  disabled={busy}
                  onClick={async () => {
                    if (!preview) return;
                    setBusy(true);
                    setPhase("saving");
                    setError("");
                    try {
                      const saved = await applyConfig(api, preview);
                      setBase(saved.revision);
                      setForm(saved.config);
                      setAllow(saved.config.management_allowlist.join("\n"));
                      setDirty(false);
                      setPreview(undefined);
                      setNotice(tr("配置已保存并提交至主机执行器", "Settings saved and submitted to the host executor"));
                      refresh();
                    } catch (e) {
                      setError((e as Error).message);
                      setPreview(undefined);
                    } finally {
                      setBusy(false);
                      setPhase(undefined);
                    }
                  }}
                >
                  {busy ? tr("正在应用，等待回执…", "Applying, waiting for receipt…") : tr("确认应用", "Confirm and apply")}
                </button>
              </div>
            </div>
          </Modal>
        </form>
      ) : null}
      <NotifyPanel api={api} />
      {!form && (config.error ? <div><ErrorBox message={config.error} /><button className="btn" onClick={config.retry}>{tr("重新读取配置", "Reload settings")}</button></div> : <div className="loading">{tr("正在读取配置…", "Loading settings…")}</div>)}
      <section id="settings-sensors" tabIndex={-1} aria-label={tr("核对采集状态", "Review sensor status")}><SensorStatusPanel api={api} revision={revision} /></section>
      <MaintenancePanel api={api} revision={revision} refresh={refresh} />
    </>
  );
}
