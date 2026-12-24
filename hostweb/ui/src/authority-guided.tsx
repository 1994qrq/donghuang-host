import { tr, labelsForUI } from "./language";
import { recordText } from "./record-text";
import { useEffect } from "react";
import { useResource, type API } from "./api";
import { ErrorBox, time } from "./components";
import type { Check, GrantScope } from "./authority";

type Candidate = {
  id: string;
  label: string;
  workspace: string;
  runtime: string;
  ports: number[];
  available: boolean;
  reason: string;
  asset_ids: string[];
};
type Candidates = {
  collected_at: string;
  state: string;
  items: Candidate[];
  detail: string;
};
type CandidateFiles = {
  candidate: Candidate;
  files: { path: string; kind: string; size: number; check: Check }[];
  health_checks: Check[];
  truncated: boolean;
  detail: string;
};
export type GuidedSelection = { id: string; paths: string[] };
const kindNames: Record<string, string> = labelsForUI(() => ({
  json: "JSON",
  toml: "TOML",
  python_ast: tr("Python 语法", "Python syntax"),
  node_syntax: tr("Node 语法", "Node syntax"),
}));

// A discovery result is only a draft. Nothing in this component installs a
// grant; selected files still pass the existing root preview and confirmation.
export function GuidedAuthority({
  api,
  selection,
  onSelect,
  onScope,
}: {
  api: API;
  selection: GuidedSelection;
  onSelect: (value: GuidedSelection) => void;
  onScope: (value: GrantScope | undefined) => void;
}) {
  const candidates = useResource<Candidates>(
    api,
    "/api/v1/autonomy/authorization/candidates",
  );
  const files = useResource<CandidateFiles>(
    api,
    selection.id
      ? `/api/v1/autonomy/authorization/candidates/${encodeURIComponent(selection.id)}`
      : "",
  );
  const data = files.data;
  const selected = (data?.files || []).filter((file) =>
    selection.paths.includes(file.path),
  );
  const ready =
    !files.loading &&
    !files.error &&
    data?.candidate.id === selection.id &&
    data.candidate.available &&
    selected.length > 0 &&
    selected.length <= 12 &&
    selected.length === selection.paths.length &&
    data.health_checks.length > 0;
  useEffect(() => {
    if (!ready || !data) {
      onScope(undefined);
      return;
    }
    onScope({
      id: data.candidate.id,
      label: data.candidate.label,
      workspace: data.candidate.workspace,
      edit_paths: selected.map((file) => file.path),
      backup_paths: selected.map((file) => file.path),
      checks: selected.map((file) => file.check),
      health_checks: data.health_checks,
      run_as: "donghuang-repair",
      verify_as: "donghuang-verify",
      restart_units: [],
      allow_root_commands: false,
      command_rules: [],
      validator_commands: [],
      health_commands: [],
      pinned_inputs: [],
      container_ids: [],
    });
  }, [data, ready, selection.paths, onScope]);

  const choose = (id: string) => {
    onScope(undefined);
    onSelect({ id, paths: [] });
  };
  return (
    <div className="form-stack authority-guided">
      <section className="section-card form-stack">
        <h3>{tr("1. 选择业务", "1. Select an application")}</h3>
        <p>{tr("系统自动带出业务目录、备份和检查条件，无需手填服务器路径。", "The host supplies the application directory, backups and check requirements.")}</p>
        <ErrorBox message={candidates.error} />
        {candidates.error && (
          <button className="btn subtle" onClick={candidates.retry}>
            {tr("重试读取业务", "Retry discovery")}
          </button>
        )}
        {candidates.loading && !candidates.data && (
          <p role="status">{tr("正在读取已发现的业务…", "Reading discovered applications…")}</p>
        )}
        {candidates.data && (
          <>
            <label>
              {tr("选择已发现的业务", "Discovered applications")}
              <select
                aria-label={tr("选择已发现的业务", "Discovered applications")}
                value={selection.id}
                onChange={(event) => choose(event.target.value)}
              >
                <option value="">{tr("请选择一个业务", "Choose an application")}</option>
                {(candidates.data.items || []).map((item) => (
                  <option
                    key={item.id}
                    value={item.id}
                    disabled={!item.available}
                  >
                    {item.label}
                    {item.ports?.length
                      ? tr(" · 端口 {0}", " · Port {0}", item.ports.join(" / "))
                      : ""}
                    {!item.available
                      ? ` · ${recordText(item.reason) || tr("需要自定义配置", "Custom configuration required")}`
                      : ""}
                  </option>
                ))}
              </select>
            </label>
            {candidates.data.collected_at && (
              <small>{tr("资产采集于 ", "Inventory collected ")}{time(candidates.data.collected_at)}</small>
            )}
            {candidates.data.detail && (
              <details className="authority-discovery-note">
                <summary>{tr("发现范围与限制", "Discovery limits")}</summary>
                <p>{recordText(candidates.data.detail)}</p>
              </details>
            )}
            {!candidates.data.items?.some((item) => item.available) && (
              <p role="status">
                {tr("暂时没有具备快捷模板的业务。可切换到自定义配置，按实际业务设置检查条件。", "No templates available. Use custom configuration to define checks for your application.")}
              </p>
            )}
            <button
              className="btn subtle"
              type="button"
              onClick={candidates.retry}
            >
              {tr("重新读取业务列表", "Reload application list")}
            </button>
          </>
        )}
      </section>
      {selection.id && (
        <section className="section-card form-stack">
          <h3>{tr("2. 选择允许修改的文件", "2. Choose files that may be modified")}</h3>
          <ErrorBox message={files.error} />
          {files.error && (
            <button className="btn subtle" onClick={files.retry}>
              {tr("重试核对文件", "Retry file check")}
            </button>
          )}
          {files.loading && <p role="status">{tr("正在核对所选业务的可用文件…", "Checking files for this application…")}</p>}
          {data && (
            <>
              <p>
                <strong>{data.candidate.label}</strong> ·{" "}
                {data.candidate.runtime}
                <br />
                <code>{data.candidate.workspace}</code>
              </p>
              {data.detail && (
                <details className="authority-discovery-note">
                  <summary>{tr("可选文件范围与检查含义", "Eligible files and check details")}</summary>
                  <p>{recordText(data.detail)}</p>
                </details>
              )}
              {selection.paths.length !== selected.length && (
                <p role="status">
                  {tr("部分已选文件已不在当前可用列表中，请清空后重新选择；不会提交旧文件范围。", "Some selected files are no longer available. Clear the selection and choose again. Old paths will not be submitted.")}
                </p>
              )}
              {!data.candidate.available && (
                <p role="status">
                  {recordText(data.candidate.reason) || tr("当前业务尚不支持快捷授权。", "No guided grant available for this application.")}
                </p>
              )}
              {data.candidate.available && data.files.length > 0 && (
                <>
                  <div className="authority-mode">
                    {data.files.length <= 12 && (
                      <button
                        className="btn subtle"
                        type="button"
                        disabled={files.loading}
                        onClick={() =>
                          onSelect({
                            id: selection.id,
                            paths: data.files.map((file) => file.path),
                          })
                        }
                      >
                        {tr("全选这 ", "Select all ")}{tr("{0} 个文件", "{0} files", data.files.length)}
                      </button>
                    )}
                    <button
                      className="btn subtle"
                      type="button"
                      disabled={!selection.paths.length || files.loading}
                      onClick={() => onSelect({ id: selection.id, paths: [] })}
                    >
                      {tr("清空选择", "Clear")}
                    </button>
                  </div>
                  <fieldset className="authority-file-list">
                    <legend>
                      {tr("允许修改并备份 · 已选 ", "Allow edits and backups · Selected ")}{selected.length} / 12
                    </legend>
                    {data.files.map((file) => {
                      const checked = selection.paths.includes(file.path);
                      const relative = file.path.startsWith(
                        data.candidate.workspace + "/",
                      )
                        ? file.path.slice(data.candidate.workspace.length + 1)
                        : file.path;
                      return (
                        <label className="check authority-file" key={file.path}>
                          <input
                            type="checkbox"
                            aria-label={tr("授权修改 {0}", "Allow edits to {0}", relative)}
                            checked={checked}
                            disabled={
                              files.loading ||
                              (!checked && selected.length >= 12)
                            }
                            onChange={(event) =>
                              onSelect({
                                id: selection.id,
                                paths: event.target.checked
                                  ? [...selection.paths, file.path]
                                  : selection.paths.filter(
                                      (path) => path !== file.path,
                                    ),
                              })
                            }
                          />
                          <span>
                            <code title={file.path}>{relative}</code>
                            <small>
                              {kindNames[file.kind] || file.kind} ·{" "}
                              {Math.max(1, Math.ceil(file.size / 1024))} KiB
                            </small>
                          </span>
                        </label>
                      );
                    })}
                  </fieldset>
                </>
              )}
              {data.files.length === 0 && (
                <p role="status">
                  {tr("没有可直接授权的文件；需要可读取的业务文件及配套语法检查。", "No eligible files. Readable application files and matching syntax checks are required.")}
                </p>
              )}
              {data.truncated && (
                <p role="status">
                  {tr("本次只列出有界范围内的文件，不代表已覆盖整个业务。其他文件可用自定义配置。", "This bounded list may omit files. Use custom configuration for other files.")}
                </p>
              )}
              {selected.length > 0 && (
                <div className="authority-generated">
                  <strong>{tr("将自动配置", "Automatic settings")}</strong>
                  <ul>
                    <li>{tr("修改前备份已勾选的 ", "Back up the selected ")}{tr("{0} 个文件。", "{0} files before editing.", selected.length)}</li>
                    <li>{tr("由独立账户运行对应语法检查。", "A separate account runs the syntax checks.")}</li>
                    <li>
                      {tr("检查已发现的本机端口：", "Check discovered local ports: ")}
                      {data.health_checks
                        .map(
                          (check) =>
                            `${check.address || "127.0.0.1"}:${check.port}`,
                        )
                        .join(tr("、", ", ")) || tr("暂无可用检查", "No checks available")}
                      {tr("。", ".")}
                    </li>
                  </ul>
                </div>
              )}
            </>
          )}
        </section>
      )}
      <p className="authority-boundary">
        {tr("快捷授权仅修改勾选文件。东皇钟不会主动重启服务；如果应用启用了文件监视，修改可能触发重载。 语法检查和端口在线不证明新代码已生效，也不等于漏洞已修复。实际结果以执行回执和后续复测为准。", "Only selected files may change. Donghuang will not initiate a restart, but file watchers may trigger reloads. Syntax and connectivity checks cannot prove the new code is running or fixed. Review receipts and retest.")}
      </p>
    </div>
  );
}
