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
const kindNames: Record<string, string> = {
  json: "JSON",
  toml: "TOML",
  python_ast: "Python 语法",
  node_syntax: "Node 语法",
};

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
        <h3>1. 选择业务</h3>
        <p>系统自动带出业务目录、备份和检查条件，无需手填服务器路径。</p>
        <ErrorBox message={candidates.error} />
        {candidates.error && (
          <button className="btn subtle" onClick={candidates.retry}>
            重试读取业务
          </button>
        )}
        {candidates.loading && !candidates.data && (
          <p role="status">正在读取已发现的业务…</p>
        )}
        {candidates.data && (
          <>
            <label>
              选择已发现的业务
              <select
                aria-label="选择已发现的业务"
                value={selection.id}
                onChange={(event) => choose(event.target.value)}
              >
                <option value="">请选择一个业务</option>
                {(candidates.data.items || []).map((item) => (
                  <option
                    key={item.id}
                    value={item.id}
                    disabled={!item.available}
                  >
                    {item.label}
                    {item.ports?.length
                      ? ` · 端口 ${item.ports.join(" / ")}`
                      : ""}
                    {!item.available
                      ? ` · ${item.reason || "需要自定义配置"}`
                      : ""}
                  </option>
                ))}
              </select>
            </label>
            {candidates.data.collected_at && (
              <small>资产采集于 {time(candidates.data.collected_at)}</small>
            )}
            {candidates.data.detail && (
              <details className="authority-discovery-note">
                <summary>发现范围与限制</summary>
                <p>{candidates.data.detail}</p>
              </details>
            )}
            {!candidates.data.items?.some((item) => item.available) && (
              <p role="status">
                暂时没有具备快捷模板的业务。可切换到自定义配置，按实际业务设置检查条件。
              </p>
            )}
            <button
              className="btn subtle"
              type="button"
              onClick={candidates.retry}
            >
              重新读取业务列表
            </button>
          </>
        )}
      </section>
      {selection.id && (
        <section className="section-card form-stack">
          <h3>2. 选择允许修改的文件</h3>
          <ErrorBox message={files.error} />
          {files.error && (
            <button className="btn subtle" onClick={files.retry}>
              重试核对文件
            </button>
          )}
          {files.loading && <p role="status">正在核对所选业务的可用文件…</p>}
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
                  <summary>可选文件范围与检查含义</summary>
                  <p>{data.detail}</p>
                </details>
              )}
              {selection.paths.length !== selected.length && (
                <p role="status">
                  部分已选文件已不在当前可用列表中，请清空后重新选择；不会提交旧文件范围。
                </p>
              )}
              {!data.candidate.available && (
                <p role="status">
                  {data.candidate.reason || "当前业务尚不支持快捷授权。"}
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
                        全选这 {data.files.length} 个文件
                      </button>
                    )}
                    <button
                      className="btn subtle"
                      type="button"
                      disabled={!selection.paths.length || files.loading}
                      onClick={() => onSelect({ id: selection.id, paths: [] })}
                    >
                      清空选择
                    </button>
                  </div>
                  <fieldset className="authority-file-list">
                    <legend>
                      允许修改并备份 · 已选 {selected.length} / 12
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
                            aria-label={`授权修改 ${relative}`}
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
                  没有可直接授权的文件；需要可读取的业务文件及配套语法检查。
                </p>
              )}
              {data.truncated && (
                <p role="status">
                  本次只列出有界范围内的文件，不代表已覆盖整个业务。其他文件可用自定义配置。
                </p>
              )}
              {selected.length > 0 && (
                <div className="authority-generated">
                  <strong>将自动配置</strong>
                  <ul>
                    <li>修改前备份已勾选的 {selected.length} 个文件。</li>
                    <li>由独立账户运行对应语法检查。</li>
                    <li>
                      检查已发现的本机端口：
                      {data.health_checks
                        .map(
                          (check) =>
                            `${check.address || "127.0.0.1"}:${check.port}`,
                        )
                        .join("、") || "暂无可用检查"}
                      。
                    </li>
                  </ul>
                </div>
              )}
            </>
          )}
        </section>
      )}
      <p className="authority-boundary">
        快捷授权仅修改勾选文件。东皇钟不会主动重启服务；如果应用启用了文件监视，修改可能触发重载。
        语法检查和端口在线不证明新代码已生效，也不等于漏洞已修复。实际结果以执行回执和后续复测为准。
      </p>
    </div>
  );
}
