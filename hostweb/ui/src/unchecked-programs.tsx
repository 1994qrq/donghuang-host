import { tr } from "./language";

export type UncheckedProgram = { name: string; executable: string; container?: boolean };

const SHOWN = 6;

/** Running services the scan could say nothing about. Without this line the
 *  list is silent on them, which reads as "no vulnerability". */
export function UncheckedPrograms({ rows }: { rows?: UncheckedProgram[] }) {
  if (!rows?.length) return null;
  const names = [...new Set(rows.map((row) => row.name))];
  const listed = names.slice(0, SHOWN).join(tr("、", ", "));
  return (
    <details className="help">
      <summary>
        {names.length > SHOWN
          ? tr("没有查漏洞的运行程序：{0} 等 {1} 个", "Running programs not checked for vulnerabilities: {0} and others, {1} in total", listed, names.length)
          : tr("没有查漏洞的运行程序：{0}", "Running programs not checked for vulnerabilities: {0}", listed)}
      </summary>
      <p>
        {tr(
          "它们不是用系统软件包安装的，或者运行在容器里，版本没有核验。这份清单没有它们，不表示它们没有漏洞。请按官方公告核对版本，容器请核对镜像版本。",
          "They were not installed as system packages or run in a container, so their versions are unverified. Missing from this list does not mean safe. Check each version against its vendor's advisories, and image versions for containers.",
        )}
      </p>
      <ul>
        {rows.map((row) => (
          <li key={`${row.container ? "c" : "h"}:${row.executable}`}>
            <code>{row.executable}</code>
            {row.container && tr("（容器内）", " (in a container)")}
          </li>
        ))}
      </ul>
    </details>
  );
}
