import { tr } from "./language";
import { time } from "./components";
import type { Alert, AlertPlace } from "./types";

// One alert can stand for thousands of script changes, of which only the last
// records are kept. Its places say where all of them were made. What stands
// alone comes first: installing a plugin fills directories, and a file somebody
// else drops at the same moment does not lie in one of them.
const byAttention = (a: AlertPlace, b: AlertPlace) =>
  Number(!!a.scope) - Number(!!b.scope) || a.count - b.count || Date.parse(b.last) - Date.parse(a.last);

export const placesOf = (alert: Alert) => [...(alert.places || [])].sort(byAttention);

function where(p: AlertPlace): string {
  const dir = p.path.replace(/\/$/, "");
  const latest = (p.latest || "").replace(`${dir}/`, "");
  if (p.scope === "files") return tr("{0}/ 里的多个文件，最近一个是 {1}", "several files in {0}/, most recently {1}", dir, latest);
  if (p.scope === "tree") return tr("{0}/ 及其子目录，最近一个是 {1}", "{0}/ and the directories below it, most recently {1}", dir, latest);
  return p.path;
}

export function ChangedPlaces({ alert }: { alert: Alert }) {
  const places = placesOf(alert);
  const count = alert.count || 1;
  if (!places.length || count < 2) return null;
  const unplaced = count - places.reduce((n, p) => n + p.count, 0);
  const mixed = places.some((p) => p.scope) && places.some((p) => !p.scope);
  return (
    <>
      <p>{tr("一共 {0} 次改动，位置如下：", "{0} changes in all, made in these places:", count)}</p>
      <ul className="inbox-items">
        {places.map((p) => (
          <li key={`${p.scope || "file"}:${p.path}`}>
            <span>{time(p.last)}</span>
            <code>{where(p)}</code>
            <em>×{p.count}</em>
          </li>
        ))}
        {unplaced > 0 && <li className="quiet">{tr("另有 {0} 次改动没有留下位置", "The place of {0} more changes was not recorded", unplaced)}</li>}
      </ul>
      {mixed && <p>{tr("成批改动多半来自安装或更新。单独列出的文件不在那些目录里，要分别核对。", "Many changes in one directory usually come from an installation or update. The files listed on their own lie outside those directories. Check them separately.")}</p>}
    </>
  );
}
