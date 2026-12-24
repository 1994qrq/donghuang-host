// English puts a noun in the singular after one: "1 record", not "1 records".
// The rule looks at the text before the values go in, so a file name or a log
// line that happens to say "1 files" is shown as it was recorded.

const nouns = [
  "accounts", "actions", "addresses", "advisories", "alerts", "assets", "attempts", "batches", "blocks", "bytes",
  "calls", "candidates", "caches", "categories", "changes", "channels", "checks", "claims", "components", "containers",
  "copies", "databases", "days", "decisions", "dependencies", "directories", "edits", "entries", "environments",
  "events", "failures", "files", "findings", "fixes", "gaps", "hours", "identities", "installations", "instances",
  "interfaces", "items", "jobs", "launches", "lines", "links", "listeners", "locations", "logins", "logs", "machines",
  "mappings", "matches", "members", "minutes", "models", "nodes", "notes", "observations", "occurrences", "packages",
  "packets", "pages", "parameters", "paths", "places", "ports", "problems", "processes", "programs", "records",
  "references", "refusals", "reminders", "requests", "rounds", "rules", "samples", "seconds", "services", "shares",
  "signals", "sites", "sockets", "sources", "suggestions", "targets", "timers", "times", "tokens", "versions",
  "weaknesses", "writes",
].join("|");
// Only words that describe the noun may stand between it and the number.
const between = [
  "active", "additional", "affected", "attacking", "baseline", "blocked", "change", "connection", "custom",
  "destination", "different", "distinct", "duplicate", "earlier", "exact", "excluded", "existing", "file", "fixed",
  "guessing", "historical", "identical", "installed", "internal", "known", "linked", "listener", "listening", "local",
  "login", "matching", "module", "more", "network", "older", "other", "outstanding", "parent", "password", "possible",
  "process", "reasoning", "related", "request", "retained", "risk", "root", "security", "service", "similar",
  "successful", "system", "targeted", "task", "traceable", "unique", "version", "vulnerability", "web",
].join("|");
const verbs: Record<string, string> = { are: "is", were: "was", have: "has", need: "needs", lack: "lacks", do: "does" };
const phrase = new RegExp(
  `(\\{(\\d+)\\} (?:(?:${between}) ){0,3})(${nouns})\\b(?: or (${nouns})\\b)?(?: (${Object.keys(verbs).join("|")})\\b)?`,
  "g",
);

const single = (noun: string) =>
  noun.endsWith("ies") ? `${noun.slice(0, -3)}y` : noun.replace(/(?<=ss|x|tch)es$|(?<=nch)es$|s$/, "");

/** The template as it reads with these values: singular where the count is one. */
export function counted(template: string, value: (slot: number) => unknown): string {
  return template.replace(phrase, (whole, head: string, slot: string, noun: string, other?: string, verb?: string) =>
    String(value(Number(slot))) !== "1" ? whole
      : head + single(noun) + (other ? ` or ${single(other)}` : "") + (verb ? ` ${verbs[verb]}` : ""));
}
