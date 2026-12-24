// Databases name the same flaw differently. The CVE number is the one an owner
// can look up anywhere, so it leads whenever a record has one.
export function advisoryName(f: { vulnerability: string; aliases?: string[] | null }) {
  if (f.vulnerability.startsWith("CVE-")) return f.vulnerability;
  return f.aliases?.find((id) => id.startsWith("CVE-")) || f.vulnerability;
}
