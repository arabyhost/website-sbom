/**
 * Asks OSV (osv.dev) which parts of a site have a known hole, and FIRST's EPSS how likely each one is to be used in an attack.
 * Runs only when somebody presses the button: the names and versions of the parts leave the browser, nothing else does.
 */
import type { Part } from "./sbom.ts";

export type Severity = "critical" | "high" | "medium" | "low";
export interface Hole { part: Part; id: string; cve?: string; about: string; severity?: Severity; /** The first version without the hole. */ fixed?: string; /** The last version known to have it, when no fixed one is named. */ last?: string; /** EPSS: 0 to 1. */ chance?: number; link: string }
interface Event { introduced?: string; fixed?: string; last_affected?: string }
interface Range { type: string; events: Event[] }
interface Affected { package?: { name: string; ecosystem: string }; ranges?: Range[]; versions?: string[] }
interface Record_ { id: string; aliases?: string[]; summary?: string; details?: string; withdrawn?: string; severity?: { type: string; score: string }[]; database_specific?: { severity?: string }; affected?: Affected[] }
type Ask = (url: string, body?: unknown) => Promise<unknown>;

const OSV = "https://api.osv.dev/v1";
const WORDPRESS = { "wordpress-plugin": "WordPress:Plugin", "wordpress-theme": "WordPress:Theme", "wordpress-core": "WordPress:Core" } as const;
export const isWordPress = (p: Part): p is Part & { kind: keyof typeof WORDPRESS } => p.kind in WORDPRESS;

/** Compares two versions the way PHP's version_compare does: 1.0-beta < 1.0 < 1.0.1. */
export function compare(a: string, b: string): number {
  const cut = (v: string) => v.toLowerCase().replace(/[-_+]/g, ".").replace(/(\d)([a-z])/g, "$1.$2").replace(/([a-z])(\d)/g, "$1.$2").split(".").filter(Boolean);
  const rank = (s: string | undefined) => (s === undefined ? 0 : /^\d/.test(s) ? 1 : ["dev", "alpha", "a", "beta", "b", "rc"].includes(s) ? -7 + ["dev", "alpha", "a", "beta", "b", "rc"].indexOf(s) : /^(p|pl)$/.test(s) ? 2 : -8);
  const [x, y] = [cut(a), cut(b)];
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const [s, t] = [x[i], y[i]];
    if (rank(s) !== rank(t)) {
      // 1.0 and 1.0.0 are the same release for everybody except version_compare.
      if ((s === undefined && Number(t) === 0) || (t === undefined && Number(s) === 0)) continue;
      return rank(s) < rank(t) ? -1 : 1;
    }
    if (rank(s) === 1 && Number(s) !== Number(t)) return Number(s) < Number(t) ? -1 : 1;
  }
  return 0;
}

/** Whether a version lies in a range, and the version that ends it. */
export function within(version: string, ranges: Range[]): { fixed?: string; last?: string } | null {
  for (const range of ranges) {
    if (range.type === "GIT") continue;
    let open = false;
    let fixed: string | undefined;
    let last: string | undefined;
    for (const e of range.events) {
      if (e.introduced !== undefined && (e.introduced === "0" || compare(version, e.introduced) >= 0)) [open, fixed, last] = [true, undefined, undefined];
      if (e.fixed !== undefined) {
        if (compare(version, e.fixed) >= 0) open = false;
        else if (open) fixed ??= e.fixed;
      }
      if (e.last_affected !== undefined) {
        if (compare(version, e.last_affected) > 0) open = false;
        else if (open) last ??= e.last_affected;
      }
    }
    if (open) return fixed ? { fixed } : { last };
  }
  return null;
}

/** The base score of a CVSS 3 vector. */
export function cvss3(vector: string): number | null {
  const v = Object.fromEntries(vector.split("/").map((p) => p.split(":")) as [string, string][]);
  if (!/^3\./.test(v.CVSS ?? "")) return null;
  const changed = v.S === "C";
  const w = {
    AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[v.AV ?? ""], AC: { L: 0.77, H: 0.44 }[v.AC ?? ""], UI: { N: 0.85, R: 0.62 }[v.UI ?? ""],
    PR: { N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 }[v.PR ?? ""],
  };
  const part = (k: string) => ({ H: 0.56, L: 0.22, N: 0 })[v[k] ?? ""];
  const [c, i, a] = [part("C"), part("I"), part("A")];
  if ([w.AV, w.AC, w.UI, w.PR, c, i, a].some((n) => n === undefined)) return null;
  const base = 1 - (1 - c!) * (1 - i!) * (1 - a!);
  const impact = changed ? 7.52 * (base - 0.029) - 3.25 * (base - 0.02) ** 15 : 6.42 * base;
  if (impact <= 0) return 0;
  const sum = (impact + 8.22 * w.AV! * w.AC! * w.PR! * w.UI!) * (changed ? 1.08 : 1);
  return Math.ceil(Math.min(sum, 10) * 10 - 1e-6) / 10;
}
const grade = (n: number): Severity | undefined => (n >= 9 ? "critical" : n >= 7 ? "high" : n >= 4 ? "medium" : n > 0 ? "low" : undefined);

function severity(r: Record_): Severity | undefined {
  const said = r.database_specific?.severity?.toLowerCase();
  if (said === "moderate") return "medium";
  if (said === "critical" || said === "high" || said === "low") return said;
  const scores = (r.severity ?? []).filter((s) => s.type === "CVSS_V3").map((s) => cvss3(s.score)).filter((n) => n !== null);
  return scores.length ? grade(Math.max(...scores)) : undefined;
}

/** Runs a job for every item, six at a time. */
async function each<T>(items: T[], job: (item: T) => Promise<void>) {
  const left = [...items];
  await Promise.all(Array.from({ length: 6 }, async () => { for (let item = left.shift(); item !== undefined; item = left.shift()) await job(item); }));
}
const plain = (s: string) => s.toLowerCase().replace(/&#0?38;|&amp;/g, "&").replace(/&#8211;|&#8212;|[\u2010-\u2015]/g, "-").replace(/&#8217;|&#0?39;|\u2019/g, "'").replace(/&quot;|&#822[01];/g, '"').replace(/\s+/g, " ").trim();

const letters = (s: string) => plain(s).replace(/[^\p{L}\p{N}]+/gu, "");

/** Site Health gives the name people see. WordPress.org knows the short name behind it. */
export async function lookUp(parts: Part[], ask: Ask): Promise<void> {
  await each(parts.filter((p) => p.unnamed && isWordPress(p)), async (p) => {
    const what = p.kind === "wordpress-theme" ? "themes" : "plugins";
    const found = (await ask(`https://api.wordpress.org/${what}/info/1.2/?action=query_${what}&request[search]=${encodeURIComponent(p.name.replace(/[:|–-] .*$/, "").slice(0, 80))}&request[per_page]=12`)) as { plugins?: Entry[]; themes?: Entry[] };
    const all = found[what] ?? [];
    const name = plain(p.name);
    const maker = letters(p.maker ?? "");
    /** The directory often shows a longer title than the plugin itself: then its maker has to fit too. */
    const byMaker = (e: Entry) => {
      const other = letters(typeof e.author === "string" ? e.author.replace(/<[^>]+>/g, "") : (e.author?.display_name ?? ""));
      return maker.length > 2 && other.length > 2 && (maker.includes(other) || other.includes(maker));
    };
    const match = all.find((e) => plain(e.name) === name) ?? all.find((e) => byMaker(e) && (e.slug === name.replace(/[^a-z0-9]+/g, "-") || new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*[:|,(–-]`).test(plain(e.name))));
    if (!match) return;
    p.home = `https://wordpress.org/${what}/${match.slug}/`;
    p.key = `${p.kind}:${match.slug}`;
    p.title = p.name;
    p.name = match.slug;
    p.unnamed = false;
  });
}
interface Entry { name: string; slug: string; author?: string | { display_name?: string } }

/** Every known hole in these parts, the most dangerous first. */
export async function holes(parts: Part[], ask: Ask): Promise<Hole[]> {
  const out: Hole[] = [];
  const add = (part: Part, r: Record_, end: { fixed?: string; last?: string } | null) => {
    if (r.withdrawn) return;
    const cve = [r.id, ...(r.aliases ?? [])].find((id) => /^CVE-/.test(id));
    if (out.some((h) => h.part === part && (h.id === r.id || (cve !== undefined && h.cve === cve)))) return;
    out.push({ part, id: r.id, cve, about: (r.summary || (r.details ?? "").split(/\n|(?<=\.) /)[0] || "").slice(0, 220), severity: severity(r), fixed: end?.fixed, last: end?.last, link: `https://osv.dev/vulnerability/${encodeURIComponent(r.id)}` });
  };
  await each(parts.filter((p) => isWordPress(p) && !p.unnamed && p.version), async (part) => {
    for (let page: string | undefined = ""; page !== undefined; ) {
      const got = (await ask(`${OSV}/query`, { package: { ecosystem: WORDPRESS[part.kind as keyof typeof WORDPRESS], name: part.name }, ...(page ? { page_token: page } : {}) })) as { vulns?: Record_[]; next_page_token?: string };
      for (const r of got.vulns ?? []) {
        const hit = (r.affected ?? []).filter((a) => a.package?.name === part.name).map((a) => within(part.version, a.ranges ?? [])).find((w) => w !== null);
        if (hit) add(part, r, hit);
      }
      page = got.next_page_token;
    }
  });
  const others = parts.filter((p) => p.purl && !isWordPress(p));
  const byId = new Map<string, Part[]>();
  for (let i = 0; i < others.length; i += 1000) {
    const some = others.slice(i, i + 1000);
    const got = (await ask(`${OSV}/querybatch`, { queries: some.map((p) => ({ package: { purl: p.purl } })) })) as { results?: { vulns?: { id: string }[] }[] };
    got.results?.forEach((r, n) => r.vulns?.forEach((v) => byId.set(v.id, [...(byId.get(v.id) ?? []), some[n]!])));
  }
  await each([...byId], async ([id, hit]) => {
    const r = (await ask(`${OSV}/vulns/${encodeURIComponent(id)}`)) as Record_;
    for (const part of hit) {
      const name = part.name.toLowerCase();
      const ranges = (r.affected ?? []).filter((a) => a.package?.name.toLowerCase() === name).flatMap((a) => a.ranges ?? []);
      add(part, r, within(part.version, ranges));
    }
  });
  const cves = [...new Set(out.map((h) => h.cve).filter((c) => c !== undefined))];
  for (let i = 0; i < cves.length; i += 80) {
    try {
      const got = (await ask(`https://api.first.org/data/v1/epss?limit=100&cve=${cves.slice(i, i + 80).join(",")}`)) as { data?: { cve: string; epss: string }[] };
      for (const d of got.data ?? []) for (const h of out) if (h.cve === d.cve) h.chance = Number(d.epss);
    } catch {
      // The holes are worth showing without their chance.
    }
  }
  const order = { critical: 4, high: 3, medium: 2, low: 1 };
  const weight = (h: Hole) => (h.severity ? order[h.severity] : 0);
  return out.sort((a, b) => (b.chance ?? -1) - (a.chance ?? -1) || weight(b) - weight(a) || a.part.name.localeCompare(b.part.name));
}
