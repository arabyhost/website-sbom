/**
 * Reads what a website is made of and writes it as an SPDX 2.3 document.
 *
 * In: composer.lock, package-lock.json, a WordPress plugin list (WP-CLI or the text of Site Health), or an SPDX 2.2 or 2.3 file (JSON or tag-value).
 * No network, no DOM. The same file runs on arabyhost.com and in github.com/arabyhost/website-sbom.
 */
import { SPDX_LICENCES } from "./spdx-licences.ts";

export type Kind = "composer" | "npm" | "wordpress-plugin" | "wordpress-theme" | "wordpress-core" | "package";
export type Source = "composer.lock" | "package-lock.json" | "wordpress" | "spdx";
export interface Part {
  key: string;
  kind: Kind;
  name: string;
  version: string;
  /** An SPDX licence expression, or what the maker wrote when it is not one. */
  licence?: string;
  purl?: string;
  maker?: string;
  home?: string;
  download?: string;
  checksum?: { algorithm: string; value: string };
  /** Only needed to build or test the site. */
  dev?: boolean;
  /** Installed and switched off (WordPress). */
  off?: boolean;
  /** The name people see, when it differs. */
  title?: string;
  /** A display name that still has to be looked up on WordPress.org. */
  unnamed?: boolean;
  needs: string[];
}
export interface Bill { source: Source; name?: string; parts: Part[]; first?: string[] }

type Json = Record<string, unknown>;
const isObject = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
const text = (v: unknown) => (typeof v === "string" ? v.trim() : typeof v === "number" ? String(v) : "");
const list = (v: unknown) => (Array.isArray(v) ? v : []);

/** Encodes one part of a package URL. */
const enc = (s: string) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`).replace(/%3A/g, ":");
const composerUrl = (name: string, version: string) => `pkg:composer/${name.toLowerCase().split("/").map(enc).join("/")}@${enc(version)}`;
const npmUrl = (name: string, version: string) => `pkg:npm/${name.split("/").map(enc).join("/")}@${enc(version)}`;

const fromBase64 = (s: string) => Array.from(atob(s), (c) => c.charCodeAt(0).toString(16).padStart(2, "0")).join("");
/** The strongest hash of an npm integrity value. */
function integrity(value: string): Part["checksum"] {
  const found = value.split(/\s+/).map((v) => /^(sha512|sha384|sha256|sha1)-([A-Za-z0-9+/]+=*)$/.exec(v)).filter((m) => m !== null);
  for (const want of ["sha512", "sha384", "sha256", "sha1"]) {
    const m = found.find((f) => f[1] === want);
    if (m) return { algorithm: want.toUpperCase(), value: fromBase64(m[2]!) };
  }
  return undefined;
}

function composer(lock: Json): Bill {
  const parts: Part[] = [];
  const names = new Map<string, string>();
  const read = (value: unknown, dev: boolean) => {
    for (const p of list(value)) {
      if (!isObject(p) || !text(p.name)) continue;
      const name = text(p.name);
      const version = text(p.version);
      const git = isObject(p.source) ? p.source : {};
      const dist = isObject(p.dist) ? p.dist : {};
      const plain = version.replace(/^v(?=\d)/, "");
      const licences = list(p.license).map(text).filter(Boolean);
      const url = text(git.url);
      const key = `composer:${name}`;
      names.set(name, key);
      for (const other of [...Object.keys(isObject(p.replace) ? p.replace : {}), ...Object.keys(isObject(p.provide) ? p.provide : {})]) if (!names.has(other)) names.set(other, key);
      parts.push({
        key, kind: "composer", name, version: plain, dev,
        licence: licences.length > 1 ? `(${licences.join(" OR ")})` : licences[0],
        purl: composerUrl(name, plain),
        maker: list(p.authors).map((a) => (isObject(a) ? text(a.name) : "")).find(Boolean),
        home: text(p.homepage) || undefined,
        download: text(git.type) === "git" && /^https?:/.test(url) ? `git+${url}${text(git.reference) ? `@${text(git.reference)}` : ""}` : text(dist.url) || undefined,
        checksum: /^[0-9a-f]{40}$/i.test(text(dist.shasum)) ? { algorithm: "SHA1", value: text(dist.shasum).toLowerCase() } : undefined,
        needs: Object.keys(isObject(p.require) ? p.require : {}),
      });
    }
  };
  read(lock.packages, false);
  read(lock["packages-dev"], true);
  for (const p of parts) p.needs = [...new Set(p.needs.map((n) => names.get(n)).filter((k) => k !== undefined && k !== p.key))] as string[];
  return { source: "composer.lock", parts };
}

function npm(lock: Json): Bill {
  const parts: Part[] = [];
  const places = new Map<string, Part>();
  const add = (place: string, name: string, p: Json) => {
    const version = text(p.version);
    if (!version || p.link === true) return;
    const url = text(p.resolved);
    const part: Part = {
      key: `npm:${place}`, kind: "npm", name, version, dev: p.dev === true || p.devOptional === true,
      licence: text(p.license) || undefined, purl: npmUrl(name, version),
      download: /^(https?|git\+(https|ssh)):/.test(url) ? url.replace(/#([0-9a-f]{7,40})$/, "@$1") : undefined, checksum: integrity(text(p.integrity)), needs: [],
    };
    places.set(place, part);
    parts.push(part);
  };
  const find = (from: string, name: string) => {
    for (let base = from; ; ) {
      const at = `${base ? `${base}/` : ""}node_modules/${name}`;
      if (places.has(at)) return places.get(at)!.key;
      if (!base) return undefined;
      const cut = base.lastIndexOf("node_modules/");
      base = cut <= 0 ? "" : base.slice(0, cut - 1);
    }
  };
  const wanted = new Map<string, string[]>();
  const all = (p: Json) => ["dependencies", "optionalDependencies", "peerDependencies"].flatMap((k) => Object.keys(isObject(p[k]) ? p[k] : {}));
  const first: string[] = [];
  if (isObject(lock.packages)) {
    for (const [place, p] of Object.entries(lock.packages)) {
      if (!isObject(p)) continue;
      const cut = place.lastIndexOf("node_modules/");
      if (cut >= 0) add(place, text(p.name) || place.slice(cut + 13), p);
      wanted.set(place, all(p));
    }
    const root = isObject(lock.packages[""]) ? lock.packages[""] : {};
    first.push(...all(root), ...Object.keys(isObject(root.devDependencies) ? root.devDependencies : {}));
  } else {
    const walk = (value: unknown, base: string) => {
      if (!isObject(value)) return;
      for (const [name, p] of Object.entries(value)) {
        if (!isObject(p)) continue;
        const place = `${base ? `${base}/` : ""}node_modules/${name}`;
        add(place, name, p);
        wanted.set(place, Object.keys(isObject(p.requires) ? p.requires : {}));
        walk(p.dependencies, place);
      }
    };
    walk(lock.dependencies, "");
  }
  for (const [place, part] of places) part.needs = [...new Set((wanted.get(place) ?? []).map((n) => find(place, n)).filter((k) => k !== undefined && k !== part.key))] as string[];
  return { source: "package-lock.json", name: text(lock.name) || undefined, parts, first: [...new Set(first.map((n) => find("", n)).filter((k) => k !== undefined))] as string[] };
}

const slug = (s: string) => /^[a-z0-9][a-z0-9._-]*$/i.test(s);
const plugin = (name: string, version: string, more: Partial<Part> = {}): Part => {
  const kind = more.kind ?? "wordpress-plugin";
  return { key: `${kind}:${name}`, kind, name, version, needs: [], ...more };
};

/** The text that WordPress puts on the clipboard under Tools, Site Health, Info. It is in English whatever the language of the site. */
function siteHealth(value: string): Bill {
  const parts: Part[] = [];
  let part = "";
  let theme: Json = {};
  let host = "";
  const close = () => {
    const m = /^(.*?)(?: \(([^()]+)\))?$/.exec(text(theme.name));
    if (m?.[1] && text(theme.version)) parts.push(plugin(m[2] ?? m[1], text(theme.version), { kind: "wordpress-theme", unnamed: !m[2], title: m[2] ? m[1] : undefined, maker: text(theme.author) || undefined }));
    theme = {};
  };
  for (const row of value.split(/\r?\n/)) {
    const head = /^### (\S+)(?: \(\d+\))? ###/.exec(row.trim());
    if (head) {
      close();
      part = head[1]!;
      continue;
    }
    if (part === "wp-active-theme" || part === "wp-parent-theme") {
      const m = /^(name|version|author): (.*)$/.exec(row.trim());
      if (m) theme[m[1]!] = m[2];
    } else if (part === "wp-core") {
      const m = /^version: (\d[\w.-]*)/.exec(row.trim());
      if (m) parts.unshift(plugin("wordpress", m[1]!, { kind: "wordpress-core", home: "https://wordpress.org/", licence: "GPL-2.0-or-later", download: `https://wordpress.org/wordpress-${m[1]!}.zip` }));
      host ||= /^(?:home_url|site_url): https?:\/\/([^/\s]+)/.exec(row.trim())?.[1] ?? "";
    } else if (/^(wp-plugins-(active|inactive)|wp-mu-plugins|wp-themes-inactive)$/.test(part)) {
      const m = /^(.+?): (?:author: \(undefined\), )?version: ([^\s,]+)(?:, author: (.*?))?(?: \(latest version: [^)]*\))?(?:, Auto-updates (?:enabled|disabled))?$/.exec(row.trim());
      if (!m || m[2] === "(undefined)") continue;
      const isTheme = part === "wp-themes-inactive";
      const named = isTheme ? /^(.*) \(([^()]+)\)$/.exec(m[1]!) : null;
      parts.push(plugin(named?.[2] ?? m[1]!, m[2]!, { kind: isTheme ? "wordpress-theme" : "wordpress-plugin", unnamed: !named, maker: m[3] || undefined, off: /inactive/.test(part) || undefined }));
    }
  }
  close();
  return { source: "wordpress", name: host || undefined, parts };
}

/** What `wp plugin list` prints: as JSON, as CSV, or as a table. A plain list of names and versions works too. */
function pluginList(value: string): Bill {
  const parts: Part[] = [];
  const add = (name: string, version: string, status = "") => {
    if (slug(name) && /^\d/.test(version) && status !== "dropin") parts.push(plugin(name, version, { off: status === "inactive" || undefined }));
  };
  if (/^\s*\[/.test(value)) {
    for (const p of list(JSON.parse(value))) if (isObject(p)) add(text(p.name), text(p.version), text(p.status));
    return { source: "wordpress", parts };
  }
  const lines = value.split(/\r?\n/).filter((r) => r.trim() && !/^\+[-+]+\+$/.test(r.trim()));
  const cut = [/\|/, /\t/, /,/].find((c) => c.test(lines[0] ?? "")) ?? /\s+/;
  const rows = lines.map((r) => r.trim().replace(/^\||\|$/g, "").split(cut).map((c) => c.trim().replace(/^"(.*)"$/, "$1")));
  const head = rows.findIndex((r) => r.includes("name") && r.includes("version"));
  const [name, version, status] = head < 0 ? [0, 1, -1] : ["name", "version", "status"].map((c) => rows[head]!.indexOf(c)) as [number, number, number];
  // Without a heading, a text only counts as a list when nearly every line is a name and a version.
  if (head < 0 && rows.filter((r) => slug(r[0] ?? "") && /^v?\d/.test(r[1] ?? "")).length < rows.length * 0.8) return { source: "wordpress", parts };
  for (const r of rows.slice(head + 1)) add(r[name] ?? "", (r[version] ?? "").replace(/^v(?=\d)/, ""), r[status]);
  return { source: "wordpress", parts };
}

const KINDS: [RegExp, Kind][] = [[/^pkg:composer\//, "composer"], [/^pkg:npm\//, "npm"], [/^pkg:generic\/wordpress-plugin\//, "wordpress-plugin"], [/^pkg:generic\/wordpress-theme\//, "wordpress-theme"]];
const PLACES: [RegExp, Kind][] = [[/^https:\/\/wordpress\.org\/plugins\//, "wordpress-plugin"], [/^https:\/\/wordpress\.org\/themes\//, "wordpress-theme"], [/^https:\/\/wordpress\.org\/wordpress-/, "wordpress-core"]];
const said = (v: string) => (v && v !== "NOASSERTION" && v !== "NONE" ? v : "");

function fromSpdx(packages: Json[], relations: Json[], name: string): Bill {
  const ids = new Map<string, Part>();
  const described = new Set(relations.filter((r) => r.relationshipType === "DESCRIBES").map((r) => text(r.relatedSpdxElement)));
  for (const p of packages) {
    const id = text(p.SPDXID);
    const refs = list(p.externalRefs).filter(isObject);
    const purl = refs.filter((r) => r.referenceType === "purl").map((r) => text(r.referenceLocator))[0];
    const home = said(text(p.homepage));
    const kind = KINDS.find(([re]) => re.test(purl ?? ""))?.[1] ?? PLACES.find(([re]) => re.test(home) || re.test(text(p.downloadLocation)))?.[1] ?? "package";
    const [sum] = list(p.checksums).filter(isObject);
    ids.set(id, {
      key: id, kind, name: text(p.name), version: said(text(p.versionInfo)), purl, home: home || undefined,
      licence: said(text(p.licenseConcluded)) || said(text(p.licenseDeclared)) || undefined, maker: (said(text(p.supplier)) || said(text(p.originator))).replace(/^(Organization|Person): /, "") || undefined,
      download: said(text(p.downloadLocation)) || undefined, checksum: sum ? { algorithm: text(sum.algorithm), value: text(sum.checksumValue) } : undefined, needs: [],
    });
  }
  const first: string[] = [];
  const roots = [...described].filter((id) => ids.size > described.size && relations.some((r) => r.spdxElementId === id || r.relatedSpdxElement === id) && !ids.get(id)?.purl);
  for (const r of relations) {
    const kind = text(r.relationshipType);
    const back = /^(DEPENDENCY_OF|DEV_DEPENDENCY_OF|BUILD_DEPENDENCY_OF|TEST_DEPENDENCY_OF|CONTAINED_BY)$/.test(kind);
    if (!back && kind !== "DEPENDS_ON" && kind !== "CONTAINS") continue;
    const [from, to] = back ? [text(r.relatedSpdxElement), text(r.spdxElementId)] : [text(r.spdxElementId), text(r.relatedSpdxElement)];
    const target = ids.get(to);
    if (!target) continue;
    if (/^(DEV|TEST)_/.test(kind)) target.dev = true;
    if (roots.includes(from)) first.push(to);
    else ids.get(from)?.needs.push(to);
  }
  const own = roots.length === 1 ? ids.get(roots[0]!)?.name : undefined;
  return { source: "spdx", name: own || name || undefined, parts: [...ids.values()].filter((p) => !roots.includes(p.key)), first: first.length ? [...new Set(first)] : undefined };
}

/** SPDX tag-value: one "Tag: value" in a line, long values between <text> and </text>. */
function tagValue(value: string): Bill {
  const packages: Json[] = [];
  const relations: Json[] = [];
  let now: Json | undefined;
  let name = "";
  for (const m of value.matchAll(/^([A-Za-z][A-Za-z0-9]*):[ \t]*(?:<text>([\s\S]*?)<\/text>|(.*))$/gm)) {
    const [tag, v] = [m[1]!, (m[2] ?? m[3] ?? "").trim()];
    if (tag === "DocumentName") name = v;
    else if (tag === "PackageName") packages.push((now = { name: v, externalRefs: [], checksums: [] }));
    else if (tag === "FileName" || tag === "SnippetSPDXID" || tag === "LicenseID") now = undefined;
    else if (tag === "Relationship") {
      const [a, type, b] = v.split(/\s+/);
      relations.push({ spdxElementId: a, relationshipType: type, relatedSpdxElement: b });
    } else if (now && tag === "ExternalRef") {
      const [cat, type, at] = v.split(/\s+/);
      (now.externalRefs as Json[]).push({ referenceCategory: cat, referenceType: type, referenceLocator: at });
    } else if (now && tag === "PackageChecksum") {
      const [algorithm, checksumValue] = v.split(/:\s*/);
      (now.checksums as Json[]).push({ algorithm, checksumValue });
    } else if (now) {
      const field = ({ SPDXID: "SPDXID", PackageVersion: "versionInfo", PackageSupplier: "supplier", PackageOriginator: "originator", PackageDownloadLocation: "downloadLocation", PackageHomePage: "homepage", PackageLicenseConcluded: "licenseConcluded", PackageLicenseDeclared: "licenseDeclared" } as Record<string, string>)[tag];
      if (field) now[field] = v;
    }
  }
  return fromSpdx(packages, relations, name);
}

/** Reads any of the known files. Throws an Error whose message is "unknown", "broken" or "spdx3". */
export function read(value: string): Bill {
  const all = value.replace(/^\uFEFF/, "").trim();
  if (/^SPDXVersion:/m.test(all)) return tagValue(all);
  if (/^`?### wp-(core|plugins|dropins|paths)/m.test(all)) return siteHealth(all.replace(/^`|`$/g, ""));
  if (all.startsWith("{")) {
    let json: unknown;
    try {
      json = JSON.parse(all);
    } catch {
      throw new Error("broken");
    }
    if (isObject(json)) {
      if (typeof json.spdxVersion === "string") return fromSpdx(list(json.packages).filter(isObject), [...list(json.relationships).filter(isObject), ...list(json.documentDescribes).map((id) => ({ spdxElementId: "SPDXRef-DOCUMENT", relationshipType: "DESCRIBES", relatedSpdxElement: id }))], text(json.name));
      if (JSON.stringify(json["@context"] ?? "").includes("spdx.org")) throw new Error("spdx3");
      if (json.lockfileVersion !== undefined && (json.packages ?? json.dependencies)) return npm(json);
      if (Array.isArray(json.packages) && ("content-hash" in json || "packages-dev" in json)) return composer(json);
    }
    throw new Error("unknown");
  }
  try {
    const bill = pluginList(all);
    if (bill.parts.length) return bill;
  } catch {
    throw new Error("broken");
  }
  throw new Error("unknown");
}

const KNOWN = new Map(SPDX_LICENCES.map((id) => [id.toLowerCase(), id]));
const DEPRECATED = /^(A?L?GPL-[\d.]+)\+$/i;
/** A valid SPDX expression with the official spelling, or a LicenseRef- for whatever is not on the SPDX list. */
export function licence(value: string, extra: Map<string, string>): string {
  let others: [string, string][] = [];
  const own = (s: string, whole = false) => {
    const id = `LicenseRef-${s.replace(/[^A-Za-z0-9.-]+/g, "-").replace(/^-+|-+$/g, "") || "unnamed"}`;
    others = whole ? [[id, s]] : [...others, [id, s]];
    if (whole) extra.set(id, s);
    return id;
  };
  const clean = value.trim().replace(/\s+/g, " ");
  if (!clean || /^(NOASSERTION|NONE)$/.test(clean)) return clean || "NOASSERTION";
  const tokens = clean.replace(/([()])/g, " $1 ").trim().split(" ");
  let open = 0;
  let want = true;
  const out: string[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]!;
    if (t === "(" && want) open++;
    else if (t === ")" && !want && open) open--;
    else if (/^(and|or|with)$/i.test(t) && !want) {
      want = true;
      out.push(t.toUpperCase());
      continue;
    } else if (want && t !== "(" && t !== ")") {
      want = false;
      if (out.at(-1) === "WITH") { out.push(t); continue; }
      const old = DEPRECATED.exec(t);
      const id = KNOWN.get(t.toLowerCase()) ?? (old ? KNOWN.get(`${old[1]!.toLowerCase()}-or-later`) : t.endsWith("+") && KNOWN.has(t.slice(0, -1).toLowerCase()) ? `${KNOWN.get(t.slice(0, -1).toLowerCase())}+` : undefined);
      out.push(id ?? (/^LicenseRef-[A-Za-z0-9.-]+$/.test(t) ? own(t.slice(11)) : own(t)));
      continue;
    } else return own(clean, true);
    out.push(t);
  }
  if (want || open) return own(clean, true);
  for (const [id, s] of others) extra.set(id, s);
  return out.join(" ").replace(/\( /g, "(").replace(/ \)/g, ")");
}

const tidy = (s: string) => s.replace(/[()\s]+/g, " ").trim();

export interface Options { name: string; version?: string; now?: Date; id?: string; maker?: string }

/** The document, as an object in SPDX 2.3's JSON form. */
export function spdx(bill: Bill, { name, version, now = new Date(), id = crypto.randomUUID(), maker }: Options) {
  const extra = new Map<string, string>();
  const ids = new Map<string, string>();
  const used = new Set<string>();
  for (const p of bill.parts) {
    const base = `SPDXRef-Package-${`${p.kind}-${p.name}-${p.version}`.replace(/[^A-Za-z0-9.-]+/g, "-").replace(/-+$/, "")}`;
    let own = base;
    for (let n = 2; used.has(own); n++) own = `${base}-${n}`;
    used.add(own);
    ids.set(p.key, own);
  }
  const root = "SPDXRef-Website";
  const packages = bill.parts.map((p) => {
    const purl = p.purl ?? (p.unnamed || !/^wordpress-(plugin|theme)$/.test(p.kind) ? undefined : `pkg:generic/${p.kind}/${enc(p.name)}@${enc(p.version)}`);
    const refs = purl ? [{ referenceCategory: "PACKAGE-MANAGER", referenceType: "purl", referenceLocator: purl }] : [];
    return {
      SPDXID: ids.get(p.key)!, name: p.name, ...(p.version ? { versionInfo: p.version } : {}),
      supplier: p.maker && p.kind !== "composer" ? `Organization: ${tidy(p.maker)}` : "NOASSERTION",
      ...(p.maker && p.kind === "composer" ? { originator: `Person: ${tidy(p.maker)}` } : {}),
      downloadLocation: p.download ?? "NOASSERTION", filesAnalyzed: false, ...(p.checksum ? { checksums: [{ algorithm: p.checksum.algorithm, checksumValue: p.checksum.value }] } : {}),
      ...(p.home && /^https?:\/\//.test(p.home) ? { homepage: p.home } : {}),
      licenseConcluded: "NOASSERTION", licenseDeclared: p.licence ? licence(p.licence, extra) : "NOASSERTION", copyrightText: "NOASSERTION",
      ...(p.title || p.off ? { comment: [p.title && `Shown in WordPress as: ${p.title}`, p.off && "Installed, not active."].filter(Boolean).join(". ") } : {}), ...(refs.length ? { externalRefs: refs } : {}), primaryPackagePurpose: p.kind === "wordpress-core" ? "APPLICATION" : "LIBRARY",
    };
  });
  const needed = new Set(bill.parts.flatMap((p) => p.needs));
  const first = new Set(bill.first ?? bill.parts.filter((p) => !needed.has(p.key)).map((p) => p.key));
  // A circle of packages that only need each other still belongs to the site.
  const seen = new Set<string>();
  const byKey = new Map(bill.parts.map((p) => [p.key, p]));
  const visit = (key: string) => {
    for (const todo = [key]; todo.length; ) {
      const k = todo.pop()!;
      if (seen.has(k)) continue;
      seen.add(k);
      todo.push(...(byKey.get(k)?.needs ?? []));
    }
  };
  first.forEach(visit);
  for (const p of bill.parts) if (!seen.has(p.key)) { first.add(p.key); visit(p.key); }
  const relationships = [
    { spdxElementId: "SPDXRef-DOCUMENT", relationshipType: "DESCRIBES", relatedSpdxElement: root },
    ...bill.parts.filter((p) => first.has(p.key)).map((p) => p.dev
      ? { spdxElementId: ids.get(p.key)!, relationshipType: "DEV_DEPENDENCY_OF", relatedSpdxElement: root }
      : { spdxElementId: root, relationshipType: "DEPENDS_ON", relatedSpdxElement: ids.get(p.key)! }),
    ...bill.parts.flatMap((p) => p.needs.filter((k) => ids.has(k)).map((k) => ({ spdxElementId: ids.get(p.key)!, relationshipType: "DEPENDS_ON", relatedSpdxElement: ids.get(k)! }))),
  ];
  const label = name.trim() || bill.name || "website";
  return {
    spdxVersion: "SPDX-2.3", dataLicense: "CC0-1.0", SPDXID: "SPDXRef-DOCUMENT", name: label,
    documentNamespace: `https://arabyhost.com/spdxdocs/${label.toLowerCase().replace(/[^a-z0-9.-]+/g, "-").replace(/^-+|-+$/g, "") || "website"}-${id}`,
    creationInfo: { created: `${now.toISOString().slice(0, 19)}Z`, creators: [...(maker ? [`Organization: ${maker}`] : []), "Tool: website-sbom-1.0.0"] },
    packages: [{ SPDXID: root, name: label, ...(version ? { versionInfo: version } : {}), supplier: "NOASSERTION", downloadLocation: "NOASSERTION", filesAnalyzed: false, licenseConcluded: "NOASSERTION", licenseDeclared: "NOASSERTION", copyrightText: "NOASSERTION", primaryPackagePurpose: "APPLICATION" }, ...packages],
    relationships,
    ...(extra.size ? { hasExtractedLicensingInfos: [...extra].map(([licenseId, name]) => ({ licenseId, extractedText: `The package names its licence as: ${name}`, name })) } : {}),
  };
}
export type Document = ReturnType<typeof spdx>;

/** The same document in SPDX's tag-value form. */
export function toTagValue(doc: Document): string {
  const out = [`SPDXVersion: ${doc.spdxVersion}`, `DataLicense: ${doc.dataLicense}`, `SPDXID: ${doc.SPDXID}`, `DocumentName: ${doc.name}`, `DocumentNamespace: ${doc.documentNamespace}`, ...doc.creationInfo.creators.map((c) => `Creator: ${c}`), `Created: ${doc.creationInfo.created}`];
  for (const p of doc.packages as (Document["packages"][number] & { versionInfo?: string; originator?: string; checksums?: { algorithm: string; checksumValue: string }[]; homepage?: string; comment?: string; externalRefs?: { referenceCategory: string; referenceType: string; referenceLocator: string }[] })[]) {
    out.push("", `##### Package: ${p.name}`, "", `PackageName: ${p.name}`, `SPDXID: ${p.SPDXID}`);
    if (p.versionInfo) out.push(`PackageVersion: ${p.versionInfo}`);
    out.push(`PackageSupplier: ${p.supplier}`);
    if (p.originator) out.push(`PackageOriginator: ${p.originator}`);
    out.push(`PackageDownloadLocation: ${p.downloadLocation}`, `PrimaryPackagePurpose: ${p.primaryPackagePurpose}`, "FilesAnalyzed: false");
    for (const c of p.checksums ?? []) out.push(`PackageChecksum: ${c.algorithm}: ${c.checksumValue}`);
    if (p.homepage) out.push(`PackageHomePage: ${p.homepage}`);
    out.push(`PackageLicenseConcluded: ${p.licenseConcluded}`, `PackageLicenseDeclared: ${p.licenseDeclared}`, `PackageCopyrightText: ${p.copyrightText}`);
    if (p.comment) out.push(`PackageComment: <text>${p.comment}</text>`);
    for (const r of p.externalRefs ?? []) out.push(`ExternalRef: ${r.referenceCategory} ${r.referenceType} ${r.referenceLocator}`);
  }
  if (doc.hasExtractedLicensingInfos) {
    out.push("", "##### Other licences");
    for (const l of doc.hasExtractedLicensingInfos) out.push("", `LicenseID: ${l.licenseId}`, `ExtractedText: <text>${l.extractedText}</text>`, `LicenseName: ${l.name}`);
  }
  out.push("", "##### Relationships", "", ...doc.relationships.map((r) => `Relationship: ${r.spdxElementId} ${r.relationshipType} ${r.relatedSpdxElement}`), "");
  return out.join("\n");
}
