#!/usr/bin/env node
import fs from "node:fs";
import { parseArgs } from "node:util";
import { holes, lookUp, read, spdx, toTagValue } from "../dist/index.js";

const help = `website-sbom: writes an SPDX 2.3 document from what a website is made of

  website-sbom [options] <file> [<file> ...]

A file is a composer.lock, a package-lock.json, the output of "wp plugin list --format=csv", the text of
WordPress's Site Health page, or an SPDX 2.2 or 2.3 document. A dash reads from standard input.

  -n, --name <name>         name of the website, such as example.com
  -f, --format <format>     json (default) or tag-value
  -o, --output <file>       write to a file instead of the screen
      --organization <name> who made the document
      --holes               list known vulnerabilities instead (asks osv.dev and first.org)
      --look-up             find the WordPress.org name of plugins that came from Site Health
      --no-dev              leave out what is only needed to build or test
  -h, --help
`;
const ask = async (url, body) => {
  const answer = await fetch(url, { ...(body ? { method: "POST", body: JSON.stringify(body) } : {}), signal: AbortSignal.timeout(30_000) });
  if (!answer.ok) throw new Error(`${new URL(url).host} answered ${answer.status}`);
  return answer.json();
};
const WORDS = { unknown: "this is none of the files website-sbom reads", broken: "the file is cut or damaged", spdx3: "SPDX 3 documents are not read yet" };

try {
  const { values: v, positionals } = parseArgs({
    allowPositionals: true,
    options: { name: { type: "string", short: "n" }, format: { type: "string", short: "f", default: "json" }, output: { type: "string", short: "o" }, organization: { type: "string" }, holes: { type: "boolean" }, "look-up": { type: "boolean" }, "no-dev": { type: "boolean" }, help: { type: "boolean", short: "h" } },
  });
  if (v.help || !positionals.length) {
    process.stdout.write(help);
    process.exit(v.help ? 0 : 2);
  }
  if (!["json", "tag-value"].includes(v.format)) throw new Error(`--format is json or tag-value, not ${v.format}`);
  const bills = positionals.map((file) => {
    try {
      return read(fs.readFileSync(file === "-" ? 0 : file, "utf8"));
    } catch (e) {
      throw new Error(`${file}: ${WORDS[e.message] ?? e.message}`);
    }
  });
  const bill = { ...bills[0], name: v.name ?? bills.find((b) => b.name)?.name, parts: bills.flatMap((b) => b.parts), first: bills.every((b) => b.first) ? bills.flatMap((b) => b.first) : undefined };
  if (v["no-dev"]) bill.parts = bill.parts.filter((p) => !p.dev);
  if (v["look-up"] || v.holes) await lookUp(bill.parts, ask);
  let out;
  let bad = false;
  if (v.holes) {
    const found = await holes(bill.parts, ask);
    bad = found.length > 0;
    out = found.map((h) => [h.cve ?? h.id, h.severity ?? "-", h.chance === undefined ? "-" : `${(h.chance * 100).toFixed(1)}%`, `${h.part.name} ${h.part.version}`, h.fixed ? `fixed in ${h.fixed}` : h.last ? `newer than ${h.last}` : "-", h.about].join("\t")).join("\n") + (bad ? "\n" : "");
    for (const p of bill.parts.filter((p) => p.unnamed)) console.error(`not checked, no such name on WordPress.org: ${p.name}`);
  } else {
    const doc = spdx(bill, { name: bill.name ?? "website", maker: v.organization });
    out = v.format === "json" ? `${JSON.stringify(doc, null, 2)}\n` : toTagValue(doc);
  }
  if (v.output) fs.writeFileSync(v.output, out);
  else process.stdout.write(out);
  process.exitCode = bad ? 1 : 0;
} catch (e) {
  console.error(`website-sbom: ${e.message}`);
  process.exitCode = 2;
}
