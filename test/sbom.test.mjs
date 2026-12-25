import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import test from "node:test";
import { compare, cvss3, holes, licence, lookUp, read, spdx, toTagValue, within } from "../dist/index.js";

const file = (name) => fs.readFileSync(new URL(`fixtures/${name}`, import.meta.url), "utf8");
const at = (bill, name) => bill.parts.find((p) => p.name === name);
const fixed = { name: "example.com", now: new Date("2026-12-25T10:00:00Z"), id: "00000000-0000-4000-8000-000000000000" };

test("composer.lock: versions, licences, places and who needs whom", () => {
  const bill = read(file("composer.lock"));
  assert.equal(bill.source, "composer.lock");
  assert.deepEqual(bill.parts.map((p) => `${p.name} ${p.version}${p.dev ? " dev" : ""}`), ["guzzlehttp/guzzle 7.4.2", "guzzlehttp/psr7 2.2.1", "acme/client 1.0.3", "phpunit/phpunit 10.5.0 dev"]);
  assert.deepEqual(at(bill, "guzzlehttp/guzzle").needs, ["composer:guzzlehttp/psr7", "composer:acme/client"]);
  assert.equal(at(bill, "guzzlehttp/guzzle").download, "git+https://github.com/guzzle/guzzle.git@ac1ec1cd9b5624694c3a40be801d94137afb12b4");
  assert.deepEqual(at(bill, "acme/client").checksum, { algorithm: "SHA1", value: "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12" });
  assert.equal(at(bill, "acme/client").licence, "(GPL-2.0-or-later OR proprietary)");
});

test("package-lock.json: nested versions, scopes, links and build tools", () => {
  const bill = read(file("package-lock.json"));
  assert.equal(bill.name, "shop-theme");
  assert.deepEqual(bill.parts.map((p) => p.purl), ["pkg:npm/lodash@4.17.15", "pkg:npm/a@1.0.0", "pkg:npm/lodash@3.10.1", "pkg:npm/%40scope/pack@1.2.0", "pkg:npm/sass@1.70.0"]);
  assert.deepEqual(at(bill, "a").needs, ["npm:node_modules/a/node_modules/lodash"]);
  assert.equal(at(bill, "lodash").checksum.algorithm, "SHA512");
  assert.equal(at(bill, "lodash").checksum.value.length, 128);
  assert.equal(bill.first.length, 4);
});

test("an old package-lock.json", () => {
  const bill = read(JSON.stringify({ name: "old", lockfileVersion: 1, dependencies: { a: { version: "1.0.0", requires: { b: "1" }, dependencies: { b: { version: "1.0.0" } } }, b: { version: "2.0.0", dev: true } } }));
  assert.deepEqual(at(bill, "a").needs, ["npm:node_modules/a/node_modules/b"]);
  assert.equal(bill.parts.length, 3);
});

test("WordPress's Site Health text", () => {
  const bill = read(file("site-health.txt"));
  assert.equal(bill.name, "shop.example.com");
  assert.deepEqual(bill.parts.map((p) => [p.kind, p.name, p.version, p.off ?? false]), [
    ["wordpress-core", "wordpress", "6.4.1", false], ["wordpress-theme", "astra", "4.6.0", false], ["wordpress-theme", "twentytwentyfour", "1.0", true],
    ["wordpress-plugin", "Contact Form 7", "5.8.3", false], ["wordpress-plugin", "Elementor", "3.18.0", false], ["wordpress-plugin", "WooCommerce", "8.3.1", false], ["wordpress-plugin", "Our own shipping rules", "1.2", false], ["wordpress-plugin", "Hello Dolly", "1.7.2", true],
  ]);
  assert.equal(at(bill, "Contact Form 7").maker, "Takayuki Miyoshi");
});

test("WP-CLI's list as CSV, JSON, a table and a plain list", () => {
  const want = [["contact-form-7", "5.8.3"], ["elementor", "3.18.0"], ["akismet", "5.7.2"]];
  const table = "+----------------+----------+--------+---------+\n| name           | status   | update | version |\n+----------------+----------+--------+---------+\n| contact-form-7 | active   | none   | 5.8.3   |\n| elementor      | active   | none   | 3.18.0  |\n| akismet        | inactive | none   | 5.7.2   |\n+----------------+----------+--------+---------+";
  const json = JSON.stringify(want.map(([name, version]) => ({ name, status: "active", update: "none", version })));
  for (const text of [file("plugins.csv"), json, table, "contact-form-7 5.8.3\nelementor 3.18.0\nakismet v5.7.2"]) assert.deepEqual(read(text).parts.map((p) => [p.name, p.version]), want);
});

test("what is not one of these files is refused", () => {
  for (const [text, why] of [["hello world", "unknown"], ["{\"a\":1}", "unknown"], ["{\"packages\":[", "broken"], ["", "unknown"], [JSON.stringify({ "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [] }), "spdx3"]]) assert.throws(() => read(text), { message: why });
});

test("licences: official spelling, and a reference for the rest", () => {
  const extra = new Map();
  assert.equal(licence("(mit or apache-2.0)", extra), "(MIT OR Apache-2.0)");
  assert.equal(licence("GPL-2.0-or-later WITH Classpath-exception-2.0", extra), "GPL-2.0-or-later WITH Classpath-exception-2.0");
  assert.equal(extra.size, 0);
  assert.equal(licence("SEE LICENSE IN LICENSE.md", extra), "LicenseRef-SEE-LICENSE-IN-LICENSE.md");
  assert.equal(licence("(GPL-2.0-or-later OR proprietary)", extra), "(GPL-2.0-or-later OR LicenseRef-proprietary)");
  assert.deepEqual([...extra.values()], ["SEE LICENSE IN LICENSE.md", "proprietary"]);
});

for (const name of ["composer.lock", "package-lock.json", "site-health.txt", "plugins.csv"]) {
  test(`${name} is the same after a trip through JSON and tag-value`, () => {
    const bill = read(file(name));
    const doc = spdx(bill, fixed);
    const text = toTagValue(doc);
    for (const back of [read(JSON.stringify(doc)), read(text)]) {
      assert.equal(back.name, "example.com");
      assert.deepEqual(back.parts.map((p) => [p.name, p.version, p.needs.length, p.dev ?? false]), bill.parts.map((p) => [p.name, p.version, p.needs.length, p.dev && spdx(bill, fixed).relationships.some((r) => r.relationshipType === "DEV_DEPENDENCY_OF" && r.spdxElementId.includes(p.name.replace("/", "-"))) ? true : false]));
    }
    assert.equal(new Set(doc.packages.map((p) => p.SPDXID)).size, doc.packages.length);
    assert.ok(doc.packages.every((p) => /^SPDXRef-[A-Za-z0-9.-]+$/.test(p.SPDXID)));
  });
}

test("every package hangs on the website, also a circle", () => {
  const bill = { source: "composer.lock", parts: ["a", "b"].map((n) => ({ key: n, kind: "composer", name: n, version: "1", needs: [n === "a" ? "b" : "a"] })) };
  assert.equal(spdx(bill, fixed).relationships.filter((r) => r.spdxElementId === "SPDXRef-Website").length, 1);
});

test("versions are compared the way WordPress does", () => {
  for (const [a, b, want] of [["1.0", "1.0.0", 0], ["1.0-beta", "1.0", -1], ["5.8.3", "5.8.10", -1], ["6.5.0.1", "6.5", 1], ["2.0rc1", "2.0", -1], ["2.0", "2.0.1", -1]]) assert.equal(compare(a, b), want, `${a} ${b}`);
  assert.deepEqual(within("5.8.3", [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "5.8.4" }] }]), { fixed: "5.8.4" });
  assert.deepEqual(within("5.8.3", [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { last_affected: "5.8.3" }] }]), { last: "5.8.3" });
  assert.equal(within("5.8.4", [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "5.8.4" }] }]), null);
  assert.equal(within("2.0", [{ type: "ECOSYSTEM", events: [{ introduced: "2.1" }, { fixed: "2.2" }] }]), null);
});

test("CVSS 3 base scores", () => {
  assert.equal(cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10);
  assert.equal(cvss3("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), 8.8);
  assert.equal(cvss3("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1);
  assert.equal(cvss3("CVSS:4.0/AV:N"), null);
});

test("known holes: only those of the installed version, the likeliest first", async () => {
  const asked = [];
  const ask = async (url, body) => {
    asked.push(url);
    if (url.includes("api.wordpress.org")) return { plugins: url.includes("Elementor") ? [{ name: "Elementor Website Builder &#8211; more than just a page builder", slug: "elementor", author: "<a href=\"#\">Elementor.com</a>" }] : [{ name: "Shipping rules", slug: "shipping", author: "Another" }] };
    if (url.endsWith("/query")) return body.package.name !== "elementor" ? {} : body.page_token
      ? { vulns: [{ id: "CVE-3", summary: "old", affected: [{ package: { name: "elementor" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "3.0" }] }] }] }] }
      : { next_page_token: "2", vulns: [{ id: "CVE-1", summary: "one", severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H" }], affected: [{ package: { name: "elementor" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "3.18.2" }] }] }] }, { id: "GHSA-x", aliases: ["CVE-2"], details: "Two. More.", affected: [{ package: { name: "elementor" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { last_affected: "3.19" }] }] }] }] };
    if (url.includes("first.org")) return { data: [{ cve: "CVE-2", epss: "0.4" }, { cve: "CVE-1", epss: "0.1" }] };
    throw new Error(url);
  };
  const { parts } = read(file("site-health.txt"));
  await lookUp(parts, ask);
  assert.deepEqual(parts.filter((p) => p.unnamed).map((p) => p.name), ["Contact Form 7", "WooCommerce", "Our own shipping rules", "Hello Dolly"]);
  const found = await holes(parts, ask);
  assert.deepEqual(found.map((h) => [h.cve, h.about, h.severity, h.fixed, h.last, h.chance]), [["CVE-2", "Two.", undefined, undefined, "3.19", 0.4], ["CVE-1", "one", "high", "3.18.2", undefined, 0.1]]);
  assert.ok(asked.every((u) => !u.includes("shop.example.com")));
});

test("the command", () => {
  const run = (...args) => execFileSync(process.execPath, [new URL("../bin/website-sbom.mjs", import.meta.url).pathname, ...args], { encoding: "utf8", cwd: new URL("fixtures", import.meta.url).pathname });
  const doc = JSON.parse(run("--name", "example.com", "--no-dev", "composer.lock", "plugins.csv"));
  assert.deepEqual([doc.name, doc.packages.length], ["example.com", 7]);
  assert.match(run("-f", "tag-value", "package-lock.json"), /^SPDXVersion: SPDX-2\.3\n/);
  assert.throws(() => run("site-health.txt", "../sbom.test.mjs"), /none of the files/);
});
