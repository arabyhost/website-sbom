# website-sbom

Writes an [SPDX](https://spdx.dev) document from what a website is made of, and lists the parts with a known vulnerability.

It reads:

- `composer.lock` (PHP, Laravel, Drupal, Magento)
- `package-lock.json` (npm, versions 1 to 3)
- a WordPress site: the output of `wp plugin list`, or the text that **Tools → Site Health → Info → Copy site info to clipboard** gives, for owners without a terminal
- an existing SPDX 2.2 or 2.3 document, JSON or tag-value

There is a page that does the same without installing anything: [SBOM generator](https://arabyhost.com/en/tools/sbom-generator/), also [in Arabic](https://arabyhost.com/tools/sbom-generator/).

## Use it

Node.js 20 or newer. No dependencies.

```sh
npx github:arabyhost/website-sbom --name example.com -o example.spdx.json composer.lock package-lock.json
wp plugin list --format=csv | npx github:arabyhost/website-sbom --name example.com -f tag-value -
npx github:arabyhost/website-sbom --holes composer.lock
```

Several files become one document. `--help` shows the other options. With `--holes` the exit code is 1 when something was found, so a build can stop on it.

From code:

```js
import { read, spdx, toTagValue, holes } from "./dist/index.js";

const bill = read(fs.readFileSync("composer.lock", "utf8"));
const document = spdx(bill, { name: "example.com", maker: "Example" });
fs.writeFileSync("example.spdx", toTagValue(document));
```

## What is in the document

SPDX 2.3. The website is one package, described by the document. Every component is a package with its version, the licence its maker declares, where it was downloaded from, its checksum when the lock file has one, and a [package URL](https://github.com/package-url/purl-spec). `DEPENDS_ON` says which component needs which, and `DEV_DEPENDENCY_OF` marks tools that are not on the live site.

- Licences are checked against the SPDX License List (of 25 November 2026). What is not on it becomes a `LicenseRef-`, with the maker's own words beside it.
- `licenseConcluded` stays `NOASSERTION`: nobody has read the code.
- WordPress does not record licences or checksums of installed plugins, so those fields say `NOASSERTION`. A plugin gets a `pkg:generic/wordpress-plugin/…` package URL, because WordPress has no type of its own.

Every document the tests write, up to several hundred packages, is checked with both of the SPDX project's validators: [spdx-tools](https://github.com/spdx/tools-python) and [tools-java](https://github.com/spdx/tools-java).

## Known vulnerabilities

`--holes` sends the names and versions of the components to [OSV](https://osv.dev), which also knows WordPress plugins and themes, and the CVE numbers to [FIRST](https://www.first.org/epss/) for the chance that each one is used in an attack within 30 days. The name of your site is not sent. The list starts with the likeliest.

Plugins sold outside WordPress.org are listed in the document, and vulnerabilities in them are often missing from public databases.

## Tests

`npm test` works offline.

MIT, by [ArabyHost](https://arabyhost.com/en/). ArabyHost supports SPDX and is not part of the SPDX project.
