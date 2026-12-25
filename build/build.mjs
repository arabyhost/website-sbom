// Takes the types out of src/*.ts and writes dist/*.js. No dependencies: Node.js does it.
import fs from "node:fs";
import { stripTypeScriptTypes } from "node:module";
const root = new URL("..", import.meta.url);
fs.mkdirSync(new URL("dist/", root), { recursive: true });
for (const name of fs.readdirSync(new URL("src/", root))) {
  const code = stripTypeScriptTypes(fs.readFileSync(new URL(`src/${name}`, root), "utf8"));
  fs.writeFileSync(new URL(`dist/${name.replace(/\.ts$/, ".js")}`, root), code.replace(/(from "\.\/[\w-]+)\.ts"/g, '$1.js"').replace(/[ \t]+$/gm, "").replace(/\n{3,}/g, "\n\n"));
}
