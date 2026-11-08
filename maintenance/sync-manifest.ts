// Tool bodies are frozen in the manifest for marketplace installation.
// Run after editing tools/*.ts; --check is read-only for CI/regressions.
import { readFileSync, writeFileSync } from "node:fs";
const path = `${import.meta.dir}/../open-bot.plugin.json`;
const original = readFileSync(path, "utf8");
const manifest = JSON.parse(original);
for (const tool of manifest.tools) {
  tool.content = readFileSync(`${import.meta.dir}/../tools/${tool.name}.ts`, "utf8");
}
const updated = JSON.stringify(manifest, null, 2) + "\n";
if (process.argv.includes("--check")) {
  if (updated !== original) throw new Error("Frozen tool bodies differ: run bun maintenance/sync-manifest.ts");
} else writeFileSync(path, updated);
