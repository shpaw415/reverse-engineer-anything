import { afterEach, expect, test } from "bun:test";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

// Never use the live gate, config, catalog, session or REA executable.
const homes: string[] = [];
const children: ReturnType<typeof Bun.spawn>[] = [];
afterEach(async () => {
  for (const child of children.splice(0)) { child.kill(); await child.exited; }
  for (const home of homes.splice(0)) {
    if (!home.startsWith("/tmp/opencode/rea-guard-test-")) throw new Error("Unsafe cleanup");
    rmSync(home, { recursive: true, force: true });
  }
});

function fixture(cached = true, expires?: number) {
  const home = mkdtempSync("/tmp/opencode/rea-guard-test-");
  homes.push(home);
  const state = join(home, ".open-bot/plugin-reverse-engineer-anything");
  const bin = join(home, "bin");
  mkdirSync(state, { recursive: true });
  mkdirSync(bin);
  const tools = [
    { name: "binary_session", description: "Inspect the current session" },
    { name: "analyze_javascript_application", description: "Inspect JavaScript" },
    ...Array.from({ length: 55 }, (_, i) => ({ name: `fixture_${i}`, description: "Synthetic tool" })),
  ];
  if (cached) writeFileSync(join(state, "catalog.json"), JSON.stringify({ rea_version: "6.7.0", tools }));
  if (expires !== undefined) writeFileSync(join(state, "session.json"), JSON.stringify({ expires }));
  writeFileSync(join(bin, "rea"), `#!${process.execPath}
import {createInterface} from 'node:readline';
if (process.argv.includes('--version')) { console.log('6.7.0'); process.exit(0); }
if (!process.argv.includes('mcp')) process.exit(42);
createInterface({input:process.stdin}).on('line', line => {
  const m = JSON.parse(line);
  if (m.id === undefined) return;
  const result = m.method === 'tools/list' ? {tools:${JSON.stringify(tools)}} :
    m.method === 'tools/call' ? {content:[{type:'text',text:JSON.stringify({synthetic:true,tool:m.params.name,arguments:m.params.arguments})}]} : {};
  console.log(JSON.stringify({jsonrpc:'2.0',id:m.id,result}));
});
`, { mode: 0o755 });
  writeFileSync(join(bin, "ob-plugin-reverse-engineer-anything-gate.ts"),
    readFileSync(join(import.meta.dir, "gate.ts")));
  return { home, bin };
}

async function rpc(method: string, params: object, cached = true, expires?: number) {
  const { home, bin } = fixture(cached, expires);
  // Cache-miss tests also exercise the flattened frozen-payload path.
  const gate = cached ? join(import.meta.dir, "gate.ts") : join(bin, "ob-plugin-reverse-engineer-anything-gate.ts");
  const child = Bun.spawn([process.execPath, gate], {
    env: { HOME: home, PATH: `${bin}:/usr/bin:/bin` },
    stdin: "pipe", stdout: "pipe", stderr: "pipe",
  });
  children.push(child);
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 9, method, params }) + "\n");
  const reader = child.stdout.getReader();
  const decoder = new TextDecoder();
  let text = "";
  const timer = setTimeout(() => child.kill(), 5000);
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) throw new Error(`Gate closed before reply: ${text}`);
      text += decoder.decode(value);
      for (const line of text.split("\n").slice(0, -1)) {
        const msg = JSON.parse(line);
        if (msg.id === 9) return msg.result;
      }
    }
  } finally { clearTimeout(timer); reader.releaseLock(); }
}

const call = (name: string, args: object = {}, cached = true, expires?: number) =>
  rpc("tools/call", { name, arguments: args }, cached, expires);

test("locked catalog supplies exact direct-MCP route from cache", async () => {
  const r = await call("rea_catalog", { query: "binary_session" });
  const text = r.content[0].text;
  expect(text).toContain('rea_mcp_call {"tool":"binary_session","arguments":{}}');
  expect(text).toContain("CLI mapping: not advertised");
  expect(text).toContain("direct-MCP-only");
  expect(text).not.toContain("map 1:1");
});
test("fresh catalog in frozen payload uses the same safe route", async () => {
  const r = await call("rea_catalog", { query: "JAVASCRIPT" }, false);
  expect(r.content[0].text).toContain('"tool":"analyze_javascript_application"');
  expect(r.content[0].text).toContain("not CLI verbs");
});
test("catalog bounds results and preserves no-match behavior", async () => {
  const all = await call("rea_catalog");
  expect(all.content[0].text).toContain("57 match(es) (first 50 shown)");
  const none = await call("rea_catalog", { query: "no_such_fixture" });
  expect(none.content[0].text).toContain("0 match(es)");
});
test("five meta-tools stay discoverable while locked", async () => {
  const r = await rpc("tools/list", {});
  expect(r.tools).toHaveLength(5);
  expect(r.tools.find((t: any) => t.name === "rea_catalog").description).toContain("not CLI verbs");
});
test("locked analysis routes remain refused", async () => {
  for (const [name, args] of [
    ["rea_cli", { args: ["doctor", "--json"] }],
    ["rea_mcp_call", { tool: "binary_session", arguments: {} }],
    ["rea_ghidra", { mode: "run", args: ["fixture", "fixture"] }],
  ] as const) {
    const r = await call(name, args);
    expect(r.isError).toBe(true);
    expect(r.content[0].text).toContain("locked");
  }
});
test("expired synthetic session remains refused", async () => {
  const r = await call("rea_mcp_call", { tool: "binary_session" }, true, Date.now() - 1000);
  expect(r.isError).toBe(true);
  expect(r.content[0].text).toContain("expired");
});
test("direct MCP forwards to synthetic backend without CLI-name conversion", async () => {
  const r = await call("rea_mcp_call", { tool: "binary_session", arguments: {} }, true, Date.now() + 60000);
  expect(JSON.parse(r.content[0].text)).toEqual({ synthetic: true, tool: "binary_session", arguments: {} });
});
test("persona and shipped fallback explain actual skill loading and doctor scope", () => {
  const manifest = JSON.parse(readFileSync(join(import.meta.dir, "../open-bot.plugin.json"), "utf8"));
  const persona = manifest.personas.find((p: any) => p.name === "Reverse Engineer");
  expect(persona.instruction.length).toBeLessThanOrEqual(2000);
  expect(manifest.skills.some((s: any) => s.name === "reverse-engineer-anything")).toBe(true);
  expect(persona.instruction).toContain("viking://~/skills/reverse-engineer-anything/SKILL.md");
  expect(persona.instruction).toContain("openviking_read");
  expect(persona.instruction).toContain("missing standalone skill identity");
  const shipped = manifest.files.find((f: any) => f.name === "rea-skill.md");
  const fallback = readFileSync(join(import.meta.dir, "..", shipped.source), "utf8");
  expect(persona.instruction).toContain("/usr/local/bin/ob-plugin-reverse-engineer-anything-rea-skill.md");
  expect(fallback).toContain("Open-bot plugin routing");
  expect(fallback).toContain("do not convert names");
});
