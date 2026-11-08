import { afterEach, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { join } from "node:path";

// All launches use a synthetic HOME, executable and project. No live gate/JVM.
const homes: string[] = [];
const children: ReturnType<typeof Bun.spawn>[] = [];
afterEach(async () => {
  for (const p of children.splice(0)) { try { p.kill(); } catch {} await p.exited; }
  for (const home of homes.splice(0)) {
    if (!home.startsWith("/tmp/opencode/rea-safety-test-")) throw Error("Unsafe cleanup");
    rmSync(home, { recursive: true, force: true });
  }
});
const root = join(import.meta.dir, "..");
function fixture(frozen: boolean, body = "console.log('synthetic output');") {
  const home = mkdtempSync("/tmp/opencode/rea-safety-test-"); homes.push(home);
  const state = join(home, ".open-bot/plugin-reverse-engineer-anything");
  const bin = join(home, "bin");
  const config = join(home, ".config/open-bot");
  const ghidra = join(home, "ghidra");
  for (const dir of [state, bin, config, join(ghidra, "support"), join(home, "jdk/bin")]) mkdirSync(dir, { recursive: true });
  const manifest = JSON.parse(readFileSync(join(root, "open-bot.plugin.json"), "utf8"));
  const gate = frozen ? join(bin, "ob-plugin-reverse-engineer-anything-gate.ts") : join(root, "gate/gate.ts");
  const tool = frozen ? join(bin, "ob-plugin-reverse-engineer-anything-ghidra") : join(root, "tools/ghidra.ts");
  if (frozen) {
    writeFileSync(gate, readFileSync(join(root, "gate/gate.ts")));
    writeFileSync(tool, manifest.tools.find((t: any) => t.name === "ghidra").content);
  }
  const exec = `#!${process.execPath}\n${body}\n`;
  writeFileSync(join(bin, "rea"), exec, { mode: 0o755 });
  writeFileSync(join(ghidra, "support/analyzeHeadless"), exec, { mode: 0o755 });
  writeFileSync(join(home, "jdk/bin/java"), "synthetic");
  writeFileSync(join(config, "plugin-reverse-engineer-anything.json"), JSON.stringify({ settings: { ghidra_install_dir: ghidra } }));
  writeFileSync(join(state, "session.json"), JSON.stringify({ expires: Date.now() + 60000 }));
  const env = { HOME: home, JAVA_HOME: join(home, "jdk"), PATH: `${bin}:/usr/bin:/bin` };
  return { home, state, bin, gate, tool, env };
}
type Fixture = ReturnType<typeof fixture>;
async function rpc(f: Fixture, name: string, args: object) {
  const p = Bun.spawn([process.execPath, f.gate], { env: f.env, stdin: "pipe", stdout: "pipe", stderr: "pipe" }); children.push(p);
  p.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }) + "\n");
  const reader = p.stdout.getReader(); let text = "";
  const timer = setTimeout(() => p.kill(), 5000);
  try {
    while (!text.includes("\n")) {
      const r = await reader.read(); if (r.done) throw Error(`Missing reply: ${text}`);
      text += new TextDecoder().decode(r.value);
    }
    return JSON.parse(text.split("\n")[0]).result;
  } finally { clearTimeout(timer); reader.releaseLock(); }
}
async function cli(f: Fixture, args: string[]) {
  const p = Bun.spawn([process.execPath, f.tool, ...args], { env: f.env, stdout: "pipe", stderr: "pipe" }); children.push(p);
  const [code, out, err] = await Promise.all([p.exited, new Response(p.stdout).text(), new Response(p.stderr).text()]);
  return { code, out, err };
}

for (const frozen of [false, true]) {
  const lane = frozen ? "frozen" : "source";
  for (const raw of [JSON.stringify({ pid: process.pid, at: 0 }), JSON.stringify({ pid: 2147483647, at: 0 }), "{malformed", "{}"] ) {
    test(`${lane}: old/live, dead and malformed locks never auto-evict: ${raw}`, async () => {
      const f = fixture(frozen); const path = join(f.state, "ghidra.lock"); writeFileSync(path, raw);
      const c = await cli(f, ["run", "--", f.home, "Synthetic", "-noanalysis"]);
      expect(c.code).toBe(2); expect(readFileSync(path, "utf8")).toBe(raw);
      const r = await rpc(f, "rea_ghidra", { mode: "run", args: [f.home, "Synthetic", "-noanalysis"] });
      expect(r.isError).toBe(true); expect(readFileSync(path, "utf8")).toBe(raw);
    });
  }
  test(`${lane}: own successful lock released in CLI and MCP`, async () => {
    const f = fixture(frozen);
    expect((await cli(f, ["run", "--", f.home, "Synthetic"])).code).toBe(0);
    expect(existsSync(join(f.state, "ghidra.lock"))).toBe(false);
    const r = await rpc(f, "rea_ghidra", { mode: "run", args: [f.home, "Synthetic"] });
    expect(r.content[0].text).toContain("exit_code=0");
    expect(existsSync(join(f.state, "ghidra.lock"))).toBe(false);
  });
  test(`${lane}: replacement token lock is not released`, async () => {
    const f = fixture(frozen, `const fs = require('node:fs'); fs.writeFileSync(process.env.HOME+'/.open-bot/plugin-reverse-engineer-anything/ghidra.lock', JSON.stringify({pid:123,token:'foreign'}));`);
    await cli(f, ["run", "--", f.home, "Synthetic"]);
    const path = join(f.state, "ghidra.lock"); expect(JSON.parse(readFileSync(path, "utf8")).token).toBe("foreign");
    rmSync(path); // only this isolated test fixture, never a live lock
    await rpc(f, "rea_ghidra", { mode: "run", args: [f.home, "Synthetic"] });
    expect(JSON.parse(readFileSync(path, "utf8")).token).toBe("foreign");
  });
  test(`${lane}: abnormal child exit retains lock; status is read-only`, async () => {
    const f = fixture(frozen, "process.exit(9);");
    expect((await cli(f, ["run", "--", f.home, "Synthetic"])).code).toBe(9);
    const path = join(f.state, "ghidra.lock"); const before = readFileSync(path, "utf8");
    const r = JSON.parse((await cli(f, ["lock-status"])).out);
    expect(r.exists).toBe(true); expect(r.sha256).toHaveLength(64);
    expect(readFileSync(path, "utf8")).toBe(before);
    rmSync(path); // isolated fixture only
    const mcp = await rpc(f, "rea_ghidra", { mode: "run", args: [f.home, "Synthetic"] });
    expect(mcp.content[0].text).toContain("lock retained");
    expect(existsSync(path)).toBe(true);
  });
  test(`${lane}: CLI timeout retains lock and reports incomplete run`, async () => {
    const f = fixture(frozen, "await Bun.sleep(1000);");
    const r = await cli(f, ["run", "--timeout", "0.0005", "--", f.home, "Synthetic"]);
    expect(r.code).toBe(124); expect(r.err).toContain("lock retained");
    expect(existsSync(join(f.state, "ghidra.lock"))).toBe(true);
  });
  test(`${lane}: backend MCP oversized result is retained and verified`, async () => {
    const f = fixture(frozen, `
      const {createInterface}=require('node:readline');
      createInterface({input:process.stdin}).on('line',line=>{
        const m=JSON.parse(line); if(m.id===undefined)return;
        console.log(JSON.stringify({jsonrpc:'2.0',id:m.id,result:m.method==='initialize'?{}:{content:[{type:'text',text:'y'.repeat(300000)}]}}));
      });`);
    const r = await rpc(f, "rea_mcp_call", { tool: "synthetic" });
    const path = r.content[0].text.match(/full copy at (.+)\n/)[1];
    expect(JSON.parse(readFileSync(path, "utf8")).content[0].text.length).toBe(300000);
  });
  test(`${lane}: distinct repeated captures do not overwrite evidence`, async () => {
    const f = fixture(frozen);
    const paths: string[] = [];
    for (let i = 0; i < 2; i++) {
      const r = await rpc(f, "rea_cli", { args: ["doctor"] });
      paths.push(r.content[0].text.match(/full copy at (.+)\n/)[1]);
    }
    expect(paths[0]).not.toBe(paths[1]);
    for (const path of paths) expect(existsSync(path)).toBe(true);
  });
  test(`${lane}: capture retained, active file exempt from sorted pruning, drains stdout`, async () => {
    const f = fixture(frozen, `process.stdout.write('x'.repeat(400000)); process.stderr.write('tail-marker');`);
    for (let i = 0; i < 30; i++) {
      const path = join(f.state, `cli-old-${i}.json`); writeFileSync(path, "old");
      const time = new Date(Date.now() + (i + 1) * 100000); utimesSync(path, time, time);
    }
    const r = await rpc(f, "rea_cli", { args: ["doctor", "--json"] });
    const path = r.content[0].text.match(/full copy at (.+)\n/)[1];
    const artifact = JSON.parse(readFileSync(path, "utf8"));
    expect(artifact.stdout.length).toBe(400000); expect(artifact.stderr).toBe("tail-marker");
    expect(artifact.capture_complete).toBe(true);
    expect(readdirSync(f.state).filter(n => n.startsWith("cli-")).length).toBe(20);
    expect(existsSync(join(f.state, "cli-old-0.json"))).toBe(false);
    expect(existsSync(join(f.state, "cli-old-29.json"))).toBe(true);
  });
  test(`${lane}: write failure is explicit and advertises no nonexistent artifact`, async () => {
    const f = fixture(frozen, `const fs=require('node:fs'); const path=process.env.HOME+'/.open-bot/plugin-reverse-engineer-anything'; fs.renameSync(path,path+'-saved'); fs.writeFileSync(path,'not a directory'); console.log('inline retained');`);
    const r = await rpc(f, "rea_cli", { args: ["doctor"] });
    expect(r.content[0].text).toContain("ARTIFACT UNAVAILABLE");
    expect(r.content[0].text).toContain("inline retained");
    expect(r.content[0].text).not.toContain("full copy at");
  });
  test(`${lane}: RAM-capped output is PARTIAL, never advertised as FULL`, async () => {
    const f = fixture(frozen, `process.stdout.write('x'.repeat(18*1024*1024));`);
    const r = await rpc(f, "rea_cli", { args: ["doctor"] });
    expect(r.content[0].text).toContain("PARTIAL capture");
    expect(r.content[0].text).not.toContain("full copy at");
  });
}
