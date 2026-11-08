# REA — Reverse Engineer Anything (open-bot plugin)

Investigate how software works — app features, JavaScript/Electron apps, .NET assemblies,
Android APKs, firmware, native binaries — with evidence, then rebuild what you need.
Powered by [REA (morluto/rea)](https://github.com/morluto/rea), MIT.

## Why a gate

REA's MCP server advertises 200+ tools (~2.6 MB of JSON). Injecting that into every
thread would waste enormous context. This plugin registers a **gate** instead:

- exactly **five tiny meta-tools** (`rea_status`, `rea_catalog`, `rea_cli`, `rea_mcp_call` — the last one reaches all 207 backend REA MCP tools by name — and `rea_ghidra`) — a few
  hundred tokens of context, in every thread;
- the full backend catalog stays reachable through `rea_mcp_call`; `rea_catalog`
  supplies the exact MCP route for every hit. Names are **not CLI verbs**: use
  `rea_mcp_call {"tool":"binary_session","arguments":{}}`, not `rea binary-session`.
  Use `rea_cli` only for separately documented CLI commands;
- **Ghidra headless passthrough**: REA 6.7.0 has no `ghidra` CLI subcommand, so
  `rea_ghidra` (MCP) and the `ob-plugin-reverse-engineer-anything-ghidra` shell CLI
  re-read an **existing** Ghidra project without re-analysis
  (`-process <prog> -noanalysis -scriptPath <dir> -postScript <Script.java> ...`)
  with the plugin-managed Ghidra + JDK env, under the same session lock and a
  one-native-analysis-at-a-time lock shared by both entry points. The shell CLI's
  `readiness` subcommand prints a ghidra-only verdict and exits 0/1 (scripts can
  test the code — `rea doctor` exits 1 whenever any optional engine is missing,
  which is the normal state here);
- **locked by default**: analysis calls are refused outside an open session, which
  only the **Reverse Engineer** persona opens (`ob-plugin-reverse-engineer-anything-mcp
  open|close|status`).

Other plugins or personas that want REA can call the same meta-tools once a session
is open — or be added to the roster by giving them the skill.

## What you can analyze (via REA)

Static JavaScript/Electron apps and .NET assemblies, websites and web bundles,
model artifacts (GGUF/safetensors), Go/Rust binaries, GPU code objects, Godot PCK,
IL2CPP metadata — no extra engines needed. Native pseudocode/assembly needs Ghidra,
Hopper or IDA installed (user-provided, licensed separately). Android APKs need
headless JADX + JDK; firmware needs Binwalk/Unblob; pcap needs TShark. Check
readiness any time with `rea_cli ["doctor","--json"]`.

## Install

```sh
ob-plugin validate ~/plugins-create/reverse-engineer-anything
ob-plugin install --path ~/plugins-create/reverse-engineer-anything   # local dev
```

Setup is idempotent: it installs `procps` (REA Linux prerequisite), the pinned
`rea-agents` npm package (needs Node.js 22.19+/24.11+/26+ with npm), the official
REA skill + references (readable on demand from `/usr/local/bin/ob-plugin-reverse-engineer-anything-rea-*.md`),
Ghidra 12.1.4 (`/opt/ghidra/current`) and a Temurin JDK 21 (`/opt/java/current`) —
native decompilation is available when setup and readiness checks succeed. Install
hot-connects the server; use a new Reverse Engineer thread to pick up updated tool
descriptions and persona instructions. Never restart the daemon to activate it.

### Loading the skill

Plugin skills live in OpenViking and may not appear in the native skill-tool registry.
Read `viking://~/skills/reverse-engineer-anything/SKILL.md` with `openviking_read`.
The primary skill also has an adapted filesystem fallback at
`/usr/local/bin/ob-plugin-reverse-engineer-anything-rea-skill.md`.
Auxiliary skills use the same OpenViking root and their manifest names.
Do not repeat a failing native skill-loader call. Upstream `doctor` checks its
standalone setup identity, not this plugin's OpenViking skill: that warning alone
does not mean the plugin skill is missing and does not warrant upstream setup.

## Ghidra safety boundaries and retained output

`-noanalysis` disables analysis, not writes. Even `-readOnly` can create database
scratch (for example `tmp*.ps`) beside program/project data and create project
locks. `java.io.tmpdir` does not redirect all database scratch. A job that forbids
project-directory writes must **not** open the original project using this route.
Use a separately authorized, budgeted disposable project copy or defer the run;
this plugin does not yet plan, redirect or account for these mutable paths (#5).

The existing timeout is not an aggregate resource sandbox. Neither route currently
guarantees a hard process-tree AS/RSS/all-TID limit, all-descendant termination,
exact descendant identities or an abort-residual inventory (#2/#5). Do not treat
a dead launcher PID or gate `close` as proof that all JVM descendants stopped.
For jobs requiring those guarantees, do not launch until they are implemented;
do not raise the job's budget, delete locks or silently retry to work around them.

Since 1.1.2, existing `ghidra.lock` files are never auto-evicted, including old,
dead-owner, legacy and malformed locks. A normally successful run releases only
its matching token/inode lock; failed/aborted runs retain it. Inspect without
changing anything with:

```sh
ob-plugin-reverse-engineer-anything-ghidra lock-status
```

Status includes the stored owner and file fingerprint, plus the currently observed
launcher state/start ticks when accessible. These observed ticks are **not** a
recorded launch identity for legacy locks, and PID reuse remains ambiguous. No
automatic or exact-owner recovery command is shipped yet (#2); investigate all
descendants and obtain separate authorization before any recovery. Never delete
project locks or scratch as a side effect of plugin-lock recovery.

Gate artifacts have unique names, are verified before being advertised, and keep
the current file plus the 19 newest previous files per prefix (`cli`, `ghidra`,
`mcp`), ordered by modification time. They are rotating local captures, not a
durable evidence archive: copy required evidence into the authorized workspace.
Write failures explicitly say `ARTIFACT UNAVAILABLE` instead of inventing a path.
An output-collection limit or incomplete stream drain is labeled `PARTIAL`, never
`FULL`; successful capture does not establish successful analysis or coverage.

Maintenance regression commands (synthetic HOME/backend/project; no real JVM):

```sh
bun maintenance/sync-manifest.ts
bun maintenance/sync-manifest.ts --check
bun test gate
ob-plugin validate .
```

## Raw REA MCP server (manual opt-in)

REA ships exactly one MCP server (`rea mcp`). The plugin registers it behind the
gate (as `rea`); it does **not** register the raw server because its 207-tool
catalog (~2.6 MB) would land in every thread. Power users can add it themselves
in the Config page MCP settings, in a dedicated thread only:

```sh
rea mcp   # stdio MCP server, full catalog
```

## Responsible use

REA is for lawful research, education, interoperability, software preservation, and
analysis of software you own or are authorized to examine. This plugin's skill and
persona instruct the agent to refuse unauthorized targets. REA itself is © its
authors, MIT-licensed; Hopper, Ghidra, IDA and JEB remain subject to their own
licenses — setup installs Ghidra and companion tools, not proprietary engines.

## License

MIT — see LICENSE. REA and its third-party dependencies keep their own notices.
