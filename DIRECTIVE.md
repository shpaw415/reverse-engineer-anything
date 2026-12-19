# DIRECTIVE — v1.1.3 open-bot framework alignment

## Goal
Keep reverse-engineer-anything installable and publishable on the current open-bot
plugin framework: the manifest must validate against the current
`open-bot.plugin.schema.json`. The framework no longer accepts a `license`
manifest field (publish validation now rejects the manifest for it), so the
field is removed. License remains documented by the repo `LICENSE` file (MIT).

## Clarified decisions
- User asked for a framework-update maintenance pass only. No new surfaces,
  features, permissions or config changes.
- Typed configs (`def`/`min`/`max`) already match the current convention and the
  code defaults; they stay untouched.

## Non-goals
- No dashboard/textbox/cron/hooks/providers additions — plugin shape unchanged
  (gated MCP + CLI + skills + persona).
- No persona skills-allowlist changes; the current allowlist is deliberate and
  refreshing it to the grown base-skill set is a separate user decision.
- No changes to tool bodies, gate code, setup, skills or files[] payload.

## Change plan (files)
- `open-bot.plugin.json`: remove the unknown `license` field; bump `version` to
  `1.1.3`. Frozen tool bodies untouched (verify byte-equality against
  `tools/mcp.ts` and `tools/ghidra.ts`).
- `CHANGELOG.md`: add the 1.1.3 entry.
- Remove the stray empty directory `{gate,tools,setup}` (repo hygiene, not in
  `files[]`, never shipped).

## UX states
None — no dashboard page, actions, mentions or textbox surfaces in this plugin.

## Verification plan
1. Inspection before review: JSON syntax + schema field check; `tools[].content`
   byte-equal to the `tools/*.ts` sources.
2. Review council (Security, Good practices, Directive) approval of the exact
   revision — before any test run, install or publish.
3. After approval: `ob-plugin council check`, offline `bun test`
   (gate/safety.test.ts, gate/gate.test.ts), `ob-plugin validate`,
   `ob-plugin doctor`.
4. Install locally, verify installed payload version and gate status flow.
5. Publish stable `1.1.3` and confirm the marketplace review passes.
