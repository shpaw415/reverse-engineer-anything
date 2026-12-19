# Changelog

## 1.1.3

- Align the manifest with the current open-bot plugin framework: the `license`
  field was dropped from the schema and made publish validation reject the
  manifest. It is removed here; licensing stays documented by the repo LICENSE
  file (MIT). Bump to republish a validating manifest.
- Repo hygiene: remove a stray empty `{gate,tools,setup}` directory left by an
  early scaffold. No runtime behavior change.

## 1.1.2

- Fix #3: both Ghidra entry points refuse existing locks regardless of age,
  owner liveness or malformed metadata. Normal release checks an acquisition
  token and file identity; abnormal exits retain the lock for investigation.
- Add non-destructive `ghidra lock-status` diagnostics. Automatic stale-lock
  recovery is removed, not replaced with permission to delete project locks.
- Fix #4: unique, verified artifact writes; explicit write-failure reporting;
  deterministic newest-first retention excluding the current artifact. Drain
  streams before saving and mark collection-limited captures PARTIAL, not FULL.
  Apply verified retention to oversized backend MCP results too.
- Document remaining #2/#5 limits: no aggregate resource sandbox, exact descendant
  tracking, authorized dead-tree recovery or project-scratch accounting yet.
  Read-only Ghidra program mode is not filesystem-no-writes.
- Add isolated source/frozen-payload regression tests and a manifest tool-body
  synchronization/check command. No live native target is needed for these tests.

## 1.1.1

- Fix #1: the Reverse Engineer persona loads plugin skills from OpenViking with
  an adapted, shipped filesystem fallback for the primary REA skill. It no longer
  assumes the native skill loader can resolve OpenViking skills.
- Catalog hits now include an explicit direct-MCP invocation and mark CLI mappings
  as not advertised. Remove the incorrect generic 1:1 CLI-mapping advice;
  `binary_session` is explicitly direct-MCP-only in pinned REA 6.7.0.
- Explain the standalone REA doctor skill-identity warning without changing REA
  client configuration or running upstream setup.
- Correct stale tool counts, installation and activation guidance in the docs.

## 1.1.0

- Add gated Ghidra headless passthrough and a shared single-flight lock.

## 1.0.1

- Include base open-bot skills in the Reverse Engineer persona allowlist.

## 1.0.0

- Initial gated REA integration, official skills and native companion tools.
