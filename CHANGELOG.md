# Changelog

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
