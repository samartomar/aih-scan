# Changelog

## 0.1.5

`0.1.5` continues the `0.1.x` replacement content-assessment contract line introduced
by `0.1.0` (owner direction: stay on `0.1.x` and increment the patch only when needed;
`0.1.1`–`0.1.4` were historical npm versions, so `0.1.5` is the smallest unused patch).
It refreshes the pinned analyzers, verified Kimi client and locked
dependencies and raises the per-tool time limit for large minified vendor files without
changing the public `/host`, `/read` or `/contracts` export sets or
any `aih-scan-*/1`, `aih-risk/1`, `aih-codes/1` format identifier.

### Changed

- Per-tool time limit (`limits.tool.timeoutMs` in `aih-scan-limits/1`) raised from 10
  minutes (`600_000` ms) to 15 minutes (`900_000` ms) so static analysis can finish on
  items containing multi-megabyte minified vendor bundles. Tools that still exceed
  the deadline remain `not-run` with reason `timeout`; completeness, risk labels and
  format identifiers are unchanged.
- Primary analyzer updated to SkillSpector 2.14.0 (tag `v2.14.0`, commit
  `507556b02a3025923859f9e6bc3b539d46ef8c4e`). Its rule ID set is unchanged (99 upstream
  rule IDs, 90 of them mapped in `codes.tools.skillspector` plus Scan's four `SSD-*`
  mappings, with zero upstream IDs added or removed). Upstream TP4 still caps
  findings at 64 and defaults to 128 sources; the standard release keeps those caps and
  still refuses ambient TP4 capacity controls. Scan's batching and adaptive SSD bridges
  are verified against 2.14.0's `llm_analyzer_base.py` and unchanged
  `semantic_security_discovery.py`.
- Optional Cisco skill-scanner updated to 2.3.4 (tag `2.3.4` commit
  `737309ac2981a3e6a33f917273a65883b6da7041`). New static coverage scans `SKILL.md`
  frontmatter with CRLF line endings or no body, classifies shebang scripts and
  unrecognized extensions as code, and tightens hidden-file and `rm -rf` exemptions.
  Its bundled Cisco AI taxonomy snapshot moves to 2.2.0 (PII/PCI/PHI map to `AITech-8.3`
  and `AISubtech-8.3.3`, `8.3.4`, `8.3.5` instead of `AITech-8.5`, `8.6`, `8.7`); rule IDs,
  categories and severities are unchanged. `--use-behavioral` remains static AST,
  dataflow and shell-taint analysis with no code execution or LLM network calls.
- Verified Kimi Code CLI client updated to 2.11.1 for `kimi_cli` tool-free ACP inference.
  The ACP turn accepts Kimi's informational `usage_update` notifications; `tool_call` or
  other unapproved notifications still fail closed. The `adaptive-ssd/1` summary contract
  (`validateSummary`/`readSummary` and published `aih-scan-summary-1.json` schema) accepts
  both current `client.version` `"2.11.1"` and completed historical `"2.7.2"` reports and
  refuses other versions such as `"2.7.3"` and `"2.11.2"`. New publisher evidence
  eligibility requires `2.11.1`.
- Rebuilt and reproducibly verified the separately identified SkillSpector maintenance
  (`2.14.0+aih.1.…`, capacity patch unchanged) and static parser
  (`2.14.0+aih.static.1.…`, literal-JSON and fenced-TypeScript patches both still required)
  wheels from the authenticated 2.14.0 source archive with Hatchling 1.33.0. Identical
  wheels and receipts were produced on Windows with separate `UV_CACHE_DIR`s and on Linux.
  New scans and prepared profiles admit only the pinned 2.14.0 standard, maintenance and
  static identities; completed historical summaries (including earlier maintenance
  producers) remain readable by public readers under their recorded identities.
- Dependency security refresh: `@modelcontextprotocol/server` 2.6.0; development pins
  `ajv` 8.21.0, `@biomejs/biome` 2.6.12, `typescript` 7.1.2, `@babel/parser` 8.1.9 and
  `@types/node` 26.6.12; CI and provisioning use uv 0.14.0 (checks run on Node 24.24.0).
  The SkillSpector lock moves `langsmith` to 0.18.3 and `langgraph-sdk` to 0.4.17, which
  depend on `meteorjson` 3.13.0 instead of vulnerable `orjson` 3.13.0 (`meteorjson` is
  Trail of Bits' temporary maintained fork during its support window through 2027-05-31).
  The Cisco lock moves to `litellm` 1.115.1 (bringing `filelock` 4.7.0) and `cachetools`
  7.3.6. OSV queries of all three Python locks and `npm audit --audit-level=high` reported
  zero known vulnerabilities.

## 0.1.0

`0.1.0` replaces the earlier `@aihq/scan` package with one content-assessment contract. It
is not a compatibility extension of the historical `0.5.0` and earlier packages: nothing
they read or wrote is accepted, and no compatibility reader is shipped.

### Added

- `aih-scan review` reads one saved summary with its matching findings as JSON or
  serves the same evidence through a paginated local stdio MCP connection, using the
  pinned `@modelcontextprotocol/server` and `zod` runtime dependencies.
- Text assessment of `.kiro.hook` instruction files without renaming them or changing
  their bytes, modes or content keys; existing Config and Code routing takes precedence.
- Three entry points: `@aihq/scan/host` (`scan`, `matchScan`), `@aihq/scan/read`
  (`readSummary`, `readFindings`, `verifySummary`, `matchScan`, `checkAdvisories`; browser
  safe) and `@aihq/scan/contracts` (formats, JSON Schemas, routing, scoring, codes, limits,
  the verification profile, the default trusted signer and the pinned Sigstore trust
  snapshot). JSON Schemas are also exported as `@aihq/scan/schemas/<format>-1.json`.
- Formats `aih-scan-request/1`, `aih-scan-source/1`, `aih-scan-summary/1` and
  `aih-scan-withdrawn/1`; SARIF 2.1.0 with one run per tool; rules
  `aih-scan-routing/1`, `aih-risk/1`, `aih-codes/1` and `aih-scan-limits/1`.
- Content-addressed scan keys: the Git tree hash (`git-sha1:` / `git-sha256:`) of each
  item folder, read from a read-only working copy; every file's SHA-256 is checked before
  a result is matched to content.
- Sources: folders and local clones, public Git repositories and items in them, npm
  packages by exact version, downloaded npm tarballs and remote MCP configuration (never
  contacted). Item discovery for skills, agents, commands, rules (steering included),
  hooks and MCP configs, with remaining files and a roll-up.
- Tools: the built-in aih-trust-lint baseline on every scan, SkillSpector 2.13.7 as the
  primary analyzer (static by default, optional AI pass through the caller's own setup)
  and the optional Cisco skill-scanner 2.3.2 second opinion; locked runtimes in
  `tools/analyzers`.
- SkillSpector's bounded parallel semantic security analysis and stricter AI response
  completion checks, within Scan's existing ten-minute per-tool deadline.
- Fail-closed SkillSpector completeness reconciliation across status, limitations, recovery
  warnings and inspected-file aggregates, retaining usable partial findings and only the
  positively identified reference-only caveat exception. SkillSpector 2.13.5+ documentation
  notices, caller exclusions and requested dependency-content inspection, which its status
  does not reflect, leave the item partial.
- Support an explicitly identified reproducible SkillSpector 2.13.7 TP4 maintenance build
  with configuration-bound source/finding capacity and strict installed artifact verification.
  Preserve upstream defaults, completed producer identities and incomplete evidence.
- Signing and verification profile `aih-sigstore-keyless/1`: `aih-scan sign` writes a
  Sigstore `messageSignature` bundle; `verifySummary` verifies offline, separates
  signature validity from signer trust and applies withdrawals through `throughRevision`.
- Live OSV advisories through `checkAdvisories` and `aih-scan advisories`, with
  privacy-aware defaults; never signed and never part of a score.
- Config routing for JSON and TOML hook and MCP entries (for example a Codex
  `config.toml` `[mcp_servers.*]` table), using the pinned pure-JS `smol-toml` runtime
  dependency. Named config files (`hooks.json`, `.mcp.json`, `mcp.json`, `plugin.json`)
  may use JSONC comments and trailing commas; one that cannot be parsed is reported as
  aih-trust-lint `mcp.config-invalid` rather than passed over.
- CLI: `scan`, `advisories`, `read`, `findings`, `review`, `verify` and `sign`, with exits 0
  (finished, complete or partial), 1 (only with `--fail-at`), 2 (could not scan or read)
  and 130 (cancelled).
- An optional `revision` in `aih-scan-request/1` and in the prepared-content manifest: a
  positive safe integer, default `1`, written into each summary so a store operator can
  publish a later revision for a key it has already published.

### Removed

- The root `@aihq/scan` entry and every legacy export; the V2 assessment, artifact,
  report, run-result, item-record, item-summary, material-change, detector-definition,
  evidence-policy and severity-profile formats and schemas.
- The identity-only `aih-native` detector; attestation V1 and V2; baseline-vet
  publication; Cisco shards and OCI capture; Semgrep, Snyk agent-scan, the Cisco MCP
  scanner and the binding gate; Docker and Bubblewrap analyzer runtimes.
- The `capture`, old `sign`/`verify`, `baseline-*` and `project-core-evidence` commands;
  `--detector`, `--mcp-config`, `--artifact` and `--fail-on-findings` (replaced by
  `--tools`, discovery, `--out` and the opt-in `--fail-at`).
- The `@sigstore/*` and `jsonc-parser` runtime dependencies.

Historical published versions and tags are kept unchanged as release history; see
[RELEASING.md](RELEASING.md).
