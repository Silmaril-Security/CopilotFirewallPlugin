# Copilot Firewall Plugin

Silmaril Firewall protection for GitHub Copilot CLI.

The plugin classifies Copilot model-facing transformed prompts, tool calls, tool results, tool failures, and subagent responses from their current native hook payloads. Every native hook event produces at most one classification of that current event. The plugin does not read transcript history or send prior turns. It maps Copilot's validated `sessionId` to both `metadata.sessionId` and `metadata.conversationId`, so events in one session share the Firewall sequence key while different sessions remain isolated.

Shadow records that classification without changing Copilot content. Warn preserves content and returns one bounded content-free `additionalContext` warning on the events that support it. The transformed-prompt hook has no native Warn output, so Warn leaves those bytes unchanged and records unsupported warning delivery. Block uses Copilot-native deny and stop responses, replaces malicious tool results with fixed content, and replaces malicious transformed prompts with the same bounded fixed text before they reach the model.

Every classification whose `action` is not `allow` is a block candidate, whether the model or a governance policy decided it. Native deny, replacement, and stop still require block mode and a supported boundary. Warn mode uses the warning instead of a deny, and shadow mode leaves content unchanged.

## Install

Package version 0.4.0 installs from its immutable tag `v0.4.0`. Check the
repository's [GitHub Releases page](https://github.com/Silmaril-Security/CopilotFirewallPlugin/releases)
for artifact availability. It targets the GitHub Copilot CLI 1.0.108
`userPromptTransformed` contract.
The recorded evidence from the disposable
[`native-copilot`](docs/NATIVE_QUALIFICATION.md) CI job covers primary and
resume behavior against the checksum-pinned native 1.0.108 host. It also covers
FIFO native queueing through the pinned public Copilot SDK
`session.send({mode: "enqueue"})` JSON-RPC contract. Deterministic handler tests
alone do not establish native behavior. v0.4.0 bundles `@silmaril-security/sdk`
1.0.0 with the same registered hooks as v0.3.7.

Register the [Silmaril marketplace](.github/plugin/marketplace.json) and install
its v0.4.0 entry. The catalog pins the exact published source commit.

```sh
copilot plugin marketplace add Silmaril-Security/CopilotFirewallPlugin
copilot plugin install silmaril-firewall@silmaril-copilot
```

[Direct local installs are deprecated](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/plugins-finding-installing#install-plugins).
For local development on a host that still allows direct installs, use a
detached checkout of the release:

```sh
git clone https://github.com/Silmaril-Security/CopilotFirewallPlugin.git
cd CopilotFirewallPlugin
git checkout --detach v0.4.0
copilot plugin install .
```

SilmarilMacOS manages the private runtime configuration at `~/.copilot/silmaril-firewall.json`. `COPILOT_HOME` changes that directory, and `SILMARIL_CONFIG_PATH` selects another file. The plugin uses a file only when it is schema version 1, no larger than 64 KiB, a regular non-symlink file owned by the current user when a process uid is available, with no group or other permissions, and with typed values for the fields it sets. That file is the only configuration source, so `enabled: false` or missing credentials fail open without using `SILMARIL_*` variables. A missing file falls back to those variables, including `SILMARIL_ENABLED`. An invalid file fails open and does not use the environment. The plugin also fails open when the Firewall API is unavailable or the hook runtime hits an error. A failed evidence write does not undo a deny, replacement, or stop already chosen.

### Install prerequisites and supported platforms

These requirements apply to v0.4.0 and to the published v0.3.7 archive.

The packaged hook entries in `hooks/hooks.json` run `node ./dist/copilot-hook.js <event>` through the `bash` hook command field. Installing and using the plugin therefore requires:

- A POSIX `bash` environment, which is supported on macOS and Linux. The native CI job runs on Ubuntu, and the qualification harness also supports local macOS arm64 runs.
- Node.js 22.12.0 or newer, available as `node` on the `PATH` of the environment in which Copilot CLI runs hooks. An older Node, or no `node` on that `PATH`, prevents the hook from running, and the hook does not classify events.

Native Windows is out of scope. The packaged hooks define no Windows command field, and no Windows qualification evidence exists. Running the hooks on Windows is unsupported.

### Classification deadline

The configured timeout bounds the entire classification, including throttling retries and response reads. Classification is capped at 8 seconds to leave time for hook output before the host deadline. Deadline errors follow the existing hook error behavior.


## Develop

Node.js 22.12.0 or newer is required for development and qualification. This
matches the pinned Copilot SDK's Node 22 engine floor:

```sh
npm ci
npm run typecheck
npm test
```

`npm test` rebuilds `dist/copilot-hook.js` through `scripts/build.mjs`. That file stays committed because `hooks/hooks.json` executes it directly. The bundle includes `@silmaril-security/sdk` 1.0.0, which calls `/v2/classify` on the configured endpoint and repeats the request on `/classify` when a deployment answers 403, 404, or 405. The configured `apiUrl` is unchanged.

## Protection boundaries

Current classify responses omit mode. With no `mode` or legacy `blockMalicious` flag, the plugin falls back to shadow; set warn or block explicitly when intended. A valid mode from a legacy response remains a compatibility fallback. An explicit `shadow`, `warn`, or `block` overrides the legacy flag and the response mode. Without an explicit mode, `blockMalicious: true` selects block and `false` selects shadow.

For a block candidate, the current event behaves as follows:

| Event | Warn | Block |
| --- | --- | --- |
| `userPromptTransformed` | unchanged (`warnDelivery` `unsupported`) | returns only bounded `modifiedTransformedPrompt`; the turn continues with fixed replacement text |
| `preToolUse` | one `additionalContext` warning | `permissionDecision` `deny` with the fixed block message |
| `postToolUse` | one `additionalContext` warning | replaces the tool result text and returns that fixed message as `additionalContext` |
| `postToolUseFailure` | one `additionalContext` warning | unchanged (`blockUnavailable` true) |
| `agentStop` | not classified | not classified |
| `subagentStop` | unchanged (`warnDelivery` `unsupported`) | `decision` `block` with the fixed block message, unless `stopHookActive` is true |

`userPromptSubmitted` is not registered or classified because command-hook output for that event is ignored and classifying it would duplicate the primary transformed-prompt scan. The compatibility CLI entry point accepts the old event name and returns `{}`. Copilot invokes `userPromptTransformed` once for the primary message and once for every preceding message in a batched submission. Benign, Shadow, Warn, and failed classifications return `{}`, preserving the model-facing bytes exactly. In Block mode only a block candidate returns `modifiedTransformedPrompt`; this replaces model-facing and persisted session-history content but does not reject or handle the turn. Copilot's documented contract replays that stored replacement unchanged on resume.

`agentStop` stays registered, and the handler ignores its payload, including `transcriptPath`. `subagentStop` classifies the current `response`. When `stopHookActive` is true, block mode leaves that response unchanged and sets `blockUnavailable`. Tool events identify a tool, or an MCP tool when the name is `mcp__<server>__<tool>`. Prompt and subagent events identify an agent. The plugin passes that native identity through the SDK's typed governance option. SDK 1.0.0 owns canonical top-level `resource` serialization, including `parent_id` for a recognized MCP tool. Governance metadata remains compatibility attribution.

Local evidence contains fingerprints, decisions, bounded risk metadata, and provenance for producer `CopilotFirewallPlugin` at the plugin version. It records `confidence` (`very_low`, `low`, `medium`, `high`, `very_high`) and `severity` (`minimal`, `low`, `moderate`, `high`, `critical`) only when the classification carries one of those values, and it does not record a model score or threshold. The risk category comes from the classification `outcome`. Provenance `modelVersion` is the SDK result's `modelId` and `policyVersion` is the governance decision's `policyVersion`, each with control and format characters removed and at most 128 UTF-8 bytes, the limits Silmaril for macOS enforces on ingestion. Either is omitted when the result has none. Local evidence never stores raw prompts, tool arguments, results, responses, or the Mac computer name. The default directory is `$HOME/Library/Application Support/Silmaril/Evidence/incoming`. `SILMARIL_LOCAL_EVENT_DIR`, or `SILMARIL_EVIDENCE_ROOT/incoming`, overrides it.

Classify metadata provenance is plugin-owned: `schema_version` 1, `harness` `copilot`, an optional v4 endpoint id, and on macOS a sanitized ComputerName in `device_name`. Spoofed provenance is replaced. A failed or non-macOS lookup omits `device_name`, and classification still runs.
