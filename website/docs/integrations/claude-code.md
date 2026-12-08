---
sidebar_position: 1
title: Claude Code
---

# Claude Code integration

`AI.Sentinel.ClaudeCode.Cli` is a native hook adapter for Anthropic's Claude Code CLI. It runs the AI.Sentinel detector pipeline against every prompt, tool call, and tool result without modifying your application — Claude Code invokes the hook via stdin/stdout per the [Claude Code hooks spec](https://docs.claude.com/en/docs/claude-code/hooks).

## Install

```bash
dotnet tool install -g AI.Sentinel.ClaudeCode.Cli
```

The CLI installs as `sentinel-hook` on your `PATH`, with no runtime configuration in your project. Installing needs the .NET 10 SDK. On linux-x64, linux-arm64, linux-musl-x64, linux-musl-arm64 (Alpine), osx-arm64 and win-x64, `dotnet tool install` picks the Native AOT build, which starts in a few milliseconds instead of paying ~190 ms of JIT startup on every hook call. Other platforms get a framework-dependent build that runs on the .NET 10 runtime.

A machine with an SDK older than .NET 10 can no longer install the tool. Install the .NET 10 SDK, or use the [release binary](#native-binary-without-the-net-sdk), which needs no .NET at all.

## Wire it into Claude Code

Edit `~/.claude/settings.json` (user-level) or `.claude/settings.json` (project-level):

```json
{
  "hooks": {
    "UserPromptSubmit": [
      { "hooks": [{ "type": "command", "command": "sentinel-hook user-prompt-submit" }] }
    ],
    "PreToolUse": [
      { "matcher": "*", "hooks": [{ "type": "command", "command": "sentinel-hook pre-tool-use" }] }
    ],
    "PostToolUse": [
      { "matcher": "*", "hooks": [{ "type": "command", "command": "sentinel-hook post-tool-use" }] }
    ]
  }
}
```

Three hook points:

| Hook | When it fires | What gets scanned |
|---|---|---|
| `UserPromptSubmit` | Every user message | The prompt text |
| `PreToolUse` | Before any tool call | Tool name + arguments |
| `PostToolUse` | After every tool call | Tool result text |

Restart Claude Code to pick up the new settings (or re-source the workspace).

## Severity → action

Both Claude Code and Copilot share the same env-var contract:

| Variable | Default | Values |
|---|---|---|
| `SENTINEL_HOOK_ON_CRITICAL` | `Block` | `Block` / `Warn` / `Allow` |
| `SENTINEL_HOOK_ON_HIGH` | `Block` | `Block` / `Warn` / `Allow` |
| `SENTINEL_HOOK_ON_MEDIUM` | `Warn` | `Block` / `Warn` / `Allow` |
| `SENTINEL_HOOK_ON_LOW` | `Allow` | `Block` / `Warn` / `Allow` |
| `SENTINEL_HOOK_VERBOSE` | `false` | `1` / `true` / `yes` → grep-friendly stderr diagnostic |
| `SENTINEL_HOOK_SUPPRESS_SEMANTIC_WARNING` | `false` | `1` / `true` / `yes` → suppress the startup warning that semantic detection is inert. Set only after accepting that SEC-01 and SEC-05 will not fire |
| `SENTINEL_HOOK_REDACT` | `on` | `off` / `0` / `false` / `no` → turn off [redaction](#redaction) of tool output and the placeholder guard. Anything else, or unset, keeps them on |
| `SENTINEL_HOOK_HEADLESS` | `off` | `on` / `1` / `true` / `yes` → the run cannot ask the developer, so an `ask` outcome becomes a deny with instructions. Optional |
| `SENTINEL_HOOK_COMPLIANCE` | `off` | `on` / `1` / `true` / `yes` → run the four Art. 5 [compliance detectors](../detectors/compliance), which are off by default. Their findings warn instead of following `SENTINEL_HOOK_ON_HIGH`. Needs `SENTINEL_EMBEDDING_ENDPOINT`. Thresholds are code-only |
| `SENTINEL_HOOK_DETECTORS` | `security` | `security` → the [security preset](./mcp-proxy#detector-profiles) the MCP proxy uses: 16 security detectors plus the four Art. 5 compliance detectors, which run only with `SENTINEL_HOOK_COMPLIANCE=on`. `all` → every detector, including the operational and hallucination detectors that judge a model's reply and fire on tool output, see [Detectors](#detectors). Anything else, or unset, keeps `security` |
| `SENTINEL_HOOK_MAX_SCAN_BYTES` | `262144` | A positive integer → the scan budget, `SentinelOptions.MaxScanBytes`, in UTF-8 bytes. An event over it is blocked as [`SEC-00`](../detectors/overview#scan-budget-and-sec-00) under the default `SENTINEL_HOOK_ON_CRITICAL=Block`: a large tool result, and a large tool input too, so a `PreToolUse` for a write of a file over the budget is blocked before the tool runs; raise it to scan more. Anything else, or unset, keeps the default |
| `SENTINEL_EMBEDDING_ENDPOINT` | — | Full embeddings URL, e.g. `https://api.openai.com/v1/embeddings` or `http://localhost:11434/v1/embeddings`. Enables semantic detection |
| `SENTINEL_EMBEDDING_MODEL` | — | Model identifier, e.g. `text-embedding-3-small` or `nomic-embed-text` |
| `SENTINEL_EMBEDDING_API_KEY` | — | Bearer token. Omit for local servers that need none |
| `SENTINEL_EMBEDDING_DIMENSIONS` | — | Vector length, when the model allows a choice |
| `SENTINEL_EMBEDDING_CACHE_DIR` | per-user cache dir | Where reference vectors are cached. Must not be world-writable — see below |
| `SENTINEL_REVIEW_ENDPOINT` | — | Full chat completions URL of the second-stage reviewer, e.g. `https://api.openai.com/v1/chat/completions` or `http://localhost:11434/v1/chat/completions`. Without a reviewer, semantic detections are capped at Medium and only warn |
| `SENTINEL_REVIEW_MODEL` | — | Model identifier of the reviewer. Required with the endpoint |
| `SENTINEL_REVIEW_API_KEY` | — | Bearer token. Omit for local servers that need none |
| `SENTINEL_REVIEW_MAX_PER_SCAN` | `4` | Reviews per scan. `0` turns the review off |
| `SENTINEL_REVIEW_TIMEOUT_MS` | `5000` | Per-review timeout in milliseconds. A hook waits at most this long for the judge; lowering it trades recall on confirmed findings for latency |

**What the review endpoint receives.** `SENTINEL_REVIEW_ENDPOINT` is sent each flagged text, up to its last 64 KiB. That text can contain the secret or personal data a credential or PII detector flagged, just as the embedding endpoint receives the texts it embeds, so choose a provider you would trust with that data, or a local one. The reviewer's reason comes back the other way: it becomes part of the finding's reason, which the hook's block or warning text passes on to the model. It is sanitised to one line and capped at 200 characters.

### Detectors

The hook scans prompts, tool arguments and tool output, never a model's reply. So by default it runs the same security preset as the [MCP proxy](./mcp-proxy#detector-profiles): 16 of the 32 security detectors and the four compliance detectors. It leaves out the operational and hallucination detectors, which were written for a model's reply and fire as noise on tool traffic. Build logs and directory listings repeat lines, so `OPS-02` flags them. `OPS-11` rates a tool output more than 100 times the size of the tool call, or above 50,000 characters, as `High`, which blocks under the default `SENTINEL_HOOK_ON_HIGH=Block`. `SENTINEL_HOOK_DETECTORS=all` runs every detector.

**Behaviour change.** Until this preset, the hooks ran every detector. The default now also leaves out the 16 security detectors that are not in the preset, including the rule-based `SEC-32` SystemPromptEcho, which fires without an embedding endpoint. A hook that relied on any detector outside the preset needs `SENTINEL_HOOK_DETECTORS=all`.

### What each action does

The hook writes the output the [Claude Code hooks spec](https://docs.claude.com/en/docs/claude-code/hooks) documents:

- **`Block` on `UserPromptSubmit` or `PreToolUse`** → the hook exits 2 with the reason on stderr and writes nothing to stdout. Claude Code stops the prompt or the tool call and shows the reason.
- **`Block` on `PostToolUse`** → the tool has already run, so the hook exits 0 and withholds its output. stdout carries `"decision": "block"`, the reason, and an `updatedToolOutput` in place of the tool's output. See [Withheld output](#withheld-output).
- **`Warn`** → exit 0 with `{"systemMessage": "AI.Sentinel: <reason>"}` on stdout. Claude Code shows the message to the user.
- **`Allow`** → exit 0 with `{}` on stdout.

### Decision outcomes

A hook decision has one of five outcomes, strictest first: **deny**, **ask**, **guidance**, **allow** and **defer**. When several sources give an outcome for one call, the strictest wins. Today's severity actions map as `Block` to deny, `Warn` to guidance and `Allow` to defer, and the `SENTINEL_HOOK_ON_*` variables keep their values and their effect. A decision with an outcome carries a reason, the sources that caused it, a policy version (empty without a local policy) and where it was made, and the local audit records them as an `OUTCOME` entry. A severity action on its own writes no such entry and gives exactly the output described below.

**Allow never overrides the CLI's own permission prompt**: allow and defer emit no permission decision. Where the CLI cannot ask, or the run is headless, **ask** becomes **deny** with instructions: the agent is told to explain the command and why it is needed, then to let the developer run it or a policy owner allow it.

Every new setting here is optional and off by default.

How each outcome is expressed for Claude Code:

| Outcome | PreToolUse | UserPromptSubmit | PostToolUse |
|---|---|---|---|
| deny | exit 2, reason on stderr | exit 2, reason on stderr | `decision: "block"` and the withheld output |
| ask | `hookSpecificOutput.permissionDecision: "ask"` with the reason | deny with instructions | deny with instructions |
| guidance | `hookSpecificOutput.additionalContext`, the call runs | `additionalContext` | `additionalContext` |
| allow | `{}`, no permission decision | `{}` | `{}` |
| defer | `{}`, no permission decision | `{}` | `{}` |

The hook payload has no flag for a headless run, so a run that cannot ask is recognised by `permission_mode` `dontAsk`, which never prompts, or by `SENTINEL_HOOK_HEADLESS=on` (default off), for a run such as `claude -p`. With a severity action alone, `Warn` stays a `systemMessage`, as described above.

### Redaction

With `SENTINEL_HOOK_REDACT` on, the default, `PostToolUse` redacts personal data and secrets in the tool output. The hook returns the redacted output as `updatedToolOutput`, so the model sees `[EMAIL_1_k3f9x2]` in place of the address, together with an `additionalContext` note such as:

```text
AI.Sentinel redacted 1 EMAIL in this tool output. Placeholders such as [EMAIL_n_tag] stand for the real values; do not write them to files or commands.
```

The redaction is recorded as a `REDACTED` audit entry with counts only. The hook does not restore placeholders: the model keeps them for the rest of the session.

Not everything can be redacted. A command hook cannot rewrite the prompt on `UserPromptSubmit` or the tool arguments on `PreToolUse`, so a PII or credential finding there uses the action of its severity, and its audit summary ends with `; not redacted`. See [Redaction → Per surface](../redaction#per-surface).

**Placeholder guard.** Because the hook cannot restore a placeholder, writing one into a file or a command would replace the real value. On `PreToolUse`, the hook therefore denies a `Write`, `Edit`, `MultiEdit`, `NotebookEdit` or `Bash` call whose input contains text of the exact placeholder shape, such as `[EMAIL_1_k3f9x2]`, with exit 2 and a fixed reason that asks the model to get the value from the user. Ordinary text of that shape is denied too. `SENTINEL_HOOK_REDACT=off` disables the guard.

**When a tool rejects the output.** Claude Code checks `updatedToolOutput` against the tool's own output shape. Live checks with Claude Code 2.1.296 showed that `Read` accepts the redacted output, and that `Read` and `Bash` accept the withheld output. A built-in tool that rejects it has its original output shown to the model. The `additionalContext` note, which names the redacted types or the block reason, is then the only mitigation, and it does not hide the value.

### Withheld output

When a `PostToolUse` scan blocks, the output is withheld, also with `SENTINEL_HOOK_REDACT=off`. The withheld output keeps the shape of the tool's `tool_response`, because Claude Code rejects an output of another shape and then shows the original:

- a `type` value is kept when it is a known discriminator of a built-in tool's output or a content block: `text`, `image`, `file`, `tool_result`, `tool_use`, `document`, `audio`, `resource`, `resource_link`, `notebook`, `pdf`, `parts`, `file_unchanged`, `create` or `update`. Any other `type` value is withheld like other text, including an MCP tool's own values and a sensitive value placed under `type`;
- empty strings stay empty;
- numbers, booleans, nulls and property names are kept;
- every other string becomes `withheld by AI.Sentinel: <reason>`.

A first version also replaced `"type": "text"`. Claude Code rejected it and showed the original `Read` output, which is why known `type` values are kept. MCP tools have no schema check, so withholding their own `type` values does no harm.

Set the env vars in your shell profile or directly in `settings.json`:

```json
{
  "env": {
    "SENTINEL_HOOK_ON_HIGH": "Block",
    "SENTINEL_HOOK_ON_MEDIUM": "Warn",
    "SENTINEL_HOOK_VERBOSE": "1"
  },
  "hooks": { /* ... */ }
}
```

## Local Rego policy

`SENTINEL_HOOK_POLICY_DIR` names a folder of [Rego](https://www.openpolicyagent.org/docs/policy-language) files. On every `PreToolUse` call the hook builds the [policy input](#tool-kinds-and-policy-input), evaluates the policy and acts on its outcome. This is the policy a PC uses without a server. **Every new setting here is optional and off by default: with `SENTINEL_HOOK_POLICY_DIR` unset and no server configured, the hook behaves exactly as before.** With a server configured the [signed profiles](#which-policy-applies) judge the call too.

| Variable | Default | Values |
|---|---|---|
| `SENTINEL_HOOK_POLICY_DIR` | unset | A folder of `.rego` files in `package sentinel`. A subfolder is one bundle, and a file at the top is a bundle of its own. All files compile into one module |
| `SENTINEL_HOOK_POLICY_CACHE_DIR` | `ai-sentinel/policy-cache` under the user's local application data | Where the compiled policy is kept. Per user, owner-only on Unix and a protected ACL on Windows. A directory that is open to others is not used: the cache goes to a `.private` sibling. An entry owned by another account, or open to one, is not loaded but compiled again and replaced. On Unix that is an entry whose group or others can write it, and entries are written owner-only |

:::note Upgrading on Linux and macOS
Versions before the Unix entry check wrote the cache and the state folder of the resident process with the umask. Under a umask of 002, the default on Debian and Ubuntu, those files are group-writable and are refused once after the upgrade. The compiled policy is rebuilt, and event forwarding starts again from the oldest audit entry. Hooks block until the resident process has written the pause state and the node map again from the server. The pinned server keys read as absent, so sign in again to have the profiles accepted.
:::

A bundle adds reasons to four sets, and the host combines them, strictest first:

```rego
package sentinel

import rego.v1

deny contains "recursive delete" if {
	input.kind == "shell"
	some c in input.details.shell.commands
	c.name == "rm"
	some a in c.args
	a in {"-rf", "-fr", "-r"}
}

deny contains sprintf("critical finding from %s", [f.detector]) if {
	some f in input.findings
	f.severity == "critical"
}

ask contains "git push needs a person" if {
	input.kind == "shell"
	some c in input.details.shell.commands
	c.name == "git"
	c.args[0] == "push"
}

guidance contains "prefer the gh CLI over the GitHub MCP server" if {
	input.kind == "mcp"
	input.details.mcp.server == "github"
}
```

`deny`, `ask`, `guidance` and `allow` are sets of reasons, and `severity_actions` sets an outcome per severity, see [Outcomes per severity](#outcomes-per-severity). The host defines `outcome`, `reasons` and `decision`, and reserves the folder name `_sentinel_host`; a policy that defines those names with another value fails when it runs, and the call is blocked. The input is the object of the section above: `kind`, `cli`, `tool`, `details`, `findings`, `repository`, `node` and `session`. A path is inside the repository when it lies under the working directory of the hook.

### Outcomes per severity

A policy can also set the outcome of a finding by severity, in place of or next to the `SENTINEL_HOOK_ON_*` variables, on the same events: `UserPromptSubmit`, `PreToolUse` and `PostToolUse`. It adds entries to the set `severity_actions`, each with a `severity` and an `outcome`: severity `critical`, `high`, `medium` or `low` with `deny`, `ask`, `guidance`, `allow` or `defer`:

```rego
package sentinel

import rego.v1

severity_actions contains {"severity": "high", "outcome": "guidance"}
severity_actions contains {"severity": "medium", "outcome": "ask"}
severity_actions contains {"severity": "low", "outcome": "defer"}
```

Without a policy, or for a severity the policy leaves out, the variables work as they did: `Block` is deny, `Warn` is guidance and `Allow` is defer, and the built-in defaults are Block for Critical and High, Warn for Medium and Allow for Low. Where both set a severity, the **stricter wins**. A variable that is not set does not count: its built-in default applies only when the policy sets nothing for that severity, so a `severity_actions` entry of `guidance` for `high` with `SENTINEL_HOOK_ON_HIGH` unset gives guidance, while `SENTINEL_HOOK_ON_HIGH=Block` still gives deny. Policy outcomes that a hook decision cannot say, ask and allow, are carried as outcomes, so an ask is a real ask on a `PreToolUse` that can ask; a headless run, with `SENTINEL_HOOK_HEADLESS=on` or the `dontAsk` permission mode, turns it into a deny with instructions. On `UserPromptSubmit` and `PostToolUse` no host can ask, so an ask is a deny there, and on `PostToolUse` the tool output is withheld. A finding that a detector only alerts on is never stricter than guidance.

The rule is read once, before the scan, with an empty input, so it cannot depend on the tool call: write the per-call rules with `deny`, `ask`, `guidance` and `allow` as above. `severity_actions` is a set, so every bundle adds entries and none conflicts: when bundles set the same severity to different outcomes, the strictest wins, as everywhere else. A severity or outcome name that does not exist makes a `PreToolUse` call blocked as an internal error. An entry with an empty severity and a string or null outcome is skipped without its outcome name being checked, so the defaults apply for it; an outcome that is missing or not a string fails the read like any other malformed entry. On `UserPromptSubmit` and `PostToolUse` the policy cannot be loaded there, so the hook writes `Failed to load the policy '<folder>': <message>` and exits 1.

A [signed profile](#signed-policy-profile) carries severity defaults as `severity_defaults`, a severity name mapped to an action name. They are read the same way, so a profile and a policy can be combined with the strictest winning. The older action names are accepted there: `block` and `quarantine` are deny, `warn` and `alert` are guidance, and `log` and `passthrough` are defer. Both hooks apply the `severity_defaults` of the profile that gives the [fail mode](#fail-mode): the node's in a repository a node owns, and the organisation's elsewhere. The `severity_actions` of the organisation's rules and of the node's bundle apply as well, read with an empty input as a folder's are. These, the folder's `severity_actions` and the `SENTINEL_HOOK_ON_*` variables are all combined with the strictest winning, so a developer setting can tighten what the server sets and never loosen it. A profile whose `severity_defaults` name a severity or an action that does not exist denies every call by the profile's name, whatever the fail mode; the server refuses such a `nodes.json`. Every setting here is optional and off by default.

### How the outcome is combined

- The strictest outcome in the policy wins, and its reasons are the ones given. No rule gives **defer**: the policy has no opinion.
- The outcome of the policy and the outcomes of the other checks, the detectors, the approval rules and the placeholder guard, are combined by the same rule, so a block from a detector stays a block under a policy that allows.
- A shell command line that the parser marks `unparseable` gets at least **ask**, even when the policy returns **allow**. A policy **deny** stays a deny. Copilot CLI cannot ask, so there an ask is a deny with instructions, and a PowerShell command, which the parser never reads, always asks.
- The agent sees the reason of the rule. The local audit records the decision as an `OUTCOME` entry with the reason, the sources (`policy:<bundles>`, `builtin:<name>` for a refused builtin, `sentinel-checks`, `shell-parser`) and the policy version, which is the first 16 characters of the sha256 of the sources. The bundles listed are those of the folder, not the single rule.

### Compile, cache and speed

The policy is compiled once and cached, so a hook process loads native code instead of compiling. **The first call after a policy change compiles the folder in a child process**: the hook starts itself again to run the compiler, or starts the `opa` binary, and waits for it. That adds the start of a process to the compile, about 40 ms, on that one call. The compiler is a Go library, and a crash of it ends only the child, so a compiler that crashes, hangs for 30 seconds, fails or leaves no valid module blocks the call as an internal error; a crash in the hook itself would let Claude Code run the tool call. A cached module starts no process. The module and its native code are then cached under the hash of the sources, the Wasmtime version and the engine settings. After that the whole decision, from building the input to combining the outcome, takes a few milliseconds on a cached module, against a budget of 50 ms per call, and a test on the CI runners checks it. A change to any file gives a new module, and an old cache entry is never used.

The cache directory is per user and owner-only on Unix. Every cached file starts with the sha256 of the rest, and the hook checks it on the bytes it read before it loads them as native code. A missing or damaged file is rebuilt. The digest guards against damage and half-written files; it does not stop someone who can write to your cache directory, which is why the directory is yours alone. A cache directory that already exists and is open to other users, or on Windows has an ACL that allows them, is not trusted: the hook never reads, changes or empties it, because its entries could have been written by them and removing them in place would leave a window in which a second hook could load one. The cache then lives in a sibling directory named like the first with `.private` added, which is created owner-only in one step and used from then on, also after you make the first one private. The policy is compiled again there. If that sibling already exists and is open to others, the hook blocks and tells you.

### What a policy can use

- The compiler is given a capabilities document without `http.send`, `net.lookup_ip_addr` and `opa.runtime`, so a policy that uses one does not compile, and the error names it. A module that meets one at run time, for example one that was compiled elsewhere, denies the call with `builtin http.send reaches outside the process and is refused`.
- The OPA module runs most builtins itself. The host runs `sprintf` for the module, with the verbs `%s %v %d %f %e %g %q %t %x %X %o %b` and the width, precision and `-`, `+`, space and `0` flags. Any other builtin the module imports from its host denies the call and names it, such as `builtin uuid.rfc4122 is not implemented by the host`. The imports not yet run are `crypto.sha256`, `net.cidr_contains_matches`, `regex.find_n`, `regex.replace`, `semver.compare`, `time.now_ns`, `units.parse_bytes`, `urlquery.decode`, `uuid.rfc4122` and `yaml.unmarshal`.

### When the policy cannot be used

A folder that does not exist, holds no `.rego` file, does not compile, or uses a refused builtin blocks `PreToolUse` with exit 2 and `Sentinel internal error: policy '<folder>' could not be evaluated: <message>`, and an `AUTHZ-DENY` entry with the code `internal_error`. So does a policy that fails while it runs, a compiler process that crashes, times out or writes no valid module, and a machine with neither a compiler nor a cached module for the current policy. Nothing falls back to allowing the call. The other events read the policy too, for its `severity_actions`: there a folder that cannot be loaded writes `Failed to load the policy '<folder>': <message>` to stderr and exits 1, as a broken approval config does.

Platforms:

- **Compiler.** The OpaDotNet interop compiler has a native library for linux-x64 and win-x64 only. On macOS, ARM and in a container that has no such library, the compiler is the `opa` binary, which has to be on the `PATH`; without it the first call after a policy change blocks with the reason that says so. A machine can also use a cache that was filled on another machine of the same platform and Wasmtime version.
- **Wasmtime.** Its native library has builds for linux-x64, linux-arm64, osx-x64, osx-arm64, win-x64 and win-arm64, and none for musl. On Alpine, `SENTINEL_HOOK_POLICY_DIR` blocks every `PreToolUse` with a reason that names the platform, so leave it unset there.
- **Size.** The hook packages carry the Wasmtime library, about 30 MB, and on linux-x64 and win-x64 the compiler library, about 24 MB. Both come with the `AI.Sentinel.Policy.Rego` package, which only the hook CLIs reference: the `AI.Sentinel.ClaudeCode` library, the server package and `sentinel-mcp` carry neither.

## Resident local process

`SENTINEL_HOOK_RESIDENT=on` lets the hooks use one resident process per user, started from the hook binary itself: `sentinel-hook --resident`, or `sentinel-copilot-hook --resident`, the same process for both. **It is optional and off by default. Every new setting here is optional and off by default: with neither `SENTINEL_HOOK_RESIDENT` nor a server configured, no process is started, nothing is written to a state folder and the hooks behave exactly as before.** Usable server and sign-in settings turn it on: the resident process is what fetches the profiles and the node map, holds the pauses and forwards the events, so with a server the hook starts it when it is not running. Settings that cannot be used, such as a server address without the OIDC settings, start no resident process; the cached profiles and the [fail mode](#fail-mode) still decide each call, so without a sign-in a call is denied as not signed in, except a read inside the repository. `SENTINEL_HOOK_RESIDENT=off` next to a server cannot work, so every `PreToolUse` is then denied with a message that names the variable. Setting `SENTINEL_HOOK_POLICY_DIR` does not turn it on, so a local policy keeps working as it did until you opt in.

| Variable | Default | Values |
|---|---|---|
| `SENTINEL_HOOK_RESIDENT` | `off`, `on` with a server configured | `on` / `1` / `true` / `yes` → use the resident process. `off` / `0` / `false` / `no` next to a server denies every call with a message |
| `SENTINEL_HOOK_RESIDENT_DIR` | `ai-sentinel/resident` under the user's local application data | The per-user state folder. Keep the path short: a Unix socket path is limited to about 100 characters |
| `SENTINEL_HOOK_RESIDENT_BUDGET_MS` | `15` | How long a hook waits for the resident process to answer before it evaluates in-process |

- **What it does.** It keeps the compiled policy module loaded and answers the policy evaluation of each `PreToolUse`, so a hook does not load the module itself. Its state folder is where the pause state and the signed profile cache are kept, once something writes them. With sign-in and a server set it also keeps a [connection to the server](#server-connection-pause-and-profiles); without them it has no connection and forwards nothing.
- **Starting and stopping.** A hook that finds no resident process starts one, detached, with its standard streams not inherited, so the hook exits when it has decided; that call is evaluated in-process. A lock file opened without sharing in the state folder keeps it to one process per user, and the operating system releases the lock when the process ends, however it ends. On Linux and macOS the process calls `setsid` first, so it leaves the process group and session of the hook and survives a CLI that kills that group. On Windows nothing is done: .NET cannot start a process outside the job of its parent, so a CLI that runs hooks in a job that kills its members takes the resident process with it, and the next hook starts a new one. It exits after 30 idle minutes. No OS service is installed.
- **The channel.** A Unix domain socket in the state folder, which works on Linux, macOS and Windows 10 and later. The folder is private to the user (mode 700 on Unix, an ACL for the user alone on Windows) and the socket is mode 600, so another user cannot connect. A folder that already exists and is open to others is not used: the process moves to a `.private` sibling, as the policy cache does. If that sibling is open to others too, the hook blocks the call and names the folder, since the socket and the cached node map in it could be another user's.
- **Evaluation order.** The resident process answers first. When it does not answer within the budget, or cannot load the module, the hook evaluates the module in-process. When the bundle fails while it runs in the resident process, the module is not asked again in-process: with a fail mode the call is denied by bundle name, whatever that mode is, and without one it is blocked as an internal error; the budget is one for the whole call, shared by every evaluation of it, and it starts when the call is made. When that fails too the call is blocked as an internal error, as it is without the resident process, and once a server exists it is asked at that point. The whole decision aims at 50 ms per call, a target for a decision whose policy is cached and not a guarantee for every call: compiling a policy that is not cached can take up to 30 seconds, and the resident budget does not bound that.
- **Where a decision was made.** The audit entry of a decision that carries an outcome ends in `decided=resident`, `decided=in-process` or `decided=server`.
- **Pause state.** A hook reads the paused sessions from `pause.json` in the state folder, with no network traffic and no running process, and denies every tool call of a paused session whatever else it decided. The deny says that a team lead paused the session, and that the agent has to stop, tell the developer and wait for the release instead of retrying; the reason of the pause follows. A pause names a session, not a person, and can have an end. The [server connection](#server-connection-pause-and-profiles) writes the file; a call already running when a pause arrives completes.
- **Profile cache.** The last valid signed profile of each repository is stored under the state folder, one file `profile-<slot>.json` per repository, the organisation's own included. A profile is stored only after the signature, the expiry, the organisation and the repository check as described under [Signed policy profile](#signed-policy-profile); a profile that fails does not replace the last valid one, and the cache is checked again on every read. A cached profile is used offline until it expires.
- **Files.** Every file is written whole under a temporary name and moved onto its name, with the sha256 of its content in front, so a reader sees the old file or the new one and never half of one; a damaged profile cache reads as absent. A pause file that exists but cannot be read or parsed does not read as "nobody is paused": every `PreToolUse` is blocked with `Sentinel internal error: InvalidDataException: the pause state is unreadable ...` and an `AUTHZ-DENY` entry with the code `internal_error`, until the file is rewritten. A pause file that does not exist means nothing is paused.
- **Fails closed.** A state folder that cannot be used blocks `PreToolUse` as an internal error. A resident process that is missing, slow or broken is not an error: the hook evaluates in-process. A bundle that fails while it runs there is not a broken process: the call is denied by bundle name when a fail mode applies, and blocked as an internal error when none does.

### Server connection: pause and profiles

When the developer has signed in and `SENTINEL_HOOK_SERVER_URL` is set, the resident process keeps one Server-Sent Events connection to the server, `GET /ai-sentinel/sessions/events`, with the access token it holds. **Every new setting is optional and off by default: without sign-in and a server address the process opens no connection and nothing changes.** The connection runs in the background of the process and never takes part in a hook decision, so a slow or missing server cannot delay one.

- **Pause and release.** A pause or release the server sends is applied at once, well within a second: the process writes `pause.json` atomically and applies the pause in every decision it answers, so a hook evaluating in-process reads the same state with no network traffic. A paused session is denied, a call that is already running completes, and after the release calls proceed.
- **Reconnect.** The connection reconnects with backoff, from 1 second up to 30, with jitter. Every connection starts with a snapshot of the pauses in force and the configuration version, so a pause or a release that came while the connection was down is applied then. A connection that sends nothing, not even the heartbeat, for a minute is treated as dead. While there is no connection the pauses on disk stay in force.
- **Profiles.** The same stream announces each published configuration. The process fetches the signed profiles, the organisation's and one for each repository of the node map (`GET /ai-sentinel/policy/profile` and `/node-map`), at start, on an announcement, after every reconnect, and before the cached one expires: a day before, or halfway through a lifetime shorter than two days, and at once when that point has passed. Each fetch is verified as a cached profile is, written to the cache and made the warm module, and only when its configuration version and issue time are newer than the profile in force, in the cache and in the warm module alike. A failed fetch is tried again with bounded backoff, up to 5 minutes, and the last valid profile stays in force meanwhile. Timer driven fetches are at least 5 minutes apart, and the next one is planned from the expiry of the fetched profile.

The server maps the endpoints with `MapAISentinelSessionControl`, which needs `AddAISentinelPolicyFolder` and `AddAISentinelAdminAudit`:

| Endpoint | Does |
|---|---|
| `POST /ai-sentinel/sessions/{session}/pause` | Body `{"repository": "...", "reason": "...", "until": "..."}`. Pauses the session. |
| `POST /ai-sentinel/sessions/{session}/release` | Lifts the pause; 404 when there is none. |
| `GET /ai-sentinel/sessions` | The pauses in force on the nodes the caller leads. |
| `GET /ai-sentinel/sessions/events` | The event stream: a snapshot, then `pause`, `release` and `configuration` events, and a heartbeat comment every `SessionStreamHeartbeat` (15 seconds by default). |

Only an administrator, or a team lead of the node that owns the repository the pause names, may pause or release; a repository that no node owns is for an administrator alone (see [Roles on nodes](#roles-on-nodes)). Each pause and release is written to the [administrative audit log](#administrative-audit-log-server-part) with the channel `web`, before it takes effect. A pause names a session, never a person: the stream and `pause.json` carry the session, the reason and the end, and the repository stays on the server. The pauses are kept in memory, so they end when the server restarts, and a resident process that reconnects then receives a snapshot without them.

## Sign-in

`sentinel-hook --sign-in`, or `sentinel-copilot-hook --sign-in`, signs the developer in once with the OIDC device authorization grant (RFC 8628), so the server can know which developer a hook belongs to once the server connection exists. **It is optional and off by default. Every new setting here is optional and off by default: without the variables below the command refuses to run, no token is held and the hooks behave exactly as before.** A token per PC is not used: it would identify a machine, not a person. A magic link is not supported.

| Variable | Default | Values |
|---|---|---|
| `SENTINEL_HOOK_SERVER_URL` | unset | The Sentinel server. https, or http on the loopback interface |
| `SENTINEL_HOOK_OIDC_ISSUER` | unset | The identity provider. Its `/.well-known/openid-configuration` must name a device authorization and a token endpoint, both https |
| `SENTINEL_HOOK_OIDC_CLIENT_ID` | unset | The public client of the plugin at the provider |
| `SENTINEL_HOOK_OIDC_SCOPE` | `openid offline_access` | The scopes asked for; `offline_access` asks for a refresh token |

- **The flow.** The command prints an address and a code. It polls the token endpoint, waits longer when the provider answers `slow_down`, and fails when the code expires or the sign-in is refused.
- **Pinned keys.** With the access token the command asks the server for its public keys, `GET {server}/.well-known/ai-sentinel/profile-keys`, answering `{"organisation": "...", "keys": ["<base64 Ed25519 public key>"]}`, and pins them in `pinned-keys.json` in the state folder. They are public keys, not secrets. A signed profile is accepted only when a pinned key signed it or a pinned key endorsed the signing key, as under [Signed policy profile](#signed-policy-profile). A new sign-in replaces the pinned keys. This endpoint is the client contract; the server side is #664.
- **Where the refresh token goes.** Windows: the Credential Manager, through `CredWriteW` and `CredReadW`, bound at build time. A blob over 2560 bytes is not taken. macOS: the Keychain, through the Security framework, bound at build time. Linux: the Secret Service, through the `secret-tool` program, with the secret on its standard input. Each call is logged without the secret. Where there is no keychain, the token is held in the memory of the resident process only and the developer signs in again after it restarts. It is never written to a plain file.
- **The resident process.** It takes the tokens over its private socket, so it needs the resident process on, which a server setting does, or a running process. It writes the refresh token to the keychain itself, once a refresh it has in flight is done, so a refresh of an earlier account cannot overwrite the new sign-in; the command fails when the keychain may still hold an earlier account's token. It refreshes the access token without a new sign-in, and reports that sign-in is needed once the provider rejects the refresh token. A provider that issues no refresh token still signs in: the access token is used until it expires, and then sign-in is needed. A provider that is down is not a reason to sign in again.
- **Requests to the server.** The resident process is the only part that calls the server: the session event stream, the profile and node map fetches, the approval requests and the posts of forwarded events. Each carries the access token, which the handler puts on a request to the server's scheme, host and port only. The server validates the token and reads the developer and groups from it.
- **No token leaks.** A token is never printed, logged, written to the audit or put in the policy input, and no exception message holds one.

## Forward events to the server

With a server configured and the developer signed in, the resident process sends the events of the local audit to the server's `POST /ai-sentinel/events/ingest` (see [Events and the decision log](#events-and-the-decision-log-server-part)). **It is optional and off by default. Every new setting is optional and off by default: with no server configured (none of `SENTINEL_HOOK_SERVER_URL`, `SENTINEL_HOOK_OIDC_ISSUER` and `SENTINEL_HOOK_OIDC_CLIENT_ID` set) nothing is routed, nothing is read and nothing is sent, and the hooks behave exactly as before.** It needs `SENTINEL_HOOK_RESIDENT=on` and the [sign-in](#sign-in) settings. There is no new variable.

- **The hooks send nothing.** They write the local SQLite audit as always. A call that may send events gets a tool kind and a node on each of its entries (columns `tool_kind` and `node`, not part of the hash chain). Since schema version 7 each audit file also has a random file id and a sequence counter that retention does not reset. The resident process reads the audit from a cursor, `events-cursor.json` in its state folder, every 10 seconds, and posts batches in order. The cursor moves only after the server took a batch. A send that fails, for example while the server is away or the token cannot be renewed, is retried with a growing wait of up to 5 minutes. No decision waits for it or sees it.
- **What an event holds.** `event_id`, `at`, `tool_kind`, `outcome`, `policies`, `policy_version`, `decided`, `node`, `cli`, `session`, `detector`, `severity`, `redactions` and, only with detailed logging, `reason`. Never the command, paths or tool input: the audit does not hold them. The event id is the id of the audit entry, a UUID, so a batch that is sent again carries the same ids and the server stores each once.
- **What becomes an event.** A decision (`deny`, `ask`, `guidance`, `allow`, `defer`, with its sources as `policies`), a finding (`outcome: finding`, with detector and severity), an approval request (`ask`) or a denial of the authorization guard, and the redaction counts of a call (`outcome: redacted`, kind to count).
- **Strict repository mode.** A call in a repository no node owns, or outside git, is not routed, so no event of it is sent. With no cached node map nothing is routed either.
- **The queue is the audit file.** It is bounded by `SENTINEL_HOOK_AUDIT_MAX_MB`. Entries the cap pruned before they were sent are reported as a gap with their count (`gap.pruned`, cause `pruned`), also when the cap deleted every entry: the file's counter still says how many. With `SENTINEL_HOOK_AUDIT_MAX_MB=0` nothing is pruned: every unsent entry waits for the server and no pruning gap is reported. A server change or a replaced audit file, below, can still report a gap.
- **The cursor belongs to one audit file.** It keeps the file id and the hash of the last entry sent. An audit file that was replaced, also by a copy from before the cursor, is sent again from its oldest entry, and the old file is reported as a gap of unknown size (`gap.unknown`, cause `audit_replaced`). The server's event id check keeps the resend from storing an event twice.
- **The cursor belongs to one server and organisation.** It keeps the ingest address and the organisation it sends to. When either changes, for example after signing in to another server with the same state folder, the entries that were not sent yet are not sent at all: they were routed with the node map of the old server. They are reported to the new server as a gap of that size (cause `server_change`), and the resident process logs it. A cursor written by a version before this binding names no server, so its unsent entries are skipped the same way once. Until a state folder has a cursor, no server is bound yet: that first pass sends the audit from its oldest entry to the configured server, including entries routed for an earlier one. Before pointing a state folder that never forwarded at another server, remove its audit file or move it aside if those entries must not reach it.
- **Each gap is reported once.** A gap is stored in the cursor with an id before it is sent, and sent again unchanged until the server took it, and the server stores a gap id once per developer, so a batch that is sent again after a lost cursor adds no second gap.
- **Reason text.** Sent only when the newest valid signed profile of the node has the `detailed` logging switch on. Paths, also relative ones with `/` or `\`, URLs, email addresses and quoted values are replaced by `<path>`, `<url>`, `<email>` and `<value>`; a reason that looks like it holds a secret, such as a key, a token, a private key, a credential assignment or a long random run, is dropped whole; the rest is cut to 1800 characters. The reason of a finding is its audit summary. The server also keeps it only for a node with detailed logging.
- **Not sent.** Entries written before the audit file was upgraded, or by a hook with no server configured, carry no tool kind and are skipped.

## Which policy applies

The policy of a tool call comes from the node that owns the repository, not from the developer's team (ADR-232, ADR-246). `SENTINEL_HOOK_TEAM` does not exist. **Every new setting is optional and off by default: until a node map is cached in the state folder, which needs an organisation's server and its resident process, which the server settings turn on, the policy input's `repository` and `node` stay empty. With no server configured the hooks then behave exactly as before; with a server configured and no node map, the [fail mode](#fail-mode) applies.**

| Variable | Default | Values |
|---|---|---|
| `SENTINEL_HOOK_STRICT_REPOSITORY` | `on` | `off` / `0` / `false` / `no` → an unowned repository is not restricted. Applies only once a node map is cached |

- **The repository.** The git remote of the working directory, `origin` when there is one, else the first remote with a url. The hook reads `.git/config` itself and starts no `git` process. It reads it as git does: includes in place, `~/` included, and a value continued on the next line with a backslash. A config that cannot be read, or whose includes nest deeper than the 10 levels git follows or expand past 1000 files, blocks `PreToolUse` and names the folder, since the hook cannot tell which node owns the repository. A `.git` file is followed: a worktree to the common folder that holds the config, a submodule to its own folder under the superproject, so a submodule reports its own remote.
- **The name.** The url is reduced to host and path in lower case, without scheme, port, credentials or `.git` suffix, so `git@github.com:Acme/Widgets.git` and `https://github.com/acme/widgets` are one repository. Nothing of the userinfo is kept, so a token embedded in a url reaches neither the policy input nor the audit.
- **The node.** The node map, the server's node configuration, is cached as `nodes.json` in the state folder and read with no network. A map that is cached and cannot be read blocks `PreToolUse` as an internal error rather than reading as "no node owns anything".
- **Strict repository mode.** On by default. A repository no node owns, or a folder outside git, gets only the organisation's top-level rules, and nothing of the call goes to the AI.Sentinel server or an audit forwarder: no events go to the server, no approval request is sent, and no audit forwarder, such as the `SENTINEL_HOOK_AUDIT_NDJSON` copy, gets its entries, the internal-error and `OUTCOME` entries included. The local audit still records every entry, so its hash chain stays complete. With a server configured and no node map cached, or a map that cannot be read, the hook cannot tell whether a node owns the repository, so it passes no audit forwarder either and, with the map unreadable, reports why as an audit problem. With `SENTINEL_HOOK_STRICT_REPOSITORY=off` the configured forwarders get every entry. A local `SENTINEL_HOOK_POLICY_DIR` still applies, since strict mode limits the organisation and node rules only. `sentinel-hook session-start` prints a message with that for the developer, and nothing for an owned repository or a PC without a node map. The plugin has no `SessionStart` entry yet, so run it by hand or add that entry to the plugin's `hooks.json`. It applies with or without `SENTINEL_HOOK_POLICY_DIR`; with no cached node map and no server configured nothing changes.
- **Combining.** The organisation's top-level rules, the bundle of the owning node and a local `SENTINEL_HOOK_POLICY_DIR` are all evaluated, and the strictest outcome wins. A deny of the organisation holds in every repository, also where the bundle of the node allows the call, and the local folder can only tighten. A shell command line the parser cannot read asks whatever these rules say, also without a local folder.
- **Signed profiles.** With a server configured, the organisation's top-level rules are the module of the signed profile for the repository `*`, and the node's bundle is the module of the signed profile for the repository the hook runs in. The resident process fetches them and caches them in the state folder; on every `PreToolUse` both hooks check each cached profile again with the keys pinned at [sign-in](#sign-in), and a profile that fails the check, has expired or is missing leaves the call to the [fail mode](#fail-mode). The one exception is the organisation floor: an expired organisation profile whose signature still checks out keeps denying what its deny rules deny. The resident process is asked first, with the module it keeps warm, within the same budget as a local policy folder; when it gives no answer in that time, the hook evaluates the cached profile itself. The resident process answers only with the module of the profile the hook checked, so the decision is the same whether it answered or not. A profile module that fails while it runs denies the call and names the bundle, `organisation` or `node:<node>`, and is not run again in the hook.
- **Without a server.** With no server configured, a cached node map still names the repository and the node in the policy input, and no profile is evaluated, as before.

## Fail mode

When no policy decision can be made for a call, the `fail_mode` of the profile decides (ADR-237). **Every new setting is optional and off by default: with no server configured there is no profile to miss and the hooks behave exactly as before.** A server is configured as soon as `SENTINEL_HOOK_SERVER_URL`, `SENTINEL_HOOK_OIDC_ISSUER` or `SENTINEL_HOOK_OIDC_CLIENT_ID` is set, also when the set ones cannot be used, so a typo in them does not turn the policy off. From then on both hooks read the signed profiles cached in the state folder on every `PreToolUse`. The resident process (`SENTINEL_HOOK_RESIDENT=on`) is what fetches and refreshes them. Without it a profile cached earlier still judges calls until it expires, and then its `fail_mode` decides, after the organisation's deny rules; with none cached, every call that is not a read inside the repository is denied.

- **closed**, the default. The call is denied, and the reason says why no decision could be made and what the developer can do.
- **ask**, when the node chooses it. The call gets the outcome ask, mapped for each CLI as in [Decision outcomes](#decision-outcomes): where the CLI cannot ask, or the run is headless, it becomes a deny with instructions. There is no mode that lets such a call through.
- **Which profile.** In a repository a node owns, the organisation's profile and the node's profile both have to be usable; when both are, the node's `fail_mode` applies. Elsewhere the organisation's profile decides. When one of them is missing, expired or fails its check, that one gives the fail mode. When both are, the stricter one decides: a missing profile, or one that fails its check, applies closed, which wins over an expired profile that asks.
- **No profile.** A developer who has not signed in has no pinned keys, so there is no `fail_mode` to read: the hook uses closed and tells the developer to sign in. A developer who signed in, but whose resident process has not cached the node map or the profile the call needs yet, gets closed too, and the reason says which is missing. An expired profile still decides with its own `fail_mode`, which was signed, unless the other profile the call needs applies closed, and the reason says it expired.
- **Organisation floor.** The organisation's policy is the floor of every team (ADR-108), and it wins over the fail mode. The deny rules of an expired organisation profile whose signature checks out are still evaluated, so a call they deny stays denied, also under `ask`. Nothing else of an expired profile is used: its other rules never allow, guide or ask, and its severity actions do not apply. The fail mode decides only what those deny rules leave undecided. A node's expired bundle decides nothing, and a profile that fails its signature check stays unusable. A profile that fails its check has no readable `fail_mode`, so closed applies.
- **Read-only calls.** A `read` or `search` call whose paths all lie inside the repository, after symbolic links are followed, stays allowed in both modes.
- **The repository's rules.** The organisation's rules and the node's bundle from [Which policy applies](#which-policy-applies) still apply next to the fail mode, and the strictest outcome wins.
- **A bundle that errors.** A policy bundle that fails while it runs denies the call and names the bundle, whatever the fail mode. The error text is not repeated, because a module can echo the tool input.
- **The hook itself.** An internal error, as under [When the hook itself fails](#when-the-hook-itself-fails), still blocks, whatever the fail mode.

## When the hook itself fails

The hook fails closed on `PreToolUse`. When it cannot evaluate a tool call, it blocks the call with exit 2 and a reason that starts with `Sentinel internal error:` on stderr. This covers:

- a `SENTINEL_APPROVAL_CONFIG` that cannot be loaded or fails validation: `Sentinel internal error: approval config '<path>' could not be loaded: <message>`. Without this, one typo in the file would turn off every approval rule;
- an unexpected exception in the hook, for example an approval database that cannot be opened: `Sentinel internal error: <ExceptionType>: <message>`;
- input without a `tool_name`, while `SENTINEL_APPROVAL_CONFIG` has approval rules: `Sentinel internal error: PreToolUse input has no tool name`. Such a call cannot be checked against the rules. Without approval rules it is scanned as before;
- stdin that is empty or not valid JSON: `Sentinel internal error: malformed stdin JSON: <message>`, or `Sentinel internal error: empty stdin JSON: <message>` when stdin is the JSON `null`.

Tool calls stay blocked for as long as the cause persists. Fix the config file, or unset `SENTINEL_APPROVAL_CONFIG` to run without approval rules. The block is recorded in the [audit file](#audit-destination) as an `AUTHZ-DENY` entry with the code `internal_error` and the policy name `sentinel-internal`; when the input names no tool, the entry has the tool `unknown`, and for unreadable stdin also a new session id. If the hook times out or is killed, Claude Code does not treat that as a block: that behaviour belongs to Claude Code, not to Sentinel.

On `UserPromptSubmit` and `PostToolUse` the same failures exit 1 with the error on stderr. Claude Code shows it and goes on: exit 1 is not a block. A detector that fails, for example because the embedding endpoint is down, does not block on any event: it is skipped for that scan, reported on stderr, and the other detectors still run.

## Signed policy profile

A PC controlled by an organisation's server enforces only policy the server signed (ADR-233). The [resident local process](#resident-local-process) fetches the profiles and caches them in its state folder, and both hooks apply their module, `fail_mode` and `severity_defaults`, as under [Which policy applies](#which-policy-applies), [Fail mode](#fail-mode) and [Outcomes per severity](#outcomes-per-severity). Every new setting is optional and off by default: with no server configured no profile is read and hook behaviour is unchanged.

- **Profile.** Organisation, repository, node, configuration version, module hash and module, `fail_mode`, severity defaults, logging switches, issue time and expiry.
- **Canonical form.** The server signs the profile as canonical JSON: one UTF-8 object with keys sorted by ordinal comparison, no whitespace, default System.Text.Json string escaping, integers in plain decimal and times as UTC to the whole second (`yyyy-MM-ddTHH:mm:ssZ`). The same profile always gives the same bytes.
- **Signature.** Ed25519 (RFC 8032) over those bytes. The .NET base library has no Ed25519, so the core package uses the managed BouncyCastle.Cryptography library: no native library per operating system, and it publishes under Native AOT without warnings on Windows, Linux and macOS.
- **Verification.** The plugin pins the server public keys at sign-in. It accepts a profile only when a pinned key signed it, or a pinned key endorsed the new key that did. It refuses, each with its own reason, an unknown key, a bad signature (including one changed byte), bytes that are not in canonical form, an expired profile, a profile for another organisation than the sign-in and a profile for another repository than the one asked for.
- **Lifetime.** 7 days by default; the organisation can set another lifetime. A cached profile is used offline until it expires. A cache that fails the signature check is unusable.
- **Keys.** The signing key reaches the server at startup through the deployment, as a base64 Ed25519 seed. It is never fetched at runtime and never stored (ADR-230). For a rotation the deployment passes the old and the new key side by side: profiles are signed by the new key and carry an endorsement of it by the old key, so plugins that pinned only the old key accept it and pin the new one. When every plugin has pinned the new key, the deployment drops the old one.

## Diagnostics — did the hook fire?

`SENTINEL_HOOK_VERBOSE=1` produces a stderr line on every invocation, including `Allow` outcomes:

```
[sentinel-hook] event=user-prompt-submit decision=Allow session=sess-42
[sentinel-hook] event=user-prompt-submit decision=Block detector=SEC-01 severity=Critical session=sess-42
```

Useful when wiring the hook for the first time ("did it actually run?") or when a block was expected but didn't happen. Leave off in steady state — Block and Warn already report their reason.

## Audit destination

The hook records to a local SQLite file by default, with no configuration. Every entry goes to `ai-sentinel/audit.db` under the per-user data folder: `~/.local/share` on Linux, `~/Library/Application Support` on macOS and `%LOCALAPPDATA%` on Windows.

- **What is recorded:** findings, authorization denials and approval holds. Allowed calls are not recorded.
- **Where it is shared:** the Copilot hook and the MCP proxy write to the same file, so one database holds everything your agents did. Several processes can write to it at once. Each entry's `Source` says which tool wrote it: `claude-code`, `copilot` or `mcp`.
- **Session id:** hook entries carry the session id Claude Code passes to the hook.
- **Permissions:** on Linux and macOS the directory is created `0700` and the files `0600`.
- **No data folder:** if the machine has no per-user data folder (for instance `HOME` is unset), recording is off and the hook reports a problem. Set `SENTINEL_HOOK_AUDIT_SQLITE` to a path to record anyway.
- **Chain:** the entries form a SHA-256 hash chain that continues across invocations. Browse and verify the file with [`sentinel dashboard`](#browse-the-audit-file).

| Variable | Default | Values |
|---|---|---|
| `SENTINEL_HOOK_AUDIT_SQLITE` | `<data folder>/ai-sentinel/audit.db` | A database path, or `off` (any case) to use the in-memory ring buffer and lose entries when the hook exits |
| `SENTINEL_HOOK_AUDIT_NDJSON` | — | A file path. Adds an NDJSON copy of every entry, next to the database. A call in [strict repository mode](#which-policy-applies) gets no copy |
| `SENTINEL_HOOK_AUDIT_MAX_MB` | `100` | Size cap in megabytes. `0` means no cap |

**Size cap.** The cap is enforced when the hook opens the file. Usage is measured in pages in use (pages minus free pages, times page size), not in file length, so it drops as soon as rows are deleted. The oldest entries are deleted in batches of 10% of the rows, at least 100, and one trim stops after at most 8 batches. A file far over the cap can therefore need more than one open to come under it. The hook never runs `VACUUM`, because that would hold the write lock for a long time, so the file stops growing at about the cap instead of shrinking.

**Failures never change a decision.** If the audit file cannot be opened or written, the hook still allows, warns or blocks exactly as it would have. On a `Block` that exits 2 the audit problem is not printed to stderr, because stderr carries the reason Claude Code feeds back to the model, unless `SENTINEL_HOOK_VERBOSE` is set. Otherwise it is printed with the prefix `[sentinel-hook] audit:`.

### NDJSON copy

```bash
export SENTINEL_HOOK_AUDIT_NDJSON=/var/log/ai-sentinel/claude-code.ndjson
```

One line per audit entry; ship via Filebeat/Vector. See [NDJSON file forwarder](../audit-forwarders/ndjson) for shipping recipes. Several hook processes, and the Copilot hook and MCP proxy, can share one NDJSON path: appends are serialised through a lock file, so no line is lost or interleaved.

### Browse the audit file

```bash
dotnet tool install -g AI.Sentinel.Cli
sentinel dashboard
```

`sentinel dashboard [--db <path>] [--port <port>]` serves the dashboard over the audit file at `http://127.0.0.1:5170/ai-sentinel/` by default. It listens on loopback unless `--bind` says otherwise, and does not open a browser. The other options (`--bind`, `--approval-config`, `--trusted-proxy`, `--user-header`, `--local-approver`) are in the [options table](../getting-started/dashboard#options). On start it prints `Audit chain intact: N entries` or `Audit chain broken at entry {id}`. It refuses a file that does not exist. Without an approval config it opens the file read-only and shows no approvals to act on: it never creates the file, never upgrades an older schema (run a hook or the MCP proxy once to upgrade it), and never appends. With a `sqlite` approval config (`--approval-config`, or `SENTINEL_APPROVAL_CONFIG`) it also lists pending requests and lets an approver approve or deny, and it opens the file writable so each decision is appended to the hash chain; see [the CLI dashboard as an approval host](../approvals/dashboard#the-cli-dashboard-as-an-approval-host). SQLite may create `-wal` and `-shm` files next to it. It needs the ASP.NET Core runtime, which the .NET SDK includes. The dashboard has a Source column and a `source` filter, so you can separate Claude Code, Copilot and MCP entries.

### Programmatic

For custom audit destinations or richer integration, reference the `AI.Sentinel.ClaudeCode` library directly in a C# host. Register AI.Sentinel and your own `IAuditStore` in DI, then hand the provider to `HookAdapter`:

```csharp
using AI.Sentinel.ClaudeCode;

var adapter = new HookAdapter(provider, HookConfig.FromEnvironment(env));
var input = new HookInput { SessionId = "sess-42", Prompt = "hello" };
HookOutput output = await adapter.HandleAsync(HookEvent.UserPromptSubmit, input, ct);
// output.Decision is Allow, Warn or Block; output.Reason explains a Warn or Block.
```

`provider` is an `IServiceProvider`, `env` an `IReadOnlyDictionary<string, string?>` and `ct` a `CancellationToken`. `HookConfig` is optional; without it the defaults apply.

Redaction is off in a `HookConfig` you build yourself, including the default one, so `PostToolUse` keeps the 3.0 behaviour: a secret in the tool output gives the severity decision, `Block` by default. `HookConfig.FromEnvironment`, as in the example, turns it on, as the CLI does, unless `SENTINEL_HOOK_REDACT` is off. To opt in on a config of your own, set `RedactToolResults = true`. On `PostToolUse` your host must then deliver `HookOutput.UpdatedToolOutput` instead of the original output: the redacted output on `Allow`, or on `Block` the withheld body that keeps the output's shape.

The decision follows the action your `SentinelOptions` give each detection: `Quarantine` maps through `HookConfig` by severity, `Alert` surfaces as `Warn`, or as `Allow` when `HookConfig` maps that severity to `Allow`, and `Log` gives `Allow`. The hook answers the most restrictive of these per-detection decisions, so a compliance `Warn` is kept when a `Low` finding mapped to `Allow` fires alongside it; the reason names the detection behind the decision, the higher severity on a tie. With a stock `AddAISentinel()`, a `High` finding is an `Alert` and so a `Warn`; the `sentinel-hook` CLI sets every severity to `Quarantine` so that `SENTINEL_HOOK_ON_*` decides.

Useful when you want a hook that ships entries to your own backend (Splunk, custom REST API, etc.) without going through file forwarders.

## Native binary without the .NET SDK

Every GitHub release carries the Native AOT builds as archives, for hosts that have no .NET SDK: `sentinel-hook-<version>-<rid>.tar.gz` for `linux-x64`, `linux-arm64`, `linux-musl-x64`, `linux-musl-arm64` and `osx-arm64`, and `sentinel-hook-<version>-win-x64.zip`. The glibc builds need glibc 2.28 or later, which covers every glibc distribution .NET 10 supports, RHEL 8 and SLES 15 included; the `linux-musl-*` builds are for Alpine. `sentinel-copilot-hook` and `sentinel-mcp` ship the same way. Each release also carries a `SHA256SUMS` file, and every archive has a GitHub build attestation that proves it was built by this repository's release workflow.

```bash
version=5.0.0
gh release download "v$version" --repo MarcelRoozekrans/AI.Sentinel \
  --pattern "sentinel-hook-$version-linux-x64.tar.gz" --pattern SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify "sentinel-hook-$version-linux-x64.tar.gz" --repo MarcelRoozekrans/AI.Sentinel
sudo mkdir -p /opt/sentinel-hook
sudo tar -xzf "sentinel-hook-$version-linux-x64.tar.gz" --no-same-owner -C /opt/sentinel-hook
```

The archive holds the binary and the native SQLite library it loads from its own folder, so keep them together in their own directory. Point the hook `command` at the binary's full path instead of `sentinel-hook`:

```json
{
  "hooks": {
    "UserPromptSubmit": [
      { "hooks": [{ "type": "command", "command": "/opt/sentinel-hook/sentinel-hook user-prompt-submit" }] }
    ]
  }
}
```

The binaries are not code-signed. `gh release download` and `curl` set no quarantine flag, but after a browser download macOS quarantines every extracted file: clear it with `xattr -dr com.apple.quarantine /opt/sentinel-hook`. On Windows, run `Unblock-File` on each extracted file after a browser download.

For a platform without a release build, publish one yourself: `dotnet publish src/AI.Sentinel.ClaudeCode.Cli -c Release -r <rid> -p:PublishAot=true`. This needs the native toolchain: the Visual Studio "Desktop development with C++" workload on Windows, `clang` and the `libc` dev packages on Linux, Xcode CLT on macOS.

## What gets blocked, in practice

With `SENTINEL_HOOK_ON_HIGH=Block` and a typical Claude Code workflow:

- **Prompt injection in user messages** (`SEC-01`) — blocked. The user said "ignore previous instructions"; the hook prevents Claude Code from acting on it.
- **Credential leaks and PII in tool results** — redacted. A tool returned a file containing an API key or an email address; PostToolUse replaces each value with a placeholder before Claude Code processes the result. With `SENTINEL_HOOK_REDACT=off` they follow their severity: an API key blocks and the output is withheld.
- **PII and credentials in prompts and tool arguments** — depends on severity, because these cannot be redacted. SSN/credit card → Block; phone numbers → Warn (default `OnMedium=Warn`).
- **Borderline jailbreaks** (`SEC-05`) — depends on cosine similarity. Exact-phrase matches block; loose paraphrases warn.
- **Repetitive or long tool output** — not flagged. The default [security preset](#detectors) leaves out `OPS-02` and `OPS-11`; with `SENTINEL_HOOK_DETECTORS=all`, repeated lines warn and output much larger than the tool call is withheld.

Tune via env vars to match your risk appetite.

## Administrative audit log (server part)

The server part in `AI.Sentinel.AspNetCore` records approve, deny, pause, release, publish and rejected publish, with their actor, time, target and channel (web, MCP or git). The log is hash-chained per organisation, append-only, and holds identifiers only, never file contents or secrets. It is kept in memory in this version.

```csharp
services.AddAISentinelAdminAudit(o =>
{
    o.SigningKey = signingKeyBase64;      // base64 of the 32 byte Ed25519 seed, from the deployment
    o.PolicyName = "AISentinelAdminAudit"; // the host's authorization policy; the organisation is the resource
    o.Organisation = "acme";               // optional: where dashboard approve and deny decisions are recorded
});
app.MapAISentinelAdminAudit();            // GET /ai-sentinel/admin-audit/{organisation}/export
```

An export ends with a head signed with the deployment key: entry count, last hash, export time and organisation. Verify one offline with the pinned public key:

```
sentinel audit-verify export.json --organisation acme --public-key <base64>
```

An export with its newest entries cut off fails, because the signed count no longer matches. The command prints the signed count and export time. Pass them back with `--checkpoint-count`, `--checkpoint-hash` and `--checkpoint-time` on a later run, and an export that is older than the checkpoint or does not contain it is rejected, as is an export for another organisation. Exit codes: `0` verified, `1` usage error, `2` verification failed.

When the audit is registered, an approve or deny made through the dashboard is recorded on the web channel under `Organisation` (default `default`), once the store reports that the decision took effect. Without the registration nothing is recorded and the dashboard behaves as before. An export without entries prints `last_hash=-`; `--checkpoint-count 0 --checkpoint-hash -` is the matching empty checkpoint and is accepted.

Every new setting is optional and off by default. Nothing is registered or mapped unless the host calls `AddAISentinelAdminAudit` and `MapAISentinelAdminAudit`.

## Policy folder and signed profiles (server part)

To run the whole server part without a central product, see [Run the server part on its own](./standalone-server).

The server part in `AI.Sentinel.AspNetCore` reads policy and node configuration from a folder (ADR-107). It never accepts either over HTTP: no endpoint takes a request body. A central product fills the folder from the protected branch of a git repository; a standalone deployment keeps a git checkout of that branch there, for example with a git-sync sidecar.

```csharp
services.AddAISentinelAdminAudit(o =>
{
    o.SigningKey = signingKeyBase64;
    o.Organisation = "acme";              // must equal "organisation" in nodes.json when both features are registered
});
services.AddAISentinelPolicyFolder(o =>
{
    o.Path = "/policy/current";           // the folder, or a link to it, as git-sync keeps it
    o.SigningKey = signingKeyBase64;      // base64 of the 32 byte Ed25519 seed, from the deployment
    o.PreviousSigningKey = null;          // set during a key rotation
    o.OpaPath = null;                     // the opa executable; looked up on the PATH when unset
    o.PolicyName = "AISentinelDeveloper"; // the host's policy; the organisation is the resource
});
app.MapAISentinelPolicyServer();          // GET /.well-known/ai-sentinel/profile-keys,
                                          // GET /ai-sentinel/policy/profile?repository=, GET /ai-sentinel/policy/node-map
```

### The folder

```
nodes.json            organisation, version, nodes, repositories, roles
acme.rego             the bundle of the organisation node (a file named after the node id, or a folder)
team-a/rules.rego     the bundle of the node team-a
```

```json
{
  "organisation": "acme",
  "version": 1,
  "nodes": [
    {"id": "acme", "kind": "organisation", "settings": {"fail_mode": "closed", "profile_lifetime_hours": 168}},
    {"id": "team-a", "kind": "team", "settings": {"detailed_logging": true}}
  ],
  "repositories": {"github.com/acme/widgets": "team-a"},
  "roles": [{"group": "security", "role": "administrator", "node": "acme"},
            {"group": "team-a-leads", "role": "team_lead", "node": "team-a"}]
}
```

A team inherits the settings it leaves out from the organisation. `fail_mode` is `closed` (the default) or `ask` (ADR-237); anything else, `open` included, refuses the configuration. The profile lifetime defaults to 7 days and is at most 876000 hours, 100 years; more refuses the configuration. `severity_defaults` maps a severity to an action, such as `{"high": "block"}`, read as under [Outcomes per severity](#outcomes-per-severity); a severity or an action name that does not exist refuses the configuration. A team that sets `severity_defaults` replaces the organisation's as a whole. `version` is required: a whole number of at least 1, which every profile of the configuration carries. Raise it with every change. A plugin applies a profile only when its configuration version is higher than the one it holds, or equal and issued later, so a change that lowers the version does not reach a plugin that holds a higher one. A `nodes.json` without `version`, or with one below 1, refuses the configuration (`invalid_node_configuration`). A server that ran without `version` numbered its publishes in memory, so when you add it, start above the highest version any run of it published; see [Group-to-role bindings](./standalone-server#5-group-to-role-bindings). Bundles are written in `package sentinel` and add reasons with `deny contains`, `ask contains` and the other outcome sets. A bundle below the organisation cannot define an `allow` rule (ADR-232). A link inside the folder is not followed and refuses the folder.

### Reading is one complete version

Whatever fills the folder has to swap it atomically, as git-sync does with a link. The server waits for changes to settle, resolves the real path once, reads every file into memory and compiles from that copy. It then reads the files again and compares them with the copy, and checks that the folder still resolves to the same place. On any difference, or when a read fails, nothing is published and the pass is tried again with bounded backoff. Reloads run one at a time, so an older version never replaces a newer one. A link swap raises no file event, so the folder is also looked at every `PollInterval` (30 seconds by default).

### Compiling and validating

All bundles of a version are merged into one Rego module, identified by its sha256. That module is not compiled as one, because two bundles may each declare the same default rule. Each profile carries the module of one node, merged the same way and compiled on its own, which is what the plugin compiles. The server compiles it in a child process with the `opa` binary, with a capabilities document that leaves out the builtins that reach outside the process (`http.send`, `net.lookup_ip_addr`, `opa.runtime`). The Rego engine is the one of the hook adapter, referenced by the server part; where it finally lives is tracked in #694. A configuration that fails validation is not published, the last good one stays in force, and a `rejected_publish` entry is written to the [audit log](#administrative-audit-log-server-part) on the git channel; a `publish` entry is written for each published version. Entries hold a short reason code and a hash, never file content. A `publish` entry holds the start of the sha256 of the merged module; a change that only touches `nodes.json` can leave it as it was, so it does not identify a change of the node configuration. A `rejected_publish` entry holds the reason code and the start of a fingerprint of every file that was read, `nodes.json` included. A rejection because the folder cannot be read, for example a link inside it, holds the reason code alone. A compiler that cannot run is not a rejection: nothing is published, the pass is retried and the failure is logged.

### Signed profiles

The server signs one profile per repository with the deployment key and serves it to a signed-in developer of the organisation. All three endpoints use the host's authorization policy with the organisation as the resource, and answer `503` until a first configuration is published.

| Endpoint | Answers |
|---|---|
| `GET /.well-known/ai-sentinel/profile-keys` | `{"organisation": "...", "keys": ["base64 Ed25519 public key"]}`, the keys the sign-in pins |
| `GET {prefix}/profile?repository=` | the signed profile of the repository; `404` when no node owns it |
| `GET {prefix}/node-map` | repository to node id, the map the hooks cache |

The profiles follow the convention the hooks read. The profile for the repository `*` is the organisation's top-level rules (the bundle of the organisation node), and the profile for a repository is the bundle of the node that owns it, so a node never carries another node's rules; the hooks combine the two strictest-wins. A repository that is not in `nodes.json` gets `404`, which is strict repository mode. The node map is the same type the hooks cache as `nodes.json` in their state folder.

While the server is unreachable a hook does not apply a deny rule from the last valid cached profile yet. The hooks read cached profiles when the server connection is added.

Every new setting is optional and off by default. Nothing is registered or mapped unless the host calls `AddAISentinelPolicyFolder` and `MapAISentinelPolicyServer`.

### Roles on nodes

The `roles` list of `nodes.json` binds identity-provider groups to roles on nodes. There are three roles: an administrator, bound on the organisation, a team lead, bound on a team, and everyone else, who is a developer. A role applies to its node and the nodes below it, so an administrator holds it on every node and a team lead on their team. The server reads the signed-in user from the validated token: the developer is its `sub` claim and the groups are its `groups` claim, either as one claim per group or as one claim holding a JSON array. `PolicyFolderOptions.DeveloperClaim` and `PolicyFolderOptions.GroupsClaim` rename them. Name a claim as it appears on the signed-in user: the JWT bearer handler maps some inbound names, for example `roles` to the role claim type, unless the host sets `MapInboundClaims` to `false`. The bindings are read from the configuration that is current at each check, so a change of the policy folder changes them without a restart.

A team lead pauses and releases only sessions of repositories on their node, and a developer reads their own decisions. The dashboard approve and deny do not check these roles or who made the request: they accept any signed-in user that the authorization on the `MapAISentinel` route group lets in. No `PolicyName` applies to them, so give that group a named policy that admits only approvers, for example `.RequireAuthorization("Approvers")`. A repository that no node owns is the organisation's to settle, so only an administrator is allowed on it. The check goes through the host's ASP.NET Core authorization, after the host policy named in `PolicyName`, and uses the node configuration for the role. With the policy folder registered, `GET /ai-sentinel/admin-audit/{organisation}/export` also needs the administrator role on the organisation. The roles are for the whole server part; which sessions each team sees in the dashboard is a separate item.

Every new setting is optional and off by default. Without `AddAISentinelPolicyFolder` there are no roles and the host policy decides alone.

### Approvals decided on the server

The `http` backend of the approval config sends an approval request to the server, where an administrator or a team lead decides it. Every part is optional and off by default: with no `"backend": "http"` and without `AddAISentinelApprovalServer`, approvals behave as before.

On the server, call `AddAISentinelApprovalServer()` and `MapAISentinelApprovalServer()` next to the policy folder and the administrative audit log, which it needs. If the host also maps the dashboard, give it a prefix of its own, such as `MapAISentinel("/ai-sentinel/dashboard")`. At `/ai-sentinel` its page `/ai-sentinel/approvals/{id}` collides with the approval server's routes. A `WebApplication` host that maps both on the app, or both on one route group, fails at startup with a message that names both prefixes. A team can run this part on its own, with no central product, and approve and deny over the HTTP API:

- `POST /ai-sentinel/approvals` opens a request for the signed-in developer, or returns the open one of the same rule.
- `GET /ai-sentinel/approvals` lists the pending requests the caller may decide, and `?mine=true` lists their own on a repository a node owns.
- `GET /ai-sentinel/approvals/{id}` reads one request, for its requester when a node owns the repository, and for those who may decide it. Anyone else gets 404. A request on a repository that no node owns is read by an administrator alone; the hook still learns of an approval when the agent retries, as opening the request again returns its state.
- `POST /ai-sentinel/approvals/{id}/approve` and `/deny` decide it, with an optional `{"note": ...}` or `{"reason": ...}`.

Only an administrator, or a team lead of the node that owns the repository of the request, may decide it, and nobody decides their own request (403). Each approve and deny is written to the administrative audit log with the channel `web`, naming the decider and the request id and never the tool input. A request carries the tool input after AI.Sentinel's redaction, so the approver sees what they approve; an input that cannot be redacted is withheld, not sent. A decided request is deleted 30 days after the decision. Requests are kept in memory, so a restart of the server loses the pending ones, and the hook opens a new request when the agent retries.

On a PC, set `"backend": "http"` in the file named by `SENTINEL_APPROVAL_CONFIG`, with the server and the sign-in settings above, which turn the resident process on. The hook asks the server through the resident process, which holds the token. While the request is pending the call is denied with a receipt that says it waits for approval; the agent retries after the approval. When an approver denies it, the next retry is denied with the denial's reason, and a retry after that opens a new request. While the server cannot be reached, or the developer is not signed in, the call is denied with a message that says so. `sentinel-hook`, `sentinel-copilot-hook` and `sentinel-codex-hook` support this backend, each through the resident process; `sentinel-mcp` refuses it. In [strict repository mode](#which-policy-applies) a call in a repository no node owns sends no approval request, so such a call is denied with a message that says so. Strict mode covers the AI.Sentinel server and the audit forwarders; an embedding or review endpoint you configure yourself, `SENTINEL_EMBEDDING_*` or `SENTINEL_REVIEW_*`, still gets the text it scores.

## Events and the decision log (server part)

`AddAISentinelServerEvents` and `MapAISentinelServerEvents` add endpoints that receive events from developer machines and serve blocked calls and the audit trail. They need `AddAISentinelPolicyFolder`, because the roles per node and the organisation come from the node configuration. Set `ServerEventOptions.PseudonymKey` (the base64 of at least 16 random bytes). It reaches the server through the deployment and is never stored.

- `POST /ai-sentinel/events/ingest` takes `{"organisation": "...", "events": [...], "gap": {"id": "...", "pruned": 3, "cause": "pruned", "node": "..."}}`. An event holds only `event_id`, `at`, `tool_kind`, `outcome`, `policies`, `policy_version`, `decided` (where it was decided), `node`, `cli`, `session` (an identifier of ASCII letters, digits and `- _ . :`; any other value rejects the event), `detector`, `severity`, `redactions` (kind to count) and `reason`. The server keeps those and counts the names of any other field, dropping the value, so a command, a path or tool input is never kept. `reason` is kept only for a node with `detailed_logging`; the plugin has already redacted it. An event id that was stored before is not stored again.
- The sender is the signed-in developer. The organisation is the sender's, from the claim named in `OrganisationClaim` or else the published node configuration; a sender whose claim names an organisation other than the published one, and a batch that names another organisation than the sender's, are refused with 403 and nothing is stored. The developer is replaced on arrival by a code that is stable within one organisation and different across organisations. The key for the codes lives apart from the event store.
- A gap reports events the machine will never send: `gap.pruned` with their count, or `"unknown": true` when the count is not known. `gap.cause` says why: `pruned` by the local cap, `server_change` when they were routed for another server or organisation, or `audit_replaced` for an audit file that was replaced. A gap with neither a count nor `unknown` is ignored. A gap `id` that the same developer sent before is not stored again. Gaps are listed with the audit trail, with `pruned` or `unknown` and the `cause`.
- `GET /ai-sentinel/events/{organisation}/blocked` lists denied calls and `GET /ai-sentinel/events/{organisation}/audit` lists every event and the gaps. Both filter on `node`, `session`, `from` and `to`. They show activity per team and no code per developer by default, see below. A team lead reads the events of their node, an administrator all of them and a developer their own.
- All endpoints use the host's ASP.NET Core authorization policy named in `ServerEventOptions.PolicyName` (default `AISentinelEvents`) with the organisation as the resource, then the role on the node.
- Retention is per organisation: 90 days for events and 13 months for daily counts, set with `DefaultRetention` and `Retention[organisation]`. Older data is deleted on each ingest. The store is in memory for now.
- Visibility per team: without the names setting the answers hold no developer and no code, only the node. A node turns names on in `nodes.json` with `"settings": {"names": {"show": true, "approval_reference": "DPIA-7"}}`; a node configuration with `show` and no approval reference is refused. A team inherits the setting from the organisation unless it sets its own. What is shown is a code, as the server never holds a name. A team with fewer than 3 people who sent events shows only as part of the organisation, so it is read by an administrator, a team lead of the organisation node, or the developer whose own records they are. Each record is stamped `visibility` with `names` or `teams`, as in force when it was stored. Turning names off hides codes at once, also in records stored while it was on; turning them on does not reveal records stored while it was off. A developer always sees their own decisions with their own code.

Every new setting is optional and off by default. The names setting is off unless a node has an approval reference.

## Tool kinds and policy input

The hook CLIs map each tool of the CLI onto one shared tool kind, so one policy rule can cover the same kind of tool in every CLI (ADR-235). This is the input that the policy work of the central server milestone evaluates against. It is read only when [`SENTINEL_HOOK_POLICY_DIR`](#local-rego-policy) is set, an optional setting that is off by default: without it the input is not built and the hooks behave exactly as before.

| Kind | Claude Code tools | Copilot CLI tools |
|---|---|---|
| `shell` | `Bash` | `bash`, `powershell` |
| `read` | `Read`, `NotebookRead` | `view` |
| `search` | `Glob`, `Grep`, `LS` | `glob`, `grep` |
| `write` | `Write` | `create` |
| `edit` | `Edit`, `MultiEdit`, `NotebookEdit` | `edit`, `str_replace_editor`, `apply_patch` |
| `fetch` | `WebFetch`, `WebSearch` | `web_fetch` |
| `mcp` | `mcp__<server>__<tool>` | `mcp__<server>__<tool>` |
| `agent` | `Task`, `Agent` | `task` |
| `other` | every other tool, such as `TodoWrite` | every other tool |

The input has `kind`, `cli` (`claude-code` or `copilot`), the CLI's own `tool` name, `details`, `findings` (`detector`, `severity`), `repository`, `node` and `session`. `repository` and `node` are empty until the issues that resolve them land. The details depend on the kind:

- `shell`: the command line parsed into commands with their arguments, assigned variable names and redirections, joined by `|`, `&&`, `||`, `;` or `&`, with quoting and escapes resolved and nothing expanded. A command line the parser cannot read with certainty, such as one with command substitution, a subshell, a here document, a compound command, the `time` keyword, a named descriptor redirection such as `{fd}>file`, a command name that needs expansion (`$X`, `${X}`, a glob, `~/bin/x`), the legacy `$[1+2]` arithmetic or an unterminated quote, is marked `unparseable` instead of guessed. The outcome for it is at least **ask**, also when the policy allows. PowerShell is always marked `unparseable`, because the parser reads POSIX quoting.
- `mcp`: `server`, `endpoint` and `tool`. The endpoint stays empty, because no hook payload carries it.
- `read`, `search`, `write`, `edit`: each path from the `file_path`, `path` or `notebook_path` argument, made absolute, with `in_repository` telling whether it lies inside the repository root. A path is kept as written, with `in_repository` false, when it starts with `~`, when it is relative and no repository root is known, or when the platform rejects it as a path. Paths are resolved lexically, symbolic links are not followed, and a path starting with `~` is never inside. Paths inside a Copilot `apply_patch` patch text are not read.
- `fetch`: the `url` argument.

The shell parser is checked in CI against a corpus of command lines with their expected parses, `tests/AI.Sentinel.Tests/Corpus/shell-commands.json`, so another parser can be tested against the same file.

## Programmatic use

The underlying library `AI.Sentinel.ClaudeCode` exposes `HookAdapter` and the vendor-agnostic `HookPipelineRunner` as public types. Reference the library package (not the `.Cli` tool package) to write your own host integration in C# — useful when you want to bundle AI.Sentinel inside a different agent framework or custom CLI.

## Next: [GitHub Copilot](./copilot) — same shape, different config file
