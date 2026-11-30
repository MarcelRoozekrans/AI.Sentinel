# Impact Analysis: move the Rego engine to AI.Sentinel.Policy.Rego (#694)

## Summary

| Metric | Value |
|---|---|
| Date | 2026-11-30 |
| Refactor Type | Architectural (move plus a new seam) |
| Targets | 9 types plus 2 package references |
| Directly Affected Files | 31 (src) |
| Transitively Affected Files | 27 (tests, csproj, workflows, docs) |
| Total Affected Files | 58 |
| Breaking Changes | 0 public API: every moved type is `internal` |
| Risks Identified | 6 |
| Risk Level | Medium |

Decision (maintainer, on #694): the engine gets its own project and package, `AI.Sentinel.Policy.Rego`, with `Policy/Rego/` and
`LocalPolicy`, referenced only by the hook CLIs, the resident process and the server's policy-folder part. `AI.Sentinel.AspNetCore`
references `AI.Sentinel.ClaudeCode`, so the split must also take Wasmtime and the OPA interop compiler out of the server.

### What actually needs the native dependencies

Only six files touch Wasmtime or OpaDotNet: `RegoPolicy`, `WasmEngine`, `WasmEvaluator` (plus `HostBuiltins`, only used by it),
`InteropRegoCompiler` and `PolicyCompileCommand` (calls the interop compiler). Everything else in `Policy/Rego/` is plain .NET:
the decision record, the bundle error, the signed file store `PolicyCache` (used by Events and the resident state too), the compiler
contract and the two process-based compilers, the sources reader and the capabilities document.

The engine is also used from inside `AI.Sentinel.ClaudeCode`: the resident (`ResidentService`, `ProfileDecider`, `ProfileRefresher`),
the in-process evaluator and `CachedNodePolicies` call `RegoPolicy.Load`. Since the new package references `AI.Sentinel.ClaudeCode`,
those call sites need a seam, or ClaudeCode keeps Wasmtime.

### Design

- **Seam in ClaudeCode**: `IPolicyEngine { IPolicyModule Load(string folder, string cacheDirectory); }` and
  `IPolicyModule : IDisposable { Version; Bundles; RegoDecision Evaluate(string inputJson); }`. Every parameter
  `IReadOnlyList<IRegoCompiler>? compilers` in the resident, repository and hook code becomes a required `IPolicyEngine engine`.
  There is no null default: today `null` silently means "the opa binary"; with the seam a missing engine is a compile error, so no
  path can run without one (fail closed by construction).
- **New project `src/AI.Sentinel.Policy.Rego`** (namespace `AI.Sentinel.Policy.Rego`, references ClaudeCode, carries Wasmtime and
  OpaDotNet.Compilation.Interop): `RegoPolicy : IPolicyModule`, `RegoPolicyEngine : IPolicyEngine` (holds the compilers;
  `ForHook()` = child-process interop compiler then opa, `Default()` = opa only), `WasmEngine`, `WasmEvaluator`, `HostBuiltins`,
  `InteropRegoCompiler`, `PolicyCompileCommand`, `ChildProcessRegoCompiler` (the child-process protocol is hook-only), `LocalPolicy`.
- **Stays in ClaudeCode** (namespace unchanged): `RegoDecision`, `PolicyBundleException`, `PolicyCache`, `IRegoCompiler` (now holds
  the compile timeout `DefaultTimeout`, which was on `ChildProcessRegoCompiler`), `OpaBinaryCompiler`, `PolicySources`, `PolicyFile`, `RegoCompileException`, `SourceFolder`, `TempFolder`, `OutsideBuiltins` + `capabilities.json`,
  `HostRules`.
- **Server**: `AI.Sentinel.AspNetCore` compiles uploaded modules with the opa binary only (`OpaBinaryCompiler`); it never evaluates. It
  keeps referencing ClaudeCode and does not reference the new package, so it loses Wasmtime and OpaDotNet. That satisfies "only from
  ... the server's policy-folder part": the server needs none of the moved types.
- `LocalPolicy.ChecksSource` (used by `HookPipelineRunner`, `FailModeGate`, `ResidentSession`) moves to `OutcomeDecision.ChecksSource`,
  next to `InProcess` / `Resident` / `Server`, because ClaudeCode cannot see a type in the new assembly.

## Dependency Graph

```dot
digraph g {
  node [shape=box style=filled];
  rego [label="AI.Sentinel.Policy.Rego\n(new: RegoPolicy, Wasm*, Interop, LocalPolicy)" fillcolor=red penwidth=3];
  cc [label="AI.Sentinel.ClaudeCode\n(IPolicyEngine seam)" fillcolor=red];
  hook [label="ClaudeCode.Cli" fillcolor=red];
  cop [label="Copilot.Cli" fillcolor=red];
  cdx [label="Codex.Cli" fillcolor=red];
  asp [label="AspNetCore" fillcolor=orange];
  mcp [label="Mcp / Mcp.Cli / Copilot lib" fillcolor=gray];
  tests [label="AI.Sentinel.Tests" fillcolor=yellow];
  rego -> cc; hook -> rego; cop -> rego; cdx -> rego; asp -> cc; mcp -> cc; tests -> rego;
}
```

## Affected Files

| # | File | Classification | Change Required | Caused By | Complexity |
|---|---|---|---|---|---|
| 1 | src/AI.Sentinel.ClaudeCode/AI.Sentinel.ClaudeCode.csproj | Breaking | drop Wasmtime + OpaDotNet refs; keep capabilities.json resource | move | Trivial |
| 2 | src/AI.Sentinel.ClaudeCode/AssemblyAttributes.cs | Breaking | IVT for AI.Sentinel.Policy.Rego | move | Trivial |
| 3 | Policy/Rego/RegoPolicy.cs, WasmEngine.cs, WasmEvaluator.cs, HostBuiltins.cs, InteropRegoCompiler.cs, PolicyCompileCommand.cs | Breaking | git mv to new project, namespace AI.Sentinel.Policy.Rego; RegoPolicy implements IPolicyModule | move | Moderate |
| 4 | Policy/LocalPolicy.cs | Breaking | git mv; takes IPolicyEngine; ChecksSource → OutcomeDecision | move | Moderate |
| 5 | Policy/Rego/ChildProcessRegoCompiler.cs | Breaking | git mv with PolicyCompileCommand; DefaultTimeout to IRegoCompiler | move | Trivial |
| 6 | new Policy/IPolicyEngine.cs, IPolicyModule.cs (ClaudeCode) | Breaking | new seam | seam | Trivial |
| 7 | Resident/ResidentService.cs, ResidentHost.cs, ResidentCommand.cs, ProfileDecider.cs, ProfileRefresher.cs, InProcessPolicyEvaluator.cs | Breaking | RegoPolicy → IPolicyModule, compilers → IPolicyEngine | seam | Moderate |
| 8 | Policy/Repository/CachedNodePolicies.cs, HookProfiles.cs | Breaking | compilers → IPolicyEngine | seam | Trivial |
| 9 | HookPipelineRunner.cs, Policy/FailModeGate.cs, Resident/ResidentSession.cs | Breaking | LocalPolicy.ChecksSource → OutcomeDecision.ChecksSource | move | Trivial |
| 10 | src/AI.Sentinel.{ClaudeCode,Copilot,Codex}.Cli/Program.cs + csproj | Breaking | reference new project; pass RegoPolicyEngine.ForHook(); usings | move | Trivial |
| 11 | src/AI.Sentinel.AspNetCore/PolicyFolder/* | Update Required | none in code (uses kept types); verify no reference to moved types | goal | Trivial |
| 12 | new src/AI.Sentinel.Policy.Rego/AI.Sentinel.Policy.Rego.csproj + AssemblyAttributes.cs | Breaking | new package, IVT to tests and the 3 CLIs | move | Trivial |
| 13 | AI.Sentinel.slnx | Breaking | add project | move | Trivial |
| 14 | .github/workflows/release-please.yml | Update Required | pack the new package | move | Trivial |
| 15 | tests/AI.Sentinel.Tests/AI.Sentinel.Tests.csproj | Test Impact | reference new project | move | Trivial |
| 16 | ~24 test files under tests/AI.Sentinel.Tests/{ClaudeCode,AspNetCore,Codex,Samples,ServerApprovals} | Test Impact | compilers lists → `new RegoPolicyEngine(compilers)`, usings | seam | Trivial |
| 17 | new tests/AI.Sentinel.Tests/Packaging/PolicyEnginePackageTests.cs | Test Impact | red first: assembly references | goal | Trivial |
| 18 | README.md, docs pages naming packages / SENTINEL_HOOK_POLICY_DIR | Cosmetic | name the new package | move | Trivial |

## Risk Register

| # | Risk | Affected Files | Severity | Mitigation |
|---|---|---|---|---|
| 1 | Silent fallback: `compilers: null` today means "opa binary" (e.g. `LoadRepositoryOnly` → `HookProfiles.Open(..., compilers: null)`) | LocalPolicy, HookProfiles | High | Engine parameter is required; every call site passes the hook engine; review each former `null` site |
| 2 | Embedded resource name `AI.Sentinel.ClaudeCode.Policy.Rego.capabilities.json` read by OutsideBuiltins | OutsideBuiltins, csproj | Medium | OutsideBuiltins and the resource stay in ClaudeCode; cache key unchanged |
| 3 | Native AOT of the hook CLIs: the new assembly must be trimmable, Wasmtime native libs still copied per RID | new csproj, eng/NativeTool.props | High | inherit Directory.Build.props (IsAotCompatible); AOT publish job in CI; keep the "untyped Wasmtime API only" comment |
| 4 | External consumers of the AI.Sentinel.ClaudeCode package lose Wasmtime transitively | package | Low | all moved types are internal; no public API change, so not a major |
| 5 | release-please pack list misses the new package → no NuGet publish; trusted publishing needs the package id | release-please.yml | Medium | add to the pack list; note for Marcel: nuget.org trusted-publishing policy covers new ids of the owner (verify on first release) |
| 6 | Type name `AI.Sentinel.Policy.Rego` namespace vs the kept `AI.Sentinel.ClaudeCode.Policy.Rego` namespace both exist | all | Low | moved types live only in the new namespace; tests use both usings |

## Execution Order

### Group 1: red tests
- `tests/AI.Sentinel.Tests/Packaging/PolicyEnginePackageTests.cs`: ClaudeCode, AspNetCore, Mcp and Copilot assemblies reference
  neither Wasmtime, OpaDotNet nor AI.Sentinel.Policy.Rego; the three hook CLI assemblies reference AI.Sentinel.Policy.Rego.
- **Checkpoint:** build, see them fail, commit.

### Group 2: seam inside ClaudeCode (ATOMIC)
- add `IPolicyEngine` / `IPolicyModule`; `RegoPolicy : IPolicyModule`; `RegoPolicyEngine`; replace every compilers parameter; move
  `ChecksSource` to `OutcomeDecision.ChecksSource`; update CLIs and tests.
- **Checkpoint:** build, run ClaudeCode, Copilot, Codex and AspNetCore filters one at a time, commit.

### Group 3: the move (ATOMIC)
- new project; `git mv` the six engine files, `RegoPolicyEngine`, `LocalPolicy`; package refs move; IVT; slnx; CLI and test csproj refs.
- **Checkpoint:** build all, architecture tests green, the four filters again, commit.

### Group 4: packaging and docs
- release-please pack list, README/docs.
- **Checkpoint:** `dotnet format whitespace . --folder --verify-no-changes`, commit, push, PR.
