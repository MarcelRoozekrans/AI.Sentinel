using System.Text.Json;
using AI.Sentinel.Policy.Rego;
using Microsoft.Extensions.AI;
using Microsoft.Extensions.DependencyInjection;
using AI.Sentinel;
using AI.Sentinel.Detection;
using AI.Sentinel.Detectors.Compliance;
using AI.Sentinel.Embeddings;
using AI.Sentinel.Review;
using AI.Sentinel.Approvals;
using AI.Sentinel.Approvals.Configuration;
using AI.Sentinel.Approvals.EntraPim;
using AI.Sentinel.Approvals.Sqlite;
using AI.Sentinel.Audit;
using AI.Sentinel.Sqlite.Local;
using AI.Sentinel.ClaudeCode;
using AI.Sentinel.ClaudeCode.Events;
using AI.Sentinel.ClaudeCode.Policy;
using AI.Sentinel.ClaudeCode.Policy.Rego;
using AI.Sentinel.ClaudeCode.Policy.Repository;
using AI.Sentinel.ClaudeCode.Resident;
using AI.Sentinel.ClaudeCode.ServerApprovals;
using AI.Sentinel.ClaudeCode.SignIn;

namespace AI.Sentinel.Codex.Cli;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        // The hook starts itself with this to compile a policy, so the Go compiler never loads into a hook process.
        if (PolicyCompileCommand.Matches(args))
        {
            return PolicyCompileCommand.Run(args, Console.Error);
        }

        // Signs the developer in once, with an OIDC device code (#659). Off unless the server and the OIDC client are set.
        if (SignInCommand.Matches(args))
        {
            return await SignInCommand.RunAsync(ResidentSettings.ProcessEnvironment(), Console.Out, Console.Error).ConfigureAwait(false);
        }

        // The hook starts itself with this to keep the compiled policy warm between calls (SENTINEL_HOOK_RESIDENT=on).
        if (ResidentCommand.Matches(args))
        {
            return await ResidentCommand.RunAsync(RegoPolicyEngine.ForHook(), Console.Error).ConfigureAwait(false);
        }

        return await RunAsync(args, Console.In, Console.Out, Console.Error, embeddingGenerator: null, reviewer: null, RegoPolicyEngine.ForHook()).ConfigureAwait(false);
    }

    public static Task<int> RunAsync(
        string[] args, TextReader stdin, TextWriter stdout, TextWriter stderr,
        IEmbeddingGenerator<string, Embedding<float>>? embeddingGenerator = null,
        IDetectionReviewer? reviewer = null)
        => RunAsync(args, stdin, stdout, stderr, embeddingGenerator, reviewer, RegoPolicyEngine.Default());

    /// <param name="policyEngine">The engine that loads a policy module. <see cref="Main"/> passes <see cref="RegoPolicyEngine.ForHook"/>,
    /// the public overload <see cref="RegoPolicyEngine.Default"/>.</param>
    internal static async Task<int> RunAsync(
        string[] args, TextReader stdin, TextWriter stdout, TextWriter stderr,
        IEmbeddingGenerator<string, Embedding<float>>? embeddingGenerator,
        IDetectionReviewer? reviewer,
        IPolicyEngine policyEngine,
        Func<ResidentLaunch, bool>? residentStart = null,
        FailModeContext? failMode = null)
    {
        if (SessionStartCommand.Matches(args))
        {
            return await SessionStartCommand.RunAsync(BuildHookEnvVars(), Directory.GetCurrentDirectory(), stdout, stderr, "sentinel-codex-hook").ConfigureAwait(false);
        }

        if (args.Length < 1 || !TryParseEvent(args[0], out var evt))
        {
            await stderr.WriteAsync("Usage: sentinel-codex-hook <user-prompt-submit|pre-tool-use|post-tool-use|session-start>\n").ConfigureAwait(false);
            return 1;
        }

        try
        {
            return await RunCoreAsync(args, evt, stdin, stdout, stderr, embeddingGenerator, reviewer, policyEngine, residentStart, failMode).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            // Fails closed on PreToolUse: a tool call the hook could not evaluate is blocked with exit 2 and the
            // error as the reason. On the other events exit 1 reports the error, and Codex goes on without
            // treating it as a block. RunCoreAsync blocks, and audits, a failure once the audit session is open;
            // this catches what fails before that.
            if (evt == HookEvent.PreToolUse)
            {
                return await WriteReasonAndReturn(stderr, HookInternalError.Reason(ex), exitCode: 2).ConfigureAwait(false);
            }

            await stderr.WriteAsync($"Internal error: {ex.GetType().Name}: {ex.Message}\n").ConfigureAwait(false);
            return 1;
        }
    }

    private static async Task<int> RunCoreAsync(
        string[] args, HookEvent evt, TextReader stdin, TextWriter stdout, TextWriter stderr,
        IEmbeddingGenerator<string, Embedding<float>>? embeddingGenerator,
        IDetectionReviewer? reviewer,
        IPolicyEngine policyEngine,
        Func<ResidentLaunch, bool>? residentStart,
        FailModeContext? failMode)
    {
        var hookEnv = BuildHookEnvVars();
        var config = ReadConfig(hookEnv);

        // Opened before anything below can fail, so a PreToolUse blocked for an internal error is recorded too.
        var audit = OpenAudit(hookEnv, out var auditProblems, out var callScope);
        await using var _audit = audit.ConfigureAwait(false);

        // Sentinel cannot evaluate a call it cannot read, so unreadable input blocks a PreToolUse too.
        var (input, inputError) = await ReadInputAsync(stdin).ConfigureAwait(false);
        if (input is null)
        {
            if (evt == HookEvent.PreToolUse)
            {
                return await BlockOnInternalErrorAsync(
                    args, toolName: null, sessionId: string.Empty, HookInternalError.StdinReason(inputError!), audit, auditProblems, config.Verbose, stderr).ConfigureAwait(false);
            }

            await stderr.WriteAsync(StdinError(inputError!)).ConfigureAwait(false);
            return 1;
        }

        RouteEvents(audit, hookEnv, callScope, input.ToolName);

        // A config that fails to load must not quietly drop every approval rule, so on PreToolUse it blocks.
        var (approvalConfig, configPath, configError) = TryLoadApprovalConfig();
        if (configError is not null)
        {
            if (evt == HookEvent.PreToolUse)
            {
                return await BlockOnInternalErrorAsync(
                    args, input.ToolName, input.SessionId, HookInternalError.ApprovalConfigReason(configPath!, configError),
                    audit, auditProblems, config.Verbose, stderr).ConfigureAwait(false);
            }

            await stderr.WriteAsync($"Failed to load approval config from '{configPath}': {configError.Message}\n").ConfigureAwait(false);
            return 1;
        }

        // A local Rego policy (SENTINEL_HOOK_POLICY_DIR) judges a PreToolUse and sets severity outcomes on every event (#735).
        var (policy, resident, callFailMode, blocked) = await OpenPolicyAsync(args, evt, input, hookEnv, policyEngine, residentStart, failMode, config, audit, auditProblems, stderr).ConfigureAwait(false);
        if (blocked is { } blockedExit) return blockedExit;
        using var policyScope = policy;
        HookOutput output;
        string? semanticWarning;
        var approvalWarnings = new List<string>();
        try
        {
            (output, semanticWarning) = await EvaluateAsync(
                evt, input, WithFindingSink(config, policy), hookEnv, approvalConfig, audit, approvalWarnings, stderr, embeddingGenerator, reviewer, resident, callScope).ConfigureAwait(false);
            output = DecideWithPolicy(evt, policy, resident, callFailMode, output, input);
        }
        catch (Exception ex) when (evt == HookEvent.PreToolUse)
        {
            return await BlockOnInternalErrorAsync(
                args, input.ToolName, input.SessionId, HookInternalError.Reason(ex), audit, auditProblems, config.Verbose, stderr).ConfigureAwait(false);
        }

        output = CodexWireOutput.Resolve(output);
        return await WriteDecisionAsync(args, evt, input, output, semanticWarning, config, audit, auditProblems, approvalWarnings, stdout, stderr).ConfigureAwait(false);
    }

    /// <summary>Writes the decision: the verbose line, audit problems, the semantic warning, the reason and the
    /// wire output. The decision is final here, because the provider is already disposed and nothing below can
    /// turn it into an internal-error block, so the wire output on stdout always matches the exit code.</summary>
    private static async Task<int> WriteDecisionAsync(
        string[] args, HookEvent evt, HookInput input, HookOutput output, string? semanticWarning, HookConfig config,
        LocalAuditSession audit, List<string> auditProblems, List<string> approvalWarnings, TextWriter stdout, TextWriter stderr)
    {
        if (config.Verbose)
        {
            await EmitVerboseAsync(stderr, "sentinel-codex-hook", args[0], input.SessionId, output).ConfigureAwait(false);
        }

        // Only a Block that exits 2, on UserPromptSubmit or PreToolUse, puts its reason on stderr, which is fed
        // back to the model, so audit and semantic diagnostics stay off it then. A Warn goes to stdout's
        // systemMessage and a PostToolUse Block to stdout's decision, so they leave stderr free, as Allow does.
        // An audit failure never changes the decision.
        var reasonOnStderr = BlocksWithExitTwo(evt, output);
        // A decision that carries an outcome is recorded with its reason, sources, policy version and place. A severity
        // action alone writes no such entry, which keeps today's audit.
        await OutcomeAudit.RecordAsync(audit.Store, audit.Forwarders, output, input.SessionId, CancellationToken.None).ConfigureAwait(false);
        var reported = await FlushAndReportAuditAsync(audit, auditProblems, config.Verbose || !reasonOnStderr, stderr).ConfigureAwait(false);
        // Webhook warnings follow the audit problems: kept off the stderr that carries a block reason, unless verbose.
        if (config.Verbose || !reasonOnStderr)
        {
            foreach (var warning in approvalWarnings)
            {
                await stderr.WriteLineAsync(warning).ConfigureAwait(false);
            }
        }

        if (semanticWarning is not null)
        {
            await stderr.WriteLineAsync(semanticWarning).ConfigureAwait(false);
        }

        var exit = await ExitCodeAsync(stderr, evt, output).ConfigureAwait(false);
        await WriteWireOutputAsync(stdout, evt, output).ConfigureAwait(false);
        await CloseAuditAsync(audit, reported, config.Verbose, stderr).ConfigureAwait(false);
        return exit;
    }

    /// <summary>Scans the input and takes the decision. The provider and the embedding generator are disposed
    /// before this returns, so a failure while disposing them is still an internal error, before any output is
    /// written. Returns the startup warning on Allow of a prompt: that semantic detection is inert, or that its
    /// detections are capped because nothing reviews them.</summary>
    private static async Task<(HookOutput Output, string? SemanticWarning)> EvaluateAsync(
        HookEvent evt, HookInput input, HookConfig config, Dictionary<string, string?> hookEnv, ApprovalConfig? approvalConfig,
        LocalAuditSession audit, List<string> approvalWarnings, TextWriter stderr, IEmbeddingGenerator<string, Embedding<float>>? embeddingGenerator,
        IDetectionReviewer? reviewer, ResidentSession? resident, CallScope callScope)
    {
        // A caller-supplied generator wins; otherwise read SENTINEL_EMBEDDING_* so the hook can do
        // semantic detection at all. A misconfigured setting is reported rather than leaving SEC-01
        // and SEC-05 quietly inert, which is the failure this whole feature removes.
        var environment = ReadEnvironment();
        string? embeddingError = null;
        using var embeddings = embeddingGenerator is null
            ? SentinelEmbeddingSetup.TryCreateFromEnvironment(environment, out embeddingError)
            : null;
        if (embeddingError is not null)
        {
            await stderr.WriteLineAsync(embeddingError).ConfigureAwait(false);
        }

        // Without a reviewer a semantic hit is capped at Medium, so the hook can only warn on it. A misconfigured
        // setting is reported by name for the same reason as the embedding one.
        string? reviewError = null;
        using var review = reviewer is null
            ? SentinelReviewSetup.TryCreateFromEnvironment(environment, out reviewError)
            : null;
        if (reviewError is not null)
        {
            await stderr.WriteLineAsync(reviewError).ConfigureAwait(false);
        }

        var provider = BuildProvider(embeddingGenerator ?? embeddings?.Generator, approvalConfig, embeddings?.ExampleCache, message => stderr.WriteLine(message), approvalWarnings.Add, audit,
            reviewer: reviewer ?? review?.Reviewer, reviewLimits: ReviewLimitsFor(review),
            enableComplianceDetectors: config.EnableComplianceDetectors, detectors: DetectorPresets.Parse(hookEnv.GetValueOrDefault("SENTINEL_HOOK_DETECTORS")),
            maxScanBytes: HookConfig.ParseMaxScanBytes(hookEnv, "SENTINEL_HOOK_MAX_SCAN_BYTES"),
            approvalChannel: resident is null ? null : new ResidentApprovalChannel(resident.Client),
            keepApprovalsOnPc: !callScope.Forwards, approvalRepository: callScope.Scope?.Repository);
        await using var _ = provider.ConfigureAwait(false);
        // Semantic approvals only act on a tool call, so only PreToolUse says they are inert. It goes with the
        // approval warnings: kept off the stderr that carries a block reason, unless verbose.
        if (evt == HookEvent.PreToolUse && provider.DescribeInertSemanticApprovals() is { } inertApprovals)
        {
            approvalWarnings.Add($"[sentinel-codex-hook] {inertApprovals}");
        }

        var adapter = new HookAdapter(provider, config);
        var output = await adapter.HandleAsync(evt, input, default).ConfigureAwait(false);
        var semanticWarning = output.Decision == HookDecision.Allow && evt == HookEvent.UserPromptSubmit && !config.SuppressSemanticWarning
            ? CombineWarnings(provider.DescribeInertSemanticDetection(), provider.DescribeUnreviewedSemanticDetection())
            : null;
        return (output, semanticWarning);
    }

    /// <summary>Blocks a PreToolUse the hook could not evaluate: exit 2 with <paramref name="reason"/> on stderr, and
    /// an <c>AUTHZ-DENY</c> entry with the <c>internal_error</c> code, written best effort. With verbose on it writes
    /// the usual diagnostic line; audit problems are reported only then, as for any Block that exits 2.</summary>
    private static async Task<int> BlockOnInternalErrorAsync(
        string[] args, string? toolName, string sessionId, string reason,
        LocalAuditSession audit, List<string> auditProblems, bool verbose, TextWriter stderr)
    {
        if (await HookInternalError.TryAuditAsync(audit.Store, audit.Forwarders, toolName, sessionId, reason).ConfigureAwait(false) is { } problem)
        {
            auditProblems.Add(problem);
        }

        if (verbose)
        {
            // No reason passed: the diagnostic parses a detector and severity from it, and this block has neither.
            await EmitVerboseAsync(stderr, "sentinel-codex-hook", args[0], sessionId, new HookOutput { Decision = HookDecision.Block }).ConfigureAwait(false);
        }

        var reported = await FlushAndReportAuditAsync(audit, auditProblems, verbose, stderr).ConfigureAwait(false);
        var exit = await WriteReasonAndReturn(stderr, reason, exitCode: 2).ConfigureAwait(false);
        await CloseAuditAsync(audit, reported, verbose, stderr).ConfigureAwait(false);
        return exit;
    }

    /// <summary>With a server configured and a repository that may send events, every entry of this call is routed to the server by the
    /// resident process (#661). Strict repository mode, or no server, routes nothing.</summary>
    private static void RouteEvents(LocalAuditSession audit, Dictionary<string, string?> hookEnv, CallScope callScope, string? toolName)
    {
        if (callScope.Route(hookEnv, PolicyClis.Codex, toolName) is { } route)
        {
            audit.RouteEvents(route.ToolKind, route.Node);
        }
    }

    /// <summary>Every hook process records to the shared local audit file unless
    /// <c>SENTINEL_HOOK_AUDIT_SQLITE=off</c>. Opening never throws for an unusable path; settings
    /// problems are returned in <paramref name="problems"/> and session problems are on the result. In strict repository mode, or when
    /// the hook cannot tell, no forwarder is opened, so every entry of the call stays on the PC, the error paths' included (#711). The
    /// <paramref name="callScope"/> it decides that by is the one the call's events are routed with, so both read one node map.</summary>
    private static LocalAuditSession OpenAudit(Dictionary<string, string?> hookEnv, out List<string> problems, out CallScope callScope)
    {
        problems = [];
        var settings = LocalAudit.ReadSettings(hookEnv, "SENTINEL_HOOK_", LocalAudit.DefaultDatabasePath(), problems);
        callScope = CallScope.Read(hookEnv, Directory.GetCurrentDirectory());
        if (callScope.Problem is { } scopeProblem)
        {
            problems.Add(scopeProblem);
        }

        return LocalAudit.Open(settings, AuditSources.Codex, forward: callScope.Forwards);
    }

    /// <summary>Entries are forwarded on background tasks; wait (bounded) so an NDJSON line is on disk
    /// before the process exits, then report the problems when <paramref name="report"/> allows.</summary>
    private static async Task<int> FlushAndReportAuditAsync(
        LocalAuditSession audit, List<string> settingsProblems, bool report, TextWriter stderr)
    {
        await audit.FlushAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        if (!report) return int.MaxValue;
        var seen = audit.Problems.Count;
        settingsProblems.AddRange(audit.Problems);
        foreach (var problem in settingsProblems)
        {
            await stderr.WriteLineAsync($"[sentinel-codex-hook] audit: {problem}").ConfigureAwait(false);
        }

        return seen;
    }

    /// <summary>Disposes the audit session. With verbose on, reports problems raised while closing it
    /// that <see cref="FlushAndReportAuditAsync"/> has not already printed.</summary>
    private static async Task CloseAuditAsync(LocalAuditSession audit, int alreadyReported, bool verbose, TextWriter stderr)
    {
        await audit.DisposeAsync().ConfigureAwait(false);
        if (!verbose) return;
        var closing = audit.Problems;
        for (var i = alreadyReported; i < closing.Count; i++)
        {
            await stderr.WriteLineAsync($"[sentinel-codex-hook] audit: {closing[i]}").ConfigureAwait(false);
        }
    }

    /// <summary>Writes the documented Codex hook output to stdout; a Block that exits 2 writes none.</summary>
    private static async Task WriteWireOutputAsync(TextWriter stdout, HookEvent evt, HookOutput output)
    {
        if (CodexWireOutput.From(evt, output) is { } wire)
        {
            await stdout.WriteAsync(
                JsonSerializer.Serialize(wire, CodexWireJsonContext.Default.CodexWireOutput)).ConfigureAwait(false);
        }
    }

    /// <summary>Exit 2 with the reason on stderr for a Block on UserPromptSubmit or PreToolUse, which stops the prompt
    /// or the tool call. Exit 0 otherwise: a PostToolUse Block and a Warn are carried by stdout, and the tool of a
    /// PostToolUse has already run.</summary>
    private static async Task<int> ExitCodeAsync(TextWriter stderr, HookEvent evt, HookOutput output) =>
        BlocksWithExitTwo(evt, output)
            ? await WriteReasonAndReturn(stderr, output.Reason, exitCode: 2).ConfigureAwait(false)
            : 0;

    private static bool BlocksWithExitTwo(HookEvent evt, HookOutput output) =>
        output.Decision == HookDecision.Block && evt != HookEvent.PostToolUse;

    /// <summary>Reads and parses the hook input. A failure is returned rather than written, because its message
    /// depends on the event: on PreToolUse it is the reason for an internal-error block.</summary>
    private static async Task<(HookInput? Input, Exception? Error)> ReadInputAsync(TextReader stdin)
    {
        try
        {
            var json = await stdin.ReadToEndAsync().ConfigureAwait(false);
            var input = JsonSerializer.Deserialize(json, HookJsonContext.Default.HookInput)
                ?? throw new InvalidDataException("Empty input.");
            return (input, null);
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException)
        {
            return (null, ex);
        }
    }

    /// <summary>The stdin error on an event that does not block on it.</summary>
    private static string StdinError(Exception error) =>
        error is JsonException ? $"Error: malformed stdin JSON: {error.Message}\n" : $"Error: {error.Message}\n";

    /// <summary>Embedding and review settings do not carry the SENTINEL_HOOK_ prefix that BuildHookEnvVars
    /// filters on, so they are read separately.</summary>
    private static Dictionary<string, string?> ReadEnvironment()
    {
        var env = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            if (entry.Key is string key && (key.StartsWith("SENTINEL_EMBEDDING_", StringComparison.Ordinal)
                || key.StartsWith("SENTINEL_REVIEW_", StringComparison.Ordinal)))
            {
                env[key] = entry.Value as string;
            }
        }

        return env;
    }

    /// <summary>The limits from the review setting, with <see cref="ReviewLimits.Default"/> for what it leaves unset.</summary>
    internal static ReviewLimits ReviewLimitsFor(SentinelReviewSetup? review) =>
        new(review?.MaxReviewsPerScan ?? ReviewLimits.Default.MaxPerScan, review?.ReviewTimeout ?? ReviewLimits.Default.Timeout);

    /// <summary>Joins the warnings that apply, one per line, or returns <see langword="null"/> when none does.</summary>
    private static string? CombineWarnings(params string?[] warnings)
    {
        var present = warnings.Where(w => w is not null).ToArray();
        return present.Length == 0 ? null : string.Join('\n', present);
    }

    /// <summary>The hook settings. Codex cannot replace a tool result or a prompt, so redaction is off whatever
    /// <c>SENTINEL_HOOK_REDACT</c> says: a finding falls back to its severity action, and a secret in a tool result blocks.</summary>
    private static HookConfig ReadConfig(Dictionary<string, string?> hookEnv) =>
        HookConfig.FromEnvironment(hookEnv) with { RedactToolResults = false };

    private static Dictionary<string, string?> BuildHookEnvVars() =>
        Environment.GetEnvironmentVariables()
            .Cast<System.Collections.DictionaryEntry>()
            .Where(e => e.Key is string key && key.StartsWith("SENTINEL_HOOK_", StringComparison.Ordinal))
            .ToDictionary(e => (string)e.Key, e => e.Value as string, StringComparer.Ordinal);

    /// <summary><paramref name="config"/> with the policy collecting the findings of the scan and the severity outcomes it sets;
    /// as it is when no policy is loaded.</summary>
    private static HookConfig WithFindingSink(HookConfig config, LocalPolicy? policy) =>
        policy is null ? config : config with { FindingSink = policy.FindingSink, SeverityOutcomes = policy.Severities() };

    /// <summary>Loads the policy, see <see cref="TryLoadPolicy"/>. One that cannot be loaded blocks the call as an internal
    /// error, and its exit code is returned; running without it would skip every rule it holds. The fail mode of the call comes back with
    /// it: <paramref name="failMode"/> when one is handed in, else the one of the server's profiles (#729).</summary>
    private static async Task<(LocalPolicy? Policy, ResidentSession? Resident, FailModeContext? FailMode, int? Exit)> OpenPolicyAsync(
        string[] args, HookEvent evt, HookInput input, IReadOnlyDictionary<string, string?> hookEnv, IPolicyEngine engine, Func<ResidentLaunch, bool>? residentStart, FailModeContext? failMode, HookConfig config,
        LocalAuditSession audit, List<string> auditProblems, TextWriter stderr)
    {
        // With SENTINEL_HOOK_RESIDENT=on a hook that finds no resident process starts one, detached, and goes on in-process.
        var resident = evt == HookEvent.PreToolUse ? ResidentSession.Open(hookEnv, residentStart) : null;
        var (policy, callFailMode, folder, error) = TryLoadPolicy(evt, hookEnv, engine, resident, failMode);
        if (error is null)
        {
            return (policy, resident, callFailMode, null);
        }

        if (evt != HookEvent.PreToolUse)
        {
            // As a broken approval config: the error is reported with exit 1, which the CLI does not treat as a block.
            await stderr.WriteAsync($"Failed to load the policy '{folder}': {error.Message}\n").ConfigureAwait(false);
            return (null, resident, callFailMode, 1);
        }

        var exit = await BlockOnInternalErrorAsync(
            args, input.ToolName, input.SessionId, HookInternalError.PolicyReason(folder!, error),
            audit, auditProblems, config.Verbose, stderr).ConfigureAwait(false);
        return (null, resident, callFailMode, exit);
    }

    /// <summary>Loads the policy folder when <c>SENTINEL_HOOK_POLICY_DIR</c> is set, and the server's profiles when a server is
    /// configured; all null otherwise. A failure of any kind, an unreadable folder, a policy that does not compile or use a refused builtin, or a
    /// platform without the Wasmtime library, is returned rather than thrown, so the caller blocks.</summary>
    private static (LocalPolicy? Policy, FailModeContext? FailMode, string? Folder, Exception? Error) TryLoadPolicy(
        HookEvent evt, IReadOnlyDictionary<string, string?> env, IPolicyEngine engine, ResidentSession? resident, FailModeContext? failMode)
    {
        // Loaded on every event, so the severity_actions of the policy apply wherever the SENTINEL_HOOK_ON_* variables do (#735); only
        // a tool call is decided by its rules. Without a policy folder a cached node map still gives the repository its policy (#656); with neither, nothing is loaded.
        var folder = LocalPolicy.FolderFrom(env);
        try
        {
            // The server's profiles judge the call next to the folder, and give the fail mode (#729). Without a server nothing changes.
            var profiles = HookProfiles.Open(env, Directory.GetCurrentDirectory(), resident, engine);
            failMode ??= profiles.FailMode;
            var policy = folder is null
                ? LocalPolicy.LoadRepositoryOnly(env, engine, profiles: profiles)
                : LocalPolicy.Load(folder, env, engine, resident: resident, failMode: failMode, profiles: profiles);
            return (policy, failMode, folder ?? LocalPolicy.RepositoryOnlyName, OtherEventFailure(evt == HookEvent.PreToolUse, policy));
        }
#pragma warning disable CA1031 // Every load failure is reported; on PreToolUse it blocks the call.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            return (null, failMode, folder ?? LocalPolicy.RepositoryOnlyName, ex);
        }
    }

    /// <summary>On an event other than a tool call, a severity rule that failed while it was read, as an error the caller reports with
    /// exit 1; on a tool call <c>LocalPolicy.Decide</c> denies by the name of the bundle instead (#735).</summary>
    private static Exception? OtherEventFailure(bool toolCall, LocalPolicy? policy)
    {
        if (toolCall || policy is null)
        {
            return null;
        }

        string? problem;
        try
        {
            problem = policy.SeverityFailure();
        }
        catch
        {
            // The caller reports it as a policy that cannot be loaded; the policy is not used, so it goes now.
            policy.Dispose();
            throw;
        }

        if (problem is null)
        {
            return null;
        }

        policy.Dispose();
        return new InvalidOperationException(problem);
    }

    /// <summary>The decision of <paramref name="policy"/> combined with <paramref name="output"/>, the strictest winning, and then the
    /// pause state of the resident process (#658) applied; <paramref name="output"/> as it is when neither is on, and on any event but a
    /// tool call.</summary>
    private static HookOutput DecideWithPolicy(
        HookEvent evt, LocalPolicy? policy, ResidentSession? resident, FailModeContext? failMode, HookOutput output, HookInput input)
    {
        // The policy is loaded on every event for its severity outcomes (#735), and decides only a tool call.
        if (evt != HookEvent.PreToolUse)
        {
            return output;
        }

        var decided = policy is null
            ? output
            : policy.Decide(
                output, PolicyClis.Codex,
                string.IsNullOrWhiteSpace(input.ToolName) ? throw new InvalidOperationException("PreToolUse input has no tool name") : input.ToolName,
                input.ToolInput ?? default, input.SessionId);
        // A server is configured but no usable profile is cached: the fail mode decides what the policy could not (#673).
        decided = FailModeGate.ApplyMissingProfile(
            failMode, decided, PolicyClis.Codex, input.ToolName ?? string.Empty, input.ToolInput ?? default, input.SessionId, Directory.GetCurrentDirectory());
        return resident is null ? decided : resident.ApplyPause(decided, input.SessionId, DateTimeOffset.UtcNow);
    }

    /// <summary>Loads <c>SENTINEL_APPROVAL_CONFIG</c> when it is set. A failure of any kind is returned rather than
    /// thrown, with the path, so the caller decides whether it blocks.</summary>
    private static (ApprovalConfig? Config, string? Path, Exception? Error) TryLoadApprovalConfig()
    {
        var path = Environment.GetEnvironmentVariable("SENTINEL_APPROVAL_CONFIG");
        if (string.IsNullOrWhiteSpace(path)) return (null, null, null);
        try
        {
            return (ApprovalConfigLoader.Load(path), path, null);
        }
#pragma warning disable CA1031 // Every load failure is reported; on PreToolUse it blocks the call.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            return (null, path, ex);
        }
    }

    /// <summary>
    /// Builds the DI provider with optional approval bindings. Backend stores must be registered
    /// BEFORE <c>AddAISentinel</c>: when bindings carry an <see cref="ApprovalSpec"/> and no
    /// <see cref="IApprovalStore"/> is yet registered, <c>AddAISentinel</c> auto-registers
    /// <see cref="InMemoryApprovalStore"/> — the Sqlite/EntraPim DI extensions throw on duplicate
    /// registration, so they must be wired first. <paramref name="detectors"/> then narrows the detectors
    /// <c>AddAISentinel</c> registered; see <see cref="DetectorPresets.UseDetectorPreset"/>. It defaults to the security
    /// preset: the response-quality detectors judge a model's reply, and a hook never sees one (#450).
    /// </summary>
    internal static ServiceProvider BuildProvider(
        IEmbeddingGenerator<string, Embedding<float>>? embeddingGenerator,
        ApprovalConfig? approvalConfig,
        IEmbeddingCache? exampleEmbeddingCache = null,
        Action<string>? detectorFailureSink = null,
        Action<string>? approvalWarningSink = null,
        LocalAuditSession? audit = null,
        bool enableComplianceDetectors = false,
        DetectorPreset detectors = DetectorPreset.Security,
        IDetectionReviewer? reviewer = null,
        ReviewLimits? reviewLimits = null,
        int maxScanBytes = SentinelOptions.DefaultMaxScanBytes,
        IApprovalChannel? approvalChannel = null,
        bool keepApprovalsOnPc = false,
        string? approvalRepository = null)
    {
        var services = new ServiceCollection();
        var backendKind = approvalConfig is null
            ? ApprovalBackendKind.None
            : ApprovalBackendSelector.GetBackend(approvalConfig);

        AddApprovalBackend(services, backendKind, approvalConfig, approvalChannel, keepApprovalsOnPc, approvalRepository);

        // No logging stack here, so the notifier's warnings, such as a failed POST, go to a sink the caller reports
        // under the same rule as audit problems: they must stay off the stderr that carries a block reason.
        ApprovalBackendSelector.AddNotifier(
            services, approvalConfig, warning => approvalWarningSink?.Invoke($"[sentinel-codex-hook] {warning}"));

        services.AddAISentinel(opts =>
        {
            opts.OnCritical = SentinelAction.Quarantine;
            opts.OnHigh = SentinelAction.Quarantine;
            opts.OnMedium = SentinelAction.Quarantine;
            opts.OnLow = SentinelAction.Quarantine;
            // The compliance detectors are opt-in (SENTINEL_HOOK_COMPLIANCE=on). When on, their findings warn
            // instead of following the High-to-Block mapping.
            if (enableComplianceDetectors)
                opts.EnableComplianceDetectors();
            opts.AlertOnComplianceFindings();
            opts.EmbeddingGenerator = embeddingGenerator;
            // Without this the hook re-embeds every detector's example phrases on every invocation.
            opts.ExampleEmbeddingCache = exampleEmbeddingCache;
            // No logging provider here, so a detector that fails would degrade silently.
            opts.OnDetectorFailure = detectorFailureSink;
            var limits = reviewLimits ?? ReviewLimits.Default;
            opts.Reviewer = reviewer;
            opts.MaxReviewsPerScan = limits.MaxPerScan;
            opts.ReviewTimeout = limits.Timeout;
            // SENTINEL_HOOK_MAX_SCAN_BYTES: an event over it is blocked as SEC-00, so a host can raise it.
            opts.MaxScanBytes = maxScanBytes;
            if (approvalConfig is not null)
                ApprovalBackendSelector.Configure(opts, approvalConfig);
        });

        services.UseDetectorPreset(detectors);

        // Last registration wins for IAuditStore, so these go after AddAISentinel's in-memory default.
        if (audit is not null)
        {
            services.AddSingleton<IAuditStore>(audit.Store);
            foreach (var forwarder in audit.Forwarders)
                services.AddSingleton<IAuditForwarder>(forwarder);
        }

        return services.BuildServiceProvider();
    }

    /// <summary>Registers the store of the backend the approval config selected. It goes before <c>AddAISentinel</c>, see
    /// <see cref="BuildProvider"/>.</summary>
    private static void AddApprovalBackend(
        IServiceCollection services, ApprovalBackendKind backendKind, ApprovalConfig? approvalConfig, IApprovalChannel? approvalChannel, bool keepOnPc,
        string? repository)
    {
        switch (backendKind)
        {
            case ApprovalBackendKind.Sqlite:
                services.AddSentinelSqliteApprovalStore(o => o.DatabasePath = approvalConfig!.DatabasePath!);
                break;
            case ApprovalBackendKind.EntraPim:
                services.AddSentinelEntraPimApprovalStore(o => o.TenantId = approvalConfig!.TenantId!);
                break;
            case ApprovalBackendKind.Http:
                // The request names the repository the strict mode check judged, so the two cannot disagree (#734).
                // The server decides (#662). The hook reaches it through the resident process only; without one every call that needs
                // approval is denied as unreachable. The tool input is redacted before it leaves the PC.
                services.AddSingleton<IApprovalStore>(sp => new HttpApprovalStore(
                    approvalChannel, args => ApprovalArgsRedaction.Redact(sp, args),
                    repository ?? RepositoryUrl.Normalize(GitRemote.UrlOf(Directory.GetCurrentDirectory())) ?? string.Empty, hookCommand: "sentinel-codex-hook", keepOnPc: keepOnPc));
                break;
                // None / InMemory: AddAISentinel auto-registers InMemoryApprovalStore when bindings
                // carry an ApprovalSpec.
        }
    }

    /// <summary>Writes <paramref name="reason"/> to stderr. Codex blocks on exit 2 only when stderr holds a reason; with
    /// none it reports a failed hook and runs the call, so an exit 2 always carries one.</summary>
    private static async Task<int> WriteReasonAndReturn(TextWriter stderr, string? reason, int exitCode)
    {
        if (string.IsNullOrWhiteSpace(reason) && exitCode == 2)
        {
            reason = "AI.Sentinel blocked this call.";
        }

        if (!string.IsNullOrEmpty(reason))
            await stderr.WriteAsync($"{reason}\n").ConfigureAwait(false);
        return exitCode;
    }

    private static async Task EmitVerboseAsync(
        TextWriter stderr,
        string toolPrefix,
        string eventName,
        string sessionId,
        HookOutput output)
    {
        var sb = new System.Text.StringBuilder();
        sb.Append('[').Append(toolPrefix).Append(']')
          .Append(" event=").Append(eventName)
          .Append(" decision=").Append(output.Decision);

        // An internal-error reason names no detector, so it is not parsed for one.
        if (output.Decision != HookDecision.Allow && !string.IsNullOrEmpty(output.Reason)
            && !output.Reason.StartsWith(HookInternalError.Prefix, StringComparison.Ordinal))
        {
            // output.Reason format: "{DetectorId} {Severity}: {text}"
            var space1 = output.Reason.IndexOf(' ', StringComparison.Ordinal);
            var colon = space1 > 0 ? output.Reason.IndexOf(':', space1 + 1) : -1;
            if (space1 > 0 && colon > space1)
            {
                var detectorId = output.Reason[..space1];
                var severity = output.Reason[(space1 + 1)..colon];
                sb.Append(" detector=").Append(detectorId).Append(" severity=").Append(severity);
            }
        }

        sb.Append(" session=").Append(sessionId).Append('\n');
        await stderr.WriteAsync(sb.ToString()).ConfigureAwait(false);
    }

    private static bool TryParseEvent(string arg, out HookEvent evt)
    {
        evt = default;
        switch (arg)
        {
            case "user-prompt-submit": evt = HookEvent.UserPromptSubmit; return true;
            case "pre-tool-use": evt = HookEvent.PreToolUse; return true;
            case "post-tool-use": evt = HookEvent.PostToolUse; return true;
            default: return false;
        }
    }
}
