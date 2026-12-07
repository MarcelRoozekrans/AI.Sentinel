using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using AI.Sentinel.AspNetCore;
using AI.Sentinel.AspNetCore.PolicyFolder;
using AI.Sentinel.ClaudeCode;
using AI.Sentinel.ClaudeCode.Policy.Rego;
using AI.Sentinel.ClaudeCode.Resident;
using AI.Sentinel.ClaudeCode.ServerApprovals;
using AI.Sentinel.ClaudeCode.SignIn;
using AI.Sentinel.Policy.Rego;
using AI.Sentinel.Profiles;
using AI.Sentinel.ServerSample;
using AI.Sentinel.Sqlite;
using AI.Sentinel.Tests.AspNetCore.PolicyFolder;
using AI.Sentinel.Tests.Helpers;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Xunit;

namespace AI.Sentinel.Tests.ClaudeCode.Resident;

/// <summary>
/// The production startup of the resident process (#739): <see cref="ResidentCommand.RunAsync"/>, which builds the event forwarder,
/// the server link and the approval client from the settings, run against the standalone server sample on a real socket. A wiring
/// mistake there passes every test that hands those parts to <c>ResidentHost</c> itself, so this one starts it the way a hook does.
/// </summary>
[Collection("NonParallel")]
public sealed class ResidentCommandEndToEndTests
{
    private const string Widgets = "github.com/acme/widgets";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Issue739_the_resident_process_started_by_its_command_forwards_events_applies_pauses_and_raises_approvals_on_the_server()
    {
        using var folder = new PolicyFolderFixture();
        folder.Write("v1");
        folder.LinkTo("v1");
        // The host is owned before it starts, so it is disposed whatever fails after this line.
        await using var app = BuildServer(folder);
        var dir = ResidentTestSupport.NewDir();
        try
        {
            await app.StartAsync(Ct);
            await RunAgainstAsync(app, new Uri(app.Urls.First() + "/"), dir);
        }
        finally
        {
            // Independent of the shutdown assertion: the database and the state folder go, and the host stops, in every case.
            SqliteConnection.ClearAllPools();
            ResidentTestSupport.Delete(dir);
            await app.StopAsync(CancellationToken.None);
        }
    }

    private static async Task RunAgainstAsync(WebApplication app, Uri server, string dir)
    {
        var db = Path.Combine(dir, "audit.db");
        // Every inherited SENTINEL_ variable is cleared first, in any case as Windows reads names, so the developer's own settings
        // cannot change what the resident process does here; EnvironmentScope restores them.
        var inherited = Environment.GetEnvironmentVariables().Keys.Cast<string>()
            .Where(k => k.StartsWith("SENTINEL_", StringComparison.OrdinalIgnoreCase))
            .Select(k => (k, (string?)null));
        using var cleared = new EnvironmentScope([.. inherited]);
        using var env = new EnvironmentScope(
            (ResidentSettings.EnableVariable, "on"), (ResidentSettings.DirectoryVariable, dir), (ResidentSettings.BudgetVariable, "2000"),
            (SignInSettings.ServerVariable, server.AbsoluteUri), (SignInSettings.IssuerVariable, server.AbsoluteUri),
            (SignInSettings.ClientIdVariable, "plugin"), (HookAuditTestSupport.SqliteVar, db), ("SENTINEL_HOOK_AUDIT_NDJSON", null),
            ("SENTINEL_HOOK_POLICY_DIR", null));
        var settings = ResidentSettings.FromEnvironment(ResidentSettings.ProcessEnvironment())!;
        var client = new ResidentClient(settings);
        Task<int>? run = null;
        try
        {
            await WaitForPolicyAsync(app);
            // What sign-in leaves behind: the pinned keys of the organisation, and a hook call recorded in the local audit.
            ResidentState.Open(settings).WritePinnedKeys("acme", PinnedProfileKeys.Create([ProfileSigningKey.Generate().PublicKey]));
            await AppendDenialAsync(db);

            run = Task.Run(() => ResidentCommand.RunAsync(RegoPolicyEngine.Default(), TextWriter.Null), Ct);
            await WaitForAsync(() => client.PingAsync().GetAwaiter().GetResult(), "the resident process to listen");
            // The sign-in hands the tokens over the private socket, as SignInCommand does.
            var handed = await client.SendAsync(
                new ResidentRequest { Op = ResidentOps.SignIn, Tokens = new TokenSet("dev-ann", null, DateTimeOffset.UtcNow.AddHours(1)), Issuer = server.AbsoluteUri, ClientId = "plugin" },
                TimeSpan.FromSeconds(5));
            Assert.True(handed?.Ok, handed?.Error);

            await AssertTheServerHearsFromItAsync(server, settings, client);
        }
        finally
        {
            if (run is not null)
            {
                _ = await client.ShutdownAsync();
                Assert.Equal(0, await run.WaitAsync(TimeSpan.FromSeconds(30), Ct));
            }
        }
    }

    // The three things the startup wires: the forwarder, the server link and the approval client.
    private static async Task AssertTheServerHearsFromItAsync(Uri server, ResidentSettings settings, ResidentClient client)
    {
        // An event reaches the intake.
        using var admin = As(server, "sec-eve", "sec");
        await WaitForAsync(() => Read(admin, "ai-sentinel/events/acme/blocked").Contains("\"deny\"", StringComparison.Ordinal), "the event at the intake");

        // A pause from the server reaches the pause file.
        using var lead = As(server, "lead-dan", "leads");
        var pause = await lead.PostAsync(
            "ai-sentinel/sessions/s-9/pause",
            new StringContent($$"""{"repository": "{{Widgets}}", "reason": "check the last commands"}""", Encoding.UTF8, "application/json"), Ct);
        Assert.Equal(HttpStatusCode.OK, pause.StatusCode);
        await WaitForAsync(() => ResidentState.Open(settings).FindPause("s-9", DateTimeOffset.UtcNow) is not null, "the pause in the pause file");

        // An approval request reaches the approval server.
        var opened = await new ResidentApprovalChannel(client).EnsureAsync(
            new ApprovalRequestWire { Repository = Widgets, Policy = "deploy", Tool = "Bash", GrantSeconds = 900 }, Ct);
        Assert.Equal(ApprovalChannelStatus.Ok, opened.Status);
        Assert.Contains(opened.State!.Id, await ReadOkAsync(lead, "ai-sentinel/approvals"), StringComparison.Ordinal);
    }

    // The sample host, on a real port, with the identity provider replaced by a bearer scheme whose token is the user and groups.
    private static WebApplication BuildServer(PolicyFolderFixture folder)
    {
        Environment.SetEnvironmentVariable("DOTNET_USE_POLLING_FILE_WATCHER", "true");
        var seed = Convert.ToBase64String(new byte[32].Select((_, i) => (byte)(i + 1)).ToArray());
        return ServerSampleApp.Build(
            [$"--Sentinel:SigningKey={seed}", $"--Sentinel:PolicyPath={folder.Folder}", "--Sentinel:Organisation=acme", $"--Sentinel:PseudonymKey={seed}"],
            builder =>
            {
                builder.WebHost.UseUrls("http://127.0.0.1:0");
                builder.Logging.ClearProviders();
                builder.Services.AddAuthentication("Test").AddScheme<AuthenticationSchemeOptions, TokenIsTheUser>("Test", null);
                builder.Services.AddSingleton<IReadOnlyList<IRegoCompiler>>([folder.Compiler]);
                builder.Services.Configure<PolicyFolderOptions>(o =>
                {
                    o.SettleDelay = TimeSpan.FromMilliseconds(10);
                    o.PollInterval = TimeSpan.FromMilliseconds(100);
                });
            });
    }

    private static async Task WaitForPolicyAsync(WebApplication app)
    {
        var loader = app.Services.GetRequiredService<PolicyFolderLoader>();
        await WaitForAsync(() => loader.Current is not null, "the policy folder");
    }

    private static async Task AppendDenialAsync(string db)
    {
        await using var store = new SqliteAuditStore(new SqliteAuditStoreOptions { DatabasePath = db });
        var entry = OutcomeAudit.Entry(new OutcomeDecision(DecisionOutcome.Deny, "recursive delete", ["organisation"]), "s-9");
        await store.AppendAsync(entry with { ToolKind = "shell", Node = "team-a", Source = "claude-code" }, Ct);
    }

    private static HttpClient As(Uri server, string user, string groups)
    {
        var client = new HttpClient { BaseAddress = server };
        client.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", $"{user}|{groups}");
        return client;
    }

    // The answer of the last read that failed, for the message of a wait that times out.
    private static string? _lastFailure;

    // For a wait: a read that fails, as the server does until it is ready, gives no content and is remembered.
    private static string Read(HttpClient client, string path)
    {
        using var response = client.GetAsync(path, Ct).GetAwaiter().GetResult();
        var body = response.Content.ReadAsStringAsync(Ct).GetAwaiter().GetResult();
        if (response.IsSuccessStatusCode)
        {
            return body;
        }

        _lastFailure = $"GET {path}: {(int)response.StatusCode} {body}";
        return string.Empty;
    }

    // For a single read: the server must answer it, and a failure shows its status and body.
    private static async Task<string> ReadOkAsync(HttpClient client, string path)
    {
        using var response = await client.GetAsync(path, Ct);
        var body = await response.Content.ReadAsStringAsync(Ct);
        Assert.True(response.IsSuccessStatusCode, $"GET {path}: {(int)response.StatusCode} {body}");
        return body;
    }

    private static async Task WaitForAsync(Func<bool> condition, string what, int seconds = 60)
    {
        var deadline = DateTime.UtcNow.AddSeconds(seconds);
        while (!condition())
        {
            if (DateTime.UtcNow > deadline)
            {
                throw new TimeoutException("timed out waiting for " + what + (_lastFailure is { } failure ? "; last failed read: " + failure : ""));
            }

            await Task.Delay(100, Ct);
        }
    }

    /// <summary>Stands in for a validated token: the bearer value is <c>user|group,group</c>, as the sub and groups claims would be.</summary>
    private sealed class TokenIsTheUser(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            var header = Request.Headers.Authorization.ToString();
            if (!header.StartsWith("Bearer ", StringComparison.Ordinal))
            {
                return Task.FromResult(AuthenticateResult.NoResult());
            }

            var parts = header["Bearer ".Length..].Split('|');
            var claims = new List<Claim> { new("sub", parts[0]) };
            if (parts.Length > 1)
            {
                claims.AddRange(parts[1].Split(',', StringSplitOptions.RemoveEmptyEntries).Select(g => new Claim("groups", g)));
            }

            var identity = new ClaimsIdentity(claims, Scheme.Name, "sub", ClaimTypes.Role);
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name)));
        }
    }
}
