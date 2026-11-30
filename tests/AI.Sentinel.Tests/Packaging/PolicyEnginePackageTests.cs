using System.Text.Json;
using Xunit;

namespace AI.Sentinel.Tests.Packaging;

/// <summary>
/// The Rego engine runs on Wasmtime and compiles with the OpaDotNet interop compiler, about 54 MB of native libraries per runtime.
/// Only the hook CLIs evaluate a policy, so only they take the engine package, AI.Sentinel.Policy.Rego. The library packages, the
/// server and sentinel-mcp must not carry either library (#694). The closures are read from the test's deps.json, where every
/// project reference appears with the dependencies its package would have.
/// </summary>
public class PolicyEnginePackageTests
{
    private const string EnginePackage = "AI.Sentinel.Policy.Rego";
    private static readonly string[] NativeEngineLibraries = ["Wasmtime", "OpaDotNet.Compilation.Interop"];

    [Theory]
    [InlineData("AI.Sentinel.ClaudeCode")]
    [InlineData("AI.Sentinel.AspNetCore")]
    [InlineData("AI.Sentinel.Copilot")]
    [InlineData("AI.Sentinel.Mcp")]
    [InlineData("AI.Sentinel.Mcp.Cli")]
    public void A_package_that_does_not_evaluate_policy_carries_no_engine(string package)
    {
        var closure = Closure(package);

        Assert.DoesNotContain(EnginePackage, closure);
        foreach (var library in NativeEngineLibraries)
        {
            Assert.DoesNotContain(library, closure);
        }
    }

    [Theory]
    [InlineData("AI.Sentinel.ClaudeCode.Cli")]
    [InlineData("AI.Sentinel.Copilot.Cli")]
    [InlineData("AI.Sentinel.Codex.Cli")]
    public void A_hook_cli_takes_the_engine_package(string package) =>
        Assert.Contains(EnginePackage, Closure(package));

    [Fact]
    public void The_engine_package_carries_wasmtime_and_the_interop_compiler()
    {
        var closure = Closure(EnginePackage);

        foreach (var library in NativeEngineLibraries)
        {
            Assert.Contains(library, closure);
        }
    }

    private static HashSet<string> Closure(string package)
    {
        using var deps = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "AI.Sentinel.Tests.deps.json")));
        var target = deps.RootElement.GetProperty("targets").EnumerateObject().First().Value;
        var byName = target.EnumerateObject().ToDictionary(e => e.Name.Split('/')[0], e => e.Value, StringComparer.Ordinal);
        Assert.True(byName.ContainsKey(package), $"{package} is not in the test's dependency graph");

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var pending = new Stack<string>([package]);
        while (pending.TryPop(out var name))
        {
            if (!byName.TryGetValue(name, out var entry) || !entry.TryGetProperty("dependencies", out var dependencies))
            {
                continue;
            }

            foreach (var dependency in dependencies.EnumerateObject())
            {
                if (seen.Add(dependency.Name))
                {
                    pending.Push(dependency.Name);
                }
            }
        }

        return seen;
    }
}
