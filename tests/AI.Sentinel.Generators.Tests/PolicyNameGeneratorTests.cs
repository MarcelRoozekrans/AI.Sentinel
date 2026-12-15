using AI.Sentinel.Authorization;
using AI.Sentinel.Generators;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Xunit;
using ZeroAlloc.Authorization;

namespace AI.Sentinel.Generators.Tests;

public class PolicyNameGeneratorTests
{
    private const string Policy = """
        using System.Threading;
        using System.Threading.Tasks;
        using ZeroAlloc.Authorization;
        using ZeroAlloc.Results;
        namespace {0};
        [Policy("{1}")]
        {2} sealed class {3} : IAuthorizationPolicy
        {{
            public ValueTask<UnitResult<AuthorizationFailure>> EvaluateAsync(ISecurityContext ctx, CancellationToken ct = default)
                => new(UnitResult<AuthorizationFailure>.Success());
        }}
        """;

    private static string PolicySource(string ns, string name, string accessibility, string type) =>
        string.Format(System.Globalization.CultureInfo.InvariantCulture, Policy, ns, name, accessibility, type);

    private static List<MetadataReference> BaseReferences()
    {
        var platform = (string?)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES") ?? string.Empty;
        var references = platform.Split(Path.PathSeparator)
            .Where(p => Path.GetFileName(p).StartsWith("System.", StringComparison.Ordinal)
                || string.Equals(Path.GetFileName(p), "netstandard.dll", StringComparison.Ordinal))
            .Select(p => (MetadataReference)MetadataReference.CreateFromFile(p))
            .ToList();
        references.Add(MetadataReference.CreateFromFile(typeof(IAuthorizationPolicy).Assembly.Location));
        references.Add(MetadataReference.CreateFromFile(typeof(ZeroAlloc.Results.UnitResult<>).Assembly.Location));
        return references;
    }

    private static (string Output, Compilation Compilation) Run(string source, IEnumerable<MetadataReference> extra, bool withRegistry = true)
    {
        var references = BaseReferences();
        references.AddRange(extra);
        if (withRegistry)
            references.Add(MetadataReference.CreateFromFile(typeof(SentinelPolicyNames).Assembly.Location));

        var compilation = CSharpCompilation.Create(
            "App", [CSharpSyntaxTree.ParseText(source, cancellationToken: TestContext.Current.CancellationToken)], references,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
        CSharpGeneratorDriver.Create(new PolicyNameGenerator())
            .RunGeneratorsAndUpdateCompilation(compilation, out var output, out _, TestContext.Current.CancellationToken);
        var generated = string.Join("\n", output.SyntaxTrees.Skip(1).Select(t => t.ToString()));
        return (generated, output);
    }

    [Fact]
    public void SourcePolicy_IsRegisteredUnderItsName()
    {
        var (output, compilation) = Run(PolicySource("App", "admins", "internal", "AdminPolicy"), []);

        Assert.Contains(
            "global::AI.Sentinel.Authorization.SentinelPolicyNames.Register(typeof(global::App.AdminPolicy), \"admins\");",
            output, StringComparison.Ordinal);
        Assert.Contains("[global::System.Runtime.CompilerServices.ModuleInitializer]", output, StringComparison.Ordinal);
        Assert.DoesNotContain(compilation.GetDiagnostics(TestContext.Current.CancellationToken), d => d.Severity == DiagnosticSeverity.Error);
    }

    [Fact]
    public void PublicPolicyInAReferencedAssembly_IsRegistered()
    {
        // A library compiled without this generator: the app's own initializer names its policy.
        var library = CSharpCompilation.Create(
            "Library", [CSharpSyntaxTree.ParseText(PolicySource("Library", "tenant-active", "public", "TenantPolicy"), cancellationToken: TestContext.Current.CancellationToken)],
            BaseReferences(), new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));

        var (output, _) = Run("namespace App; public static class Empty { }", [library.ToMetadataReference()]);

        Assert.Contains("Register(typeof(global::Library.TenantPolicy), \"tenant-active\");", output, StringComparison.Ordinal);
    }

    [Fact]
    public void InternalPolicyInAReferencedAssembly_IsLeftToThatAssembly()
    {
        var library = CSharpCompilation.Create(
            "Library", [CSharpSyntaxTree.ParseText(PolicySource("Library", "hidden", "internal", "HiddenPolicy"), cancellationToken: TestContext.Current.CancellationToken)],
            BaseReferences(), new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));

        var (output, _) = Run("namespace App; public static class Empty { }", [library.ToMetadataReference()]);

        Assert.DoesNotContain("HiddenPolicy", output, StringComparison.Ordinal);
    }

    [Fact]
    public void PrivateNestedPolicy_IsSkipped()
    {
        var source = """
            using System.Threading;
            using System.Threading.Tasks;
            using ZeroAlloc.Authorization;
            using ZeroAlloc.Results;
            namespace App;
            public static class Outer
            {
                [Policy("private")]
                private sealed class PrivatePolicy : IAuthorizationPolicy
                {
                    public ValueTask<UnitResult<AuthorizationFailure>> EvaluateAsync(ISecurityContext ctx, CancellationToken ct = default)
                        => new(UnitResult<AuthorizationFailure>.Success());
                }
            }
            """;

        var (output, _) = Run(source, []);

        Assert.DoesNotContain("PrivatePolicy", output, StringComparison.Ordinal);
    }

    [Fact]
    public void WithoutAISentinel_NothingIsEmitted()
    {
        var (output, _) = Run(PolicySource("App", "admins", "internal", "AdminPolicy"), [], withRegistry: false);

        Assert.Empty(output);
    }
}
