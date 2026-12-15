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

    private const string Usings = """
        using System.Threading;
        using System.Threading.Tasks;
        using ZeroAlloc.Authorization;
        using ZeroAlloc.Results;
        namespace App;
        """;

    private const string Body = """
        {
            public ValueTask<UnitResult<AuthorizationFailure>> EvaluateAsync(ISecurityContext ctx, CancellationToken ct = default)
                => new(UnitResult<AuthorizationFailure>.Success());
        }
        """;

    private static void AssertCompiles(Compilation compilation)
        => Assert.DoesNotContain(compilation.GetDiagnostics(TestContext.Current.CancellationToken), d => d.Severity == DiagnosticSeverity.Error);

    [Fact]
    public void RecordClassPolicy_IsRegistered()
    {
        var (output, compilation) = Run(Usings + "\n[Policy(\"rec\")]\ninternal sealed record RecordPolicy : IAuthorizationPolicy\n" + Body, []);

        Assert.Contains("Register(typeof(global::App.RecordPolicy), \"rec\");", output, StringComparison.Ordinal);
        AssertCompiles(compilation);
    }

    [Fact]
    public void RecordStructPolicy_IsSkipped()
    {
        var (output, _) = Run(Usings + "\n[Policy(\"rs\")]\ninternal record struct StructPolicy : IAuthorizationPolicy\n" + Body, []);

        Assert.DoesNotContain("StructPolicy", output, StringComparison.Ordinal);
    }

    [Fact]
    public void GenericPolicy_IsRegisteredByItsDefinition()
    {
        var source = Usings
            + "\n[Policy(\"one\")]\ninternal sealed class TenantPolicy<T> : IAuthorizationPolicy\n" + Body
            + "\n[Policy(\"two\")]\ninternal sealed class PairPolicy<TA, TB> : IAuthorizationPolicy\n" + Body
            + "\ninternal static class Outer<T>\n{\n[Policy(\"nested\")]\ninternal sealed class InnerPolicy : IAuthorizationPolicy\n" + Body + "\n}";

        var (output, compilation) = Run(source, []);

        Assert.Contains("Register(typeof(global::App.TenantPolicy<>), \"one\");", output, StringComparison.Ordinal);
        Assert.Contains("Register(typeof(global::App.PairPolicy<,>), \"two\");", output, StringComparison.Ordinal);
        Assert.Contains("Register(typeof(global::App.Outer<>.InnerPolicy), \"nested\");", output, StringComparison.Ordinal);
        AssertCompiles(compilation);
    }

    [Fact]
    public void GenericPolicyInTheGlobalNamespace_IsRegistered()
    {
        var source = Usings.Replace("namespace App;", string.Empty, StringComparison.Ordinal)
            + "\n[Policy(\"global\")]\ninternal sealed class GlobalPolicy<T> : IAuthorizationPolicy\n" + Body;

        var (output, compilation) = Run(source, []);

        Assert.Contains("Register(typeof(global::GlobalPolicy<>), \"global\");", output, StringComparison.Ordinal);
        AssertCompiles(compilation);
    }

    [Fact]
    public void GenericPolicyWithKeywordNames_IsEscaped()
    {
        var source = Usings.Replace("namespace App;", "namespace @class.App;", StringComparison.Ordinal)
            + "\n[Policy(\"keyword\")]\ninternal sealed class @event<T> : IAuthorizationPolicy\n" + Body
            + "\ninternal static class @static<T>\n{\n[Policy(\"nested-keyword\")]\ninternal sealed class @object : IAuthorizationPolicy\n" + Body + "\n}";

        var (output, compilation) = Run(source, []);

        Assert.Contains("Register(typeof(global::@class.App.@event<>), \"keyword\");", output, StringComparison.Ordinal);
        Assert.Contains("Register(typeof(global::@class.App.@static<>.@object), \"nested-keyword\");", output, StringComparison.Ordinal);
        AssertCompiles(compilation);
    }

    [Fact]
    public void FileLocalPolicy_AndPoliciesNestedInOne_AreSkipped()
    {
        var source = Usings
            + "\n[Policy(\"file\")]\nfile sealed class FilePolicy : IAuthorizationPolicy\n" + Body
            + "\nfile static class FileOuter\n{\n[Policy(\"inner\")]\ninternal sealed class InnerFilePolicy : IAuthorizationPolicy\n" + Body + "\n}"
            + "\n[Policy(\"kept\")]\ninternal sealed class KeptPolicy : IAuthorizationPolicy\n" + Body;

        var (output, compilation) = Run(source, []);

        Assert.DoesNotContain("FilePolicy", output, StringComparison.Ordinal);
        Assert.Contains("Register(typeof(global::App.KeptPolicy), \"kept\");", output, StringComparison.Ordinal);
        AssertCompiles(compilation);
    }
}
