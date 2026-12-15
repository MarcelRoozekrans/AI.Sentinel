using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Text;
using System.Threading;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace AI.Sentinel.Generators;

/// <summary>
/// Emits a module initializer that registers the name of every <c>[Policy]</c>
/// <c>IAuthorizationPolicy</c> this compilation can name with <c>SentinelPolicyNames</c>, so the
/// tool-call guard maps a registered policy instance to its name without reading attributes at
/// run time. It covers the policies declared in this compilation and the public ones in referenced
/// assemblies that depend on ZeroAlloc.Authorization, so a policy in a library compiled without
/// this generator is still found.
/// </summary>
[Generator(LanguageNames.CSharp)]
public sealed class PolicyNameGenerator : IIncrementalGenerator
{
    private const string PolicyAttributeName = "ZeroAlloc.Authorization.PolicyAttribute";
    private const string PolicyInterfaceName = "ZeroAlloc.Authorization.IAuthorizationPolicy";
    private const string RegistryName = "AI.Sentinel.Authorization.SentinelPolicyNames";
    private const string AuthorizationAssemblyName = "ZeroAlloc.Authorization";

    public void Initialize(IncrementalGeneratorInitializationContext context)
    {
        var sourcePolicies = context.SyntaxProvider
            .ForAttributeWithMetadataName(
                PolicyAttributeName,
                // Record classes too; ToEntry's TypeKind.Class check keeps record structs out.
                predicate: static (node, _) => node is ClassDeclarationSyntax or RecordDeclarationSyntax,
                transform: static (ctx, _) => ctx.TargetSymbol is INamedTypeSymbol type ? ToEntry(type, requirePublic: false) : null)
            .Where(static x => x is not null)
            .Select(static (x, _) => x!)
            .Collect();

        // Read once per compilation into plain strings, so an edit that changes neither the
        // references nor a policy leaves the output cached.
        var referencedPolicies = context.CompilationProvider
            .Select(static (compilation, ct) => FindInReferences(compilation, ct));

        var hasRegistry = context.CompilationProvider
            .Select(static (compilation, _) => compilation.GetTypeByMetadataName(RegistryName) is not null);

        var input = sourcePolicies.Combine(referencedPolicies).Combine(hasRegistry);

        context.RegisterSourceOutput(input, static (spc, data) =>
        {
            if (!data.Right) return;
            var entries = data.Left.Left.AddRange(data.Left.Right);
            if (entries.IsEmpty) return;
            spc.AddSource("AI.Sentinel.PolicyNames.g.cs", Emit(entries));
        });
    }

    private static PolicyEntry? ToEntry(INamedTypeSymbol type, bool requirePublic)
    {
        if (type.IsAbstract || type.TypeKind != TypeKind.Class) return null;
        if (!IsNameable(type, requirePublic)) return null;
        if (!type.AllInterfaces.Any(static i => string.Equals(i.ToDisplayString(), PolicyInterfaceName, System.StringComparison.Ordinal))) return null;

        foreach (var attribute in type.GetAttributes())
        {
            if (!string.Equals(attribute.AttributeClass?.ToDisplayString(), PolicyAttributeName, System.StringComparison.Ordinal)) continue;
            if (attribute.ConstructorArguments.Length != 1 || attribute.ConstructorArguments[0].Value is not string name) return null;
            return new PolicyEntry(TypeOfName(type), name);
        }
        return null;
    }

    // The emitted typeof must compile: the type and every type containing it must be visible to
    // this assembly. A referenced type has to be public, a source type at least internal, and a
    // file-local type cannot be named from the generated file at all.
    private static bool IsNameable(INamedTypeSymbol type, bool requirePublic)
    {
        for (INamedTypeSymbol? t = type; t is not null; t = t.ContainingType)
        {
            if (t.IsFileLocal) return false;
            var ok = t.DeclaredAccessibility == Accessibility.Public
                || (!requirePublic && t.DeclaredAccessibility is Accessibility.Internal or Accessibility.ProtectedOrInternal);
            if (!ok) return false;
        }
        return true;
    }

    // The name inside typeof: fully qualified, and unbound (`Policy<>`, `Outer<,>.Policy`) when the
    // type or a type containing it is generic. DI registers a closed type such as Policy<int>;
    // SentinelPolicyNames looks that up through its generic type definition.
    private static string TypeOfName(INamedTypeSymbol type)
    {
        if (!type.IsGenericType)
            return type.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat);

        var parts = new List<string>();
        for (INamedTypeSymbol? t = type; t is not null; t = t.ContainingType)
        {
            var name = Escape(t.Name);
            parts.Add(t.Arity == 0 ? name : name + "<" + new string(',', t.Arity - 1) + ">");
        }
        parts.Reverse();
        // The fully qualified format starts with global:: and escapes keyword names such as @class.
        var ns = type.ContainingNamespace is { IsGlobalNamespace: false } n
            ? n.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat) + "."
            : "global::";
        return ns + string.Join(".", parts);
    }

    // A type named after a keyword, declared as @event, has the metadata name "event".
    private static string Escape(string name) =>
        SyntaxFacts.GetKeywordKind(name) == SyntaxKind.None ? name : "@" + name;

    private static ImmutableArray<PolicyEntry> FindInReferences(Compilation compilation, CancellationToken ct)
    {
        var builder = ImmutableArray.CreateBuilder<PolicyEntry>();
        foreach (var assembly in compilation.SourceModule.ReferencedAssemblySymbols)
        {
            ct.ThrowIfCancellationRequested();
            // Only an assembly built against ZeroAlloc.Authorization can declare a policy, so the
            // walk skips the framework and every other dependency.
            if (!ReferencesAuthorization(assembly))
                continue;
            Walk(assembly.GlobalNamespace, builder, ct);
        }
        return builder.ToImmutable();
    }

    private static bool ReferencesAuthorization(IAssemblySymbol assembly)
    {
        foreach (var module in assembly.Modules)
        {
            foreach (var reference in module.ReferencedAssemblies)
            {
                if (string.Equals(reference.Name, AuthorizationAssemblyName, System.StringComparison.Ordinal)) return true;
            }
        }
        return false;
    }

    private static void Walk(INamespaceOrTypeSymbol container, ImmutableArray<PolicyEntry>.Builder builder, CancellationToken ct)
    {
        foreach (var member in container.GetMembers())
        {
            ct.ThrowIfCancellationRequested();
            if (member is INamespaceSymbol ns)
            {
                Walk(ns, builder, ct);
            }
            else if (member is INamedTypeSymbol type && type.DeclaredAccessibility == Accessibility.Public)
            {
                if (ToEntry(type, requirePublic: true) is { } entry) builder.Add(entry);
                Walk(type, builder, ct);
            }
        }
    }

    private static string Emit(ImmutableArray<PolicyEntry> entries)
    {
        var sb = new StringBuilder();
        sb.AppendLine("// <auto-generated />");
        sb.AppendLine("#nullable enable");
        sb.AppendLine("namespace AI.Sentinel.Generated");
        sb.AppendLine("{");
        sb.AppendLine("    internal static class SentinelPolicyNameRegistration");
        sb.AppendLine("    {");
        sb.AppendLine("        [global::System.Runtime.CompilerServices.ModuleInitializer]");
        sb.AppendLine("        internal static void Register()");
        sb.AppendLine("        {");
        var seen = new HashSet<string>(System.StringComparer.Ordinal);
        foreach (var entry in entries.OrderBy(static e => e.TypeName, System.StringComparer.Ordinal))
        {
            if (!seen.Add(entry.TypeName)) continue;
            sb.Append("            global::").Append(RegistryName).Append(".Register(typeof(").Append(entry.TypeName).Append("), ")
              .Append(Microsoft.CodeAnalysis.CSharp.SymbolDisplay.FormatLiteral(entry.Name, quote: true)).AppendLine(");");
        }
        sb.AppendLine("        }");
        sb.AppendLine("    }");
        sb.AppendLine("}");
        return sb.ToString();
    }
}
