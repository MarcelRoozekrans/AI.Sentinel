using System.Collections.Concurrent;
using System.ComponentModel;

namespace AI.Sentinel.Authorization;

/// <summary>
/// The name of each <see cref="ZeroAlloc.Authorization.PolicyAttribute"/> policy type, filled by
/// the module initializer the AI.Sentinel source generator emits into every assembly that
/// references AI.Sentinel. The tool-call guard maps a registered policy instance to its name
/// through this map, so it reads no attributes at run time. Not intended for direct use.
/// </summary>
[EditorBrowsable(EditorBrowsableState.Never)]
public static class SentinelPolicyNames
{
    private static readonly ConcurrentDictionary<Type, string> Names = new();

    /// <summary>Records that <paramref name="policyType"/> carries <c>[Policy(name)]</c>.
    /// Several assemblies may register the same type; the first registration is kept.</summary>
    /// <param name="policyType">The policy type.</param>
    /// <param name="name">The name its <c>[Policy]</c> attribute gives it.</param>
    public static void Register(Type policyType, string name)
    {
        ArgumentNullException.ThrowIfNull(policyType);
        ArgumentNullException.ThrowIfNull(name);
        Names.TryAdd(policyType, name);
    }

    // A generic policy is registered by its definition (typeof(Policy<>)); DI holds a closed type
    // such as Policy<int>, so a miss on a constructed generic retries with its definition.
    internal static bool TryGetName(Type policyType, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out string? name)
        => Names.TryGetValue(policyType, out name)
            || (policyType.IsConstructedGenericType && Names.TryGetValue(policyType.GetGenericTypeDefinition(), out name));
}
