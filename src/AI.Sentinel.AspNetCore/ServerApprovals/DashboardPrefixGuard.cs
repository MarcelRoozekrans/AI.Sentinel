using System.Runtime.CompilerServices;
using System.Text;
using Microsoft.AspNetCore.Routing.Patterns;

namespace AI.Sentinel.AspNetCore.ServerApprovals;

/// <summary>
/// Fails the host while it maps, when the dashboard and the approval server would serve the same request (#773). At the defaults the
/// dashboard's page <c>GET /ai-sentinel/approvals/{id}</c> is the same route as the approval server's, which throws an ambiguous match
/// on every read of a request, and the branch of <c>UseAISentinel</c> takes every request under its prefix.
/// </summary>
/// <remarks>
/// <para><c>MapAISentinel</c> maps endpoints, which take only their own routes, so its routes are compared with the approval server's
/// route by route: two routes collide when they have the same method and the same segments, where a parameter matches a parameter of the
/// same kind whatever its name, as routing ranks them. Optional and required parameters are the same kind; constrained parameters
/// match only with the same constraints, so disjoint ones such as <c>int</c> and <c>alpha</c> are not reported, and neither are other
/// different constraints that a segment can meet both of, such as <c>int</c> and <c>min(1)</c>. The branch of <c>UseAISentinel</c> takes every request under its prefix, so it
/// collides with an approval server whose literal prefix lies under it.</para>
/// <para>The mappings are recorded per routing scope, keyed by the builder the extension is called on, so the check holds in either
/// mapping order. On a <c>WebApplication</c> the host is both the application builder of <c>UseAISentinel</c> and the endpoint builder of
/// <c>MapAISentinel</c> and <c>MapAISentinelApprovalServer</c>, so all three are compared. A route group, an <c>app.Map</c> branch and the
/// endpoint builder a <c>UseEndpoints</c> call passes are scopes of their own, compared only with mappings on the same builder: the routes
/// of a group or branch live under its own prefix, which the mapping does not see. In a host without <c>WebApplication</c>,
/// <c>UseAISentinel</c> on the application builder and the approval server in its <c>UseEndpoints</c> are therefore not compared; issue
/// #788 tracks that host shape.</para>
/// </remarks>
internal static class DashboardPrefixGuard
{
    private static readonly ConditionalWeakTable<object, Scope> _scopes = new();

    /// <summary>Records the dashboard's endpoints; throws when one of them is a route of an approval server already mapped in the
    /// scope.</summary>
    /// <param name="scope">The endpoint builder the dashboard is mapped on.</param>
    /// <param name="prefix">The dashboard's prefix.</param>
    /// <param name="routes">The dashboard's routes under <paramref name="prefix"/>.</param>
    public static void DashboardMapped(object scope, string prefix, IEnumerable<EndpointRoute> routes)
    {
        var dashboard = new Mapping(prefix, routes);
        var mapped = _scopes.GetValue(scope, _ => new Scope());
        lock (mapped)
        {
            foreach (var approvals in mapped.ApprovalServers)
            {
                ThrowIfSameRoute(dashboard, approvals);
            }
            mapped.Dashboards.Add(dashboard);
        }
    }

    /// <summary>Records the dashboard branch's prefix; throws when an approval server already mapped in the scope lives under it.</summary>
    /// <param name="scope">The application builder the branch is mapped on.</param>
    /// <param name="prefix">The branch's path.</param>
    public static void DashboardBranchMapped(object scope, string prefix)
    {
        var branch = new Branch(prefix);
        var mapped = _scopes.GetValue(scope, _ => new Scope());
        lock (mapped)
        {
            foreach (var approvals in mapped.ApprovalServers)
            {
                ThrowIfUnder(branch, approvals);
            }
            mapped.Branches.Add(branch);
        }
    }

    /// <summary>Records the approval server's endpoints; throws when one of them is a route of a dashboard already mapped in the
    /// scope, or when they live under a dashboard branch.</summary>
    /// <param name="scope">The endpoint builder the approval server is mapped on.</param>
    /// <param name="prefix">The approval server's prefix.</param>
    /// <param name="routes">The approval server's routes under <paramref name="prefix"/>.</param>
    public static void ApprovalServerMapped(object scope, string prefix, IEnumerable<EndpointRoute> routes)
    {
        var approvals = new Mapping(prefix, routes);
        var mapped = _scopes.GetValue(scope, _ => new Scope());
        lock (mapped)
        {
            foreach (var dashboard in mapped.Dashboards)
            {
                ThrowIfSameRoute(dashboard, approvals);
            }
            foreach (var branch in mapped.Branches)
            {
                ThrowIfUnder(branch, approvals);
            }
            mapped.ApprovalServers.Add(approvals);
        }
    }

    private static void ThrowIfSameRoute(Mapping dashboard, Mapping approvals)
    {
        foreach (var ours in dashboard.Routes)
        {
            foreach (var theirs in approvals.Routes)
            {
                if (ours.Method.Equals(theirs.Method, StringComparison.OrdinalIgnoreCase) && ours.Segments.SequenceEqual(theirs.Segments, StringComparer.Ordinal))
                {
                    throw Collision(
                        $"The AI.Sentinel approval server at '{approvals.Shown}' and the dashboard at '{dashboard.Shown}' map the same route: " +
                        $"the dashboard's {ours.Shown} is the approval server's {theirs.Shown}, and neither can be served.",
                        dashboard.Shown);
                }
            }
        }
    }

    // A parameter in the approval server's prefix matches the branch's path on some requests only, so only a literal prefix is under it.
    private static void ThrowIfUnder(Branch branch, Mapping approvals)
    {
        var under = branch.Segments.Count <= approvals.Prefix.Count
            && branch.Segments.Select((segment, i) => (segment, i)).All(s => string.Equals(approvals.Prefix[s.i], "=" + s.segment, StringComparison.Ordinal));
        if (under)
        {
            throw Collision(
                $"The AI.Sentinel approval server is mapped at '{approvals.Shown}', under the prefix '{branch.Shown}' of the dashboard's " +
                "branch, which takes every request under its prefix, so the approval server is never reached.",
                branch.Shown);
        }
    }

    private static InvalidOperationException Collision(string what, string dashboard)
    {
        var suggestion = dashboard.Length > 1 ? dashboard + "/dashboard" : "/ai-sentinel/dashboard";
        return new InvalidOperationException(
            what + $" Give the dashboard a prefix of its own, such as \"{suggestion}\". The hooks call the approval server at " +
            $"{ApprovalServerExtensions.DefaultPathPrefix}.");
    }

    // Without its trailing slashes and with a leading one; the root is "/". The route parser drops the ~ of a leading ~/.
    private static string Show(string prefix)
    {
        var trimmed = prefix.Trim();
        if (trimmed.StartsWith("~/", StringComparison.Ordinal))
        {
            trimmed = trimmed[1..];
        }

        trimmed = trimmed.TrimEnd('/');
        return trimmed.Length == 0 ? "/" : trimmed[0] == '/' ? trimmed : "/" + trimmed;
    }

    // One key per segment in routing's terms: a literal matches only the same text, ignoring case; a parameter matches a parameter of
    // the same kind, whatever its name. Routing ranks an optional parameter, or one with a default, as a required one, and a request
    // holding the segment matches both, so optionality is not part of the key. A constrained parameter ranks above an unconstrained one,
    // so the two never collide; two constrained ones are keyed by their constraints, sorted, with each name ignoring case, so int and
    // alpha, which no segment meets both of, are not reported. Different constraints that accept a common segment, such as int and
    // min(1), are not reported either: whether two constraints overlap is not known for a custom one, and a guard that fails the host
    // must not reject a mapping routing can serve.
    private static List<string> Keys(RoutePattern pattern) =>
        [.. pattern.PathSegments.Select(segment =>
        {
            var key = new StringBuilder();
            foreach (var part in segment.Parts)
            {
                key.Append(part switch
                {
                    RoutePatternLiteralPart literal => "=" + literal.Content.ToUpperInvariant(),
                    RoutePatternSeparatorPart separator => "=" + separator.Content,
                    RoutePatternParameterPart parameter =>
                        "{" + (parameter.IsCatchAll ? "*" : string.Empty) + Constraints(parameter) + "}",
                    _ => "?",
                });
            }
            return key.ToString();
        })];

    private static string Constraints(RoutePatternParameterPart parameter) =>
        parameter.ParameterPolicies.Count == 0
            ? string.Empty
            : ":" + string.Join(':', parameter.ParameterPolicies
                .Select(policy => Constraint(policy.Content ?? policy.ParameterPolicy?.GetType().FullName ?? string.Empty))
                .Order(StringComparer.Ordinal));

    // A constraint's name ignores case, as routing resolves it; its argument is kept as written, since regex(^\d+$) and regex(^\D+$) differ.
    private static string Constraint(string content)
    {
        var open = content.IndexOf('(', StringComparison.Ordinal);
        return open < 0 ? content.ToUpperInvariant() : content[..open].ToUpperInvariant() + content[open..];
    }

    private sealed class Mapping
    {
        public Mapping(string prefix, IEnumerable<EndpointRoute> routes)
        {
            Shown = Show(prefix);
            Prefix = Keys(RoutePatternFactory.Parse(Shown));
            Routes = [.. routes.Select(route =>
            {
                var full = Shown.TrimEnd('/') + (string.Equals(route.Template, "/", StringComparison.Ordinal) ? string.Empty : route.Template);
                full = full.Length == 0 ? "/" : full;
                return new KeyedRoute(route.Method, Keys(RoutePatternFactory.Parse(full)), $"{route.Method} {full}");
            })];
        }

        public string Shown { get; }

        public List<string> Prefix { get; }

        public List<KeyedRoute> Routes { get; }
    }

    private sealed class Branch(string prefix)
    {
        public string Shown { get; } = Show(prefix);

        public List<string> Segments { get; } =
            [.. prefix.Split('/', StringSplitOptions.RemoveEmptyEntries).Select(segment => segment.ToUpperInvariant())];
    }

    private sealed record KeyedRoute(string Method, List<string> Segments, string Shown);

    private sealed class Scope
    {
        public List<Mapping> Dashboards { get; } = [];

        public List<Branch> Branches { get; } = [];

        public List<Mapping> ApprovalServers { get; } = [];
    }
}
