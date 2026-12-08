using System.Runtime.CompilerServices;

namespace AI.Sentinel.AspNetCore.ServerApprovals;

/// <summary>
/// Fails the host while it maps, when the approval server's routes would live under the dashboard's prefix (#773). At the defaults the
/// dashboard's page <c>GET /ai-sentinel/approvals/{id}</c> is the same route as the approval server's, which throws an ambiguous match
/// on every read of a request, and the branch of <c>UseAISentinel</c> takes every request under its prefix.
/// </summary>
/// <remarks>The prefixes are recorded per routing scope, keyed by the builder the extension is called on, so the check holds in
/// either mapping order. On a <c>WebApplication</c> the host is both the application builder of <c>UseAISentinel</c> and the endpoint
/// builder of <c>MapAISentinel</c> and <c>MapAISentinelApprovalServer</c>, so all three are compared. A route group, an
/// <c>app.Map</c> branch and the endpoint builder a <c>UseEndpoints</c> call passes are scopes of their own, compared only with
/// mappings on the same builder: the routes of a group or branch live under its own prefix, which the mapping does not see. In a host
/// without <c>WebApplication</c>, <c>UseAISentinel</c> on the application builder and the approval server in its <c>UseEndpoints</c>
/// are therefore not compared; issue #788 tracks that host shape.</remarks>
internal static class DashboardPrefixGuard
{
    private static readonly ConditionalWeakTable<object, Mapped> _scopes = new();

    /// <summary>Records the dashboard's prefix; throws when an approval server already mapped in the scope lives under it.</summary>
    /// <param name="scope">The application or endpoint builder the dashboard is mapped on.</param>
    /// <param name="prefix">The dashboard's prefix.</param>
    public static void DashboardMapped(object scope, string prefix)
    {
        var mapped = _scopes.GetValue(scope, _ => new Mapped());
        var dashboard = Normalize(prefix);
        lock (mapped)
        {
            foreach (var approvals in mapped.ApprovalServers)
            {
                ThrowIfUnder(dashboard, approvals);
            }
            mapped.Dashboards.Add(dashboard);
        }
    }

    /// <summary>Records the approval server's prefix; throws when it lives under a dashboard already mapped in the scope.</summary>
    /// <param name="scope">The endpoint builder the approval server is mapped on.</param>
    /// <param name="prefix">The approval server's prefix.</param>
    public static void ApprovalServerMapped(object scope, string prefix)
    {
        var mapped = _scopes.GetValue(scope, _ => new Mapped());
        var approvals = Normalize(prefix);
        lock (mapped)
        {
            foreach (var dashboard in mapped.Dashboards)
            {
                ThrowIfUnder(dashboard, approvals);
            }
            mapped.ApprovalServers.Add(approvals);
        }
    }

    // Without its trailing slashes and with a leading one; the root is the empty string, under which every prefix lives. The route
    // parser drops the ~ of a leading ~/, so ~/ai-sentinel is /ai-sentinel.
    private static string Normalize(string prefix)
    {
        var trimmed = prefix.Trim();
        if (trimmed.StartsWith("~/", StringComparison.Ordinal))
        {
            trimmed = trimmed[1..];
        }

        trimmed = trimmed.TrimEnd('/');
        return trimmed.Length == 0 || trimmed[0] == '/' ? trimmed : "/" + trimmed;
    }

    // Routing ignores case, so /AI-Sentinel holds /ai-sentinel/approvals too.
    private static void ThrowIfUnder(string dashboard, string approvals)
    {
        var under = approvals.Equals(dashboard, StringComparison.OrdinalIgnoreCase)
            || approvals.StartsWith(dashboard + "/", StringComparison.OrdinalIgnoreCase);
        if (!under)
        {
            return;
        }

        var shown = dashboard.Length == 0 ? "/" : dashboard;
        throw new InvalidOperationException(
            $"The AI.Sentinel approval server is mapped at '{approvals}', under the prefix '{shown}' the dashboard is mapped at. " +
            "The dashboard owns the routes under its prefix: at the defaults its page GET /ai-sentinel/approvals/{id} is the approval " +
            "server's GET /ai-sentinel/approvals/{id}, and neither can be served. Give the dashboard a prefix of its own, such as " +
            $"MapAISentinel(\"/ai-sentinel/dashboard\"). The hooks call the approval server at {ApprovalServerExtensions.DefaultPathPrefix}.");
    }

    private sealed class Mapped
    {
        public List<string> Dashboards { get; } = [];

        public List<string> ApprovalServers { get; } = [];
    }
}
