using System.Runtime.CompilerServices;

namespace AI.Sentinel.AspNetCore.ServerApprovals;

/// <summary>
/// Fails the host while it maps, when the approval server's routes would live under the dashboard's prefix (#773). At the defaults the
/// dashboard's page <c>GET /ai-sentinel/approvals/{id}</c> is the same route as the approval server's, which throws an ambiguous match
/// on every read of a request, and the branch of <c>UseAISentinel</c> takes every request under its prefix.
/// </summary>
/// <remarks>The prefixes are recorded per host, keyed by its service provider, so the check holds in either mapping order and for
/// <c>MapAISentinel</c>, <c>UseAISentinel</c> and <c>UseEndpoints</c> alike. A mapping inside a route group is not compared: the group's
/// own prefix is not visible to it. Neither is the path of an <c>app.Map</c> branch, so a mapping inside one is compared as if it were
/// at the root.</remarks>
internal static class DashboardPrefixGuard
{
    private static readonly ConditionalWeakTable<IServiceProvider, Mapped> _hosts = new();

    /// <summary>Records the dashboard's prefix; throws when an approval server already mapped on the host lives under it.</summary>
    public static void DashboardMapped(IServiceProvider host, string prefix)
    {
        var mapped = _hosts.GetValue(host, _ => new Mapped());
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

    /// <summary>Records the approval server's prefix; throws when it lives under a dashboard already mapped on the host.</summary>
    public static void ApprovalServerMapped(IServiceProvider host, string prefix)
    {
        var mapped = _hosts.GetValue(host, _ => new Mapped());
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

    // Without its trailing slashes and with a leading one; the root is the empty string, under which every prefix lives.
    private static string Normalize(string prefix)
    {
        var trimmed = prefix.Trim().TrimEnd('/');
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
