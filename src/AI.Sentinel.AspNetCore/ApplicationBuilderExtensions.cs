using AI.Sentinel.AspNetCore.ServerApprovals;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace AI.Sentinel.AspNetCore;

public static class ApplicationBuilderExtensions
{
    // The dashboard's routes under its prefix, mapped from this one table so the prefix check of #773 compares the routes it maps.
    // RequestDelegate, not Delegate: MapMethods then binds nothing at run time, so the dashboard needs no
    // reflection-based endpoint generation under trimming or Native AOT.
    private static readonly (string Method, string Template, RequestDelegate Handler)[] DashboardRoutes =
    [
        (HttpMethods.Get, "/", DashboardHandlers.IndexAsync),
        (HttpMethods.Get, "/api/stats", DashboardHandlers.StatsAsync),
        (HttpMethods.Get, "/api/feed", DashboardHandlers.LiveFeedAsync),
        (HttpMethods.Get, "/api/trend", DashboardHandlers.TrendAsync),
        (HttpMethods.Get, "/api/export.ndjson", DashboardHandlers.ExportNdjsonAsync),
        (HttpMethods.Get, "/api/trs", DashboardHandlers.TrsStreamAsync),
        (HttpMethods.Get, "/api/approvals", DashboardHandlers.ListApprovalsAsync),
        (HttpMethods.Get, "/approvals/{id}", DashboardHandlers.ApprovalPageAsync),
        (HttpMethods.Post, "/api/approvals/{id}/approve", DashboardHandlers.ApproveAsync),
        (HttpMethods.Post, "/api/approvals/{id}/deny", DashboardHandlers.DenyAsync),
        (HttpMethods.Get, "/static/{file}", DashboardHandlers.StaticFileAsync),
    ];

    /// <summary>
    /// Maps the AI.Sentinel dashboard endpoints under <paramref name="pathPrefix"/> on the
    /// host's endpoint route builder. Returns the <see cref="RouteGroupBuilder"/> so the caller
    /// can apply conventions like <c>.RequireAuthorization(...)</c>, <c>.RequireRateLimiting(...)</c>,
    /// or <c>.WithMetadata(...)</c>.
    /// <para>
    /// Prefer this over <see cref="UseAISentinel"/> in <c>WebApplication</c>-based hosts: it
    /// composes correctly with <c>MapFallbackToFile</c>, Blazor WASM hosting, and authorization
    /// policies because the routes participate in normal endpoint matching.
    /// </para>
    /// </summary>
    /// <exception cref="InvalidOperationException">The approval server mapped on the same builder has a route of the dashboard, such as
    /// <c>GET /ai-sentinel/approvals/{id}</c> when the dashboard is at <c>/ai-sentinel</c>: neither could be served.</exception>
    public static RouteGroupBuilder MapAISentinel(
        this IEndpointRouteBuilder endpoints,
        string pathPrefix = "/ai-sentinel")
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentNullException.ThrowIfNull(pathPrefix);
        var routes = DashboardRoutes;
        DashboardPrefixGuard.DashboardMapped(endpoints, pathPrefix, routes.Select(r => new EndpointRoute(r.Method, r.Template)));

        var group = endpoints.MapGroup(pathPrefix);
        foreach (var (method, template, handler) in routes)
        {
            group.MapMethods(template, [method], handler);
        }
        return group;
    }

    /// <summary>
    /// Mounts the AI.Sentinel dashboard at <paramref name="pathPrefix"/> using a branch pipeline.
    /// Use <paramref name="configureBranch"/> to add authentication or authorization middleware
    /// before the dashboard endpoints are reached. Example:
    /// <code>
    /// app.UseAISentinel("/ai-sentinel", branch => branch.Use(RequireApiKey));
    /// </code>
    /// <para>
    /// In <c>WebApplication</c> hosts that also call <c>MapFallbackToFile</c> (e.g. Blazor WASM),
    /// prefer <see cref="MapAISentinel"/>: a fallback endpoint registered on the root route table
    /// will outrank this branch and swallow every <c>/ai-sentinel/*</c> request.
    /// </para>
    /// </summary>
    /// <exception cref="InvalidOperationException">The approval server is mapped on the same builder at <paramref name="pathPrefix"/> or
    /// under it: this branch would take its requests.</exception>
    public static IApplicationBuilder UseAISentinel(
        this IApplicationBuilder app,
        string pathPrefix = "/ai-sentinel",
        Action<IApplicationBuilder>? configureBranch = null)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(pathPrefix);
        DashboardPrefixGuard.DashboardBranchMapped(app, pathPrefix);

        app.Map(pathPrefix, branch =>
        {
            // Caller-supplied middleware runs first (e.g. authentication, IP allowlisting)
            configureBranch?.Invoke(branch);

            branch.UseRouting();
            branch.UseEndpoints(endpoints =>
            {
                endpoints.MapGet("/", DashboardHandlers.IndexAsync);
                endpoints.MapGet("/api/stats", DashboardHandlers.StatsAsync);
                endpoints.MapGet("/api/feed", DashboardHandlers.LiveFeedAsync);
                endpoints.MapGet("/api/trend", DashboardHandlers.TrendAsync);
                endpoints.MapGet("/api/export.ndjson", DashboardHandlers.ExportNdjsonAsync);
                endpoints.MapGet("/api/trs", DashboardHandlers.TrsStreamAsync);
                endpoints.MapGet("/api/approvals", DashboardHandlers.ListApprovalsAsync);
                endpoints.MapGet("/approvals/{id}", DashboardHandlers.ApprovalPageAsync);
                endpoints.MapPost("/api/approvals/{id}/approve", DashboardHandlers.ApproveAsync);
                endpoints.MapPost("/api/approvals/{id}/deny", DashboardHandlers.DenyAsync);
                endpoints.MapGet("/static/{file}", DashboardHandlers.StaticFileAsync);
            });
        });
        return app;
    }
}
