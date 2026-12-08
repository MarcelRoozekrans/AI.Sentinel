namespace AI.Sentinel.AspNetCore.ServerApprovals;

/// <summary>An endpoint's method and route template under its group's prefix.</summary>
/// <param name="Method">The HTTP method.</param>
/// <param name="Template">The route template under the group's prefix.</param>
internal readonly record struct EndpointRoute(string Method, string Template);
