namespace AI.Sentinel.ClaudeCode.SignIn;

/// <summary>
/// Resolves an endpoint of the server against the configured server address, the same way for every client (#738). A path on the
/// address, such as a reverse proxy prefix in <c>https://host/sentinel/</c>, is kept: the endpoint lands under it, never at the root.
/// </summary>
internal static class ServerEndpoints
{
    /// <summary>The server address with a trailing slash, so a relative path added to it keeps the address's own path.</summary>
    public static Uri BaseAddress(Uri server)
    {
        ArgumentNullException.ThrowIfNull(server);
        return server.AbsoluteUri.EndsWith('/') ? server : new Uri(server.AbsoluteUri + "/");
    }

    /// <summary>The endpoint at <paramref name="path"/> under <paramref name="server"/>; a leading slash on the path does not make it
    /// absolute. The path may carry a query.</summary>
    public static Uri Resolve(Uri server, string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        return new Uri(BaseAddress(server), path.TrimStart('/'));
    }
}
