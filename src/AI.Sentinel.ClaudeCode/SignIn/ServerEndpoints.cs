namespace AI.Sentinel.ClaudeCode.SignIn;

/// <summary>
/// Resolves an endpoint of the server against the configured server address, the same way for every client (#738). A path on the
/// address, such as a reverse proxy prefix in <c>https://host/sentinel/</c>, is kept: the endpoint lands under it, never at the root.
/// </summary>
internal static class ServerEndpoints
{
    /// <summary>The server address with a trailing slash on its path, so a relative path added to it keeps the address's own path.
    /// The slash goes on the path, never after a query or a fragment.</summary>
    public static Uri BaseAddress(Uri server)
    {
        ArgumentNullException.ThrowIfNull(server);
        if (server.AbsolutePath.EndsWith('/'))
        {
            return server;
        }

        var builder = new UriBuilder(server);
        builder.Path += "/";
        return builder.Uri;
    }

    /// <summary>The endpoint at <paramref name="path"/> under <paramref name="server"/>; a leading slash on the path does not make it
    /// absolute. The path may carry a query.</summary>
    public static Uri Resolve(Uri server, string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        return new Uri(BaseAddress(server), path.TrimStart('/'));
    }
}
