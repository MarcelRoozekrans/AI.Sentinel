using AI.Sentinel.ClaudeCode.Policy.Rego;

namespace AI.Sentinel.Policy.Rego;

/// <summary>The Rego engine: loads a folder with <see cref="RegoPolicy.Load"/>, compiling it with <paramref name="compilers"/>, tried in order.</summary>
internal sealed class RegoPolicyEngine(IReadOnlyList<IRegoCompiler> compilers) : IPolicyEngine
{
    /// <summary>The engine of a hook process, with <see cref="RegoPolicy.HookCompilers"/>.</summary>
    public static RegoPolicyEngine ForHook() => new(RegoPolicy.HookCompilers());

    /// <summary>The engine of a process that is not a hook executable, and so cannot start itself to compile, with
    /// <see cref="RegoPolicy.DefaultCompilers"/>.</summary>
    public static RegoPolicyEngine Default() => new(RegoPolicy.DefaultCompilers());

    public IPolicyModule Load(string folder, string cacheDirectory) => RegoPolicy.Load(folder, cacheDirectory, compilers);
}
