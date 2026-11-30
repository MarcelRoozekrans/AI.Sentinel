using AI.Sentinel.ClaudeCode.Policy.Rego;

namespace AI.Sentinel.ClaudeCode.Resident;

/// <summary>Evaluates in the hook process. The module loads on the first evaluation unless it was loaded already; a module that
/// cannot be loaded throws, on every evaluation.</summary>
internal sealed class InProcessPolicyEvaluator : IPolicyEvaluator, IDisposable
{
    private readonly Func<IPolicyModule> _load;
    private IPolicyModule? _policy;

    public InProcessPolicyEvaluator(Func<IPolicyModule> load) => _load = load;

    public InProcessPolicyEvaluator(IPolicyModule loaded)
    {
        _policy = loaded;
        _load = () => loaded;
    }

    public string Place => OutcomeDecision.InProcess;

    public RegoDecision? Evaluate(string inputJson)
    {
        _policy ??= _load();
        return _policy.Evaluate(inputJson);
    }

    public void Dispose() => _policy?.Dispose();
}
