using AI.Sentinel.ClaudeCode.Policy.Rego;
using AI.Sentinel.ClaudeCode.Resident;
using AI.Sentinel.Profiles;

namespace AI.Sentinel.ClaudeCode.Policy.Repository;

/// <summary>
/// The policies from the signed profiles in the state folder, checked as <see cref="ProfileDecider"/> checks them. The organisation's
/// top-level rules are the profile issued for <see cref="OrganisationRepository"/>; a node's bundle is the profile issued for the
/// repository it owns. A profile that fails its check is not used. A profile that passes is evaluated by the resident process first,
/// which keeps its module warm, and in this process when that gives no answer (#729). A module that fails while it runs, in either
/// place, throws <see cref="PolicyBundleException"/>; one that failed in the resident process is not run again here (ADR-237, #716).
/// </summary>
internal sealed class CachedNodePolicies(
    ResidentState state, PinnedProfileKeys pinned, string organisation, Func<DateTimeOffset> now, string cacheDirectory,
    IPolicyEngine engine, IResidentProfiles? resident = null) : INodePolicies
{
    /// <summary>The repository value of the profile that holds the organisation's top-level rules.</summary>
    public const string OrganisationRepository = "*";

    // Checked once per repository: one hook call judges one call, and the fail mode and the decision must read the same profile.
    private readonly Dictionary<string, ProfileVerification?> _checked = new(StringComparer.Ordinal);

    /// <summary>The cache slot of the profile of <paramref name="repository"/>.</summary>
    public static string SlotOf(string repository) =>
        Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(repository)))[..16];

    public RegoDecision? Organisation(string inputJson) => Decide(OrganisationRepository, inputJson);

    public RegoDecision? ForRepository(string repository, string inputJson) => Decide(repository, inputJson);

    /// <summary>The <c>severity_defaults</c> of the cached profile of <paramref name="repository"/>, when it passes its check; a profile
    /// that fails it sets nothing, as its module decides nothing.</summary>
    public IReadOnlyDictionary<string, string>? SeverityDefaults(string repository) =>
        Verification(repository) is { IsAccepted: true, Profile: { } profile } ? profile.SeverityDefaults : null;

    /// <summary>The check of the cached profile of <paramref name="repository"/>; <see langword="null"/> when none is cached.</summary>
    public ProfileVerification? Verification(string repository)
    {
        if (!_checked.TryGetValue(repository, out var verification))
        {
            verification = state.ReadProfile(pinned, organisation, repository, now(), SlotOf(repository));
            _checked[repository] = verification;
        }

        return verification;
    }

    private RegoDecision? Decide(string repository, string inputJson)
    {
        var verification = Verification(repository);
        if (verification is { IsAccepted: true, Profile: { } profile })
        {
            return Evaluate(repository, profile, inputJson);
        }

        // The organisation floor wins over the fail mode (ADR-108, an amendment to ADR-237, #740): the deny rules of an expired
        // organisation profile whose signature checked out still deny. Nothing else of it is used, so it never allows or loosens, and
        // the fail mode decides what those rules leave undecided. A node's expired bundle, or a profile that fails its check, decides nothing.
        if (string.Equals(repository, OrganisationRepository, StringComparison.Ordinal) && verification is { ExpiredProfile: { } expired })
        {
            return Evaluate(repository, expired, inputJson) is { Outcome: DecisionOutcome.Deny } denied ? denied with { SeverityActions = null } : null;
        }

        return null;
    }

    private RegoDecision? Evaluate(string repository, PolicyProfile profile, string inputJson) =>
        resident?.Evaluate(repository, ProfileDecider.ModuleHashOf(profile.Module), inputJson)
            ?? ProfileDecider.Evaluate(state, profile, inputJson, cacheDirectory, engine);
}
