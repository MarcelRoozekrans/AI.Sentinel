namespace AI.Sentinel.Profiles;

/// <summary>The outcome of <see cref="ProfileVerifier.Verify"/>: the accepted profile, or the reason it was refused.</summary>
internal sealed class ProfileVerification
{
    private ProfileVerification(
        PolicyProfile? profile, ProfileRejection rejection, byte[]? endorsedKey, string? failMode = null, PolicyProfile? expiredProfile = null)
    {
        ExpiredProfile = expiredProfile;
        FailMode = failMode;
        Profile = profile;
        Rejection = rejection;
        EndorsedKey = endorsedKey;
    }

    /// <summary>
    /// The public key that signed, when it was not pinned and a pinned key endorsed it. The caller adds it with
    /// <see cref="PinnedProfileKeys.With"/>, so later profiles verify without the endorsement.
    /// </summary>
    public byte[]? EndorsedKey { get; }

    /// <summary>The <c>fail_mode</c> of a profile that was refused only because it expired: its signature checked out, so what it says
    /// can still be trusted, and it decides what the hook does until a fresh profile arrives. <see langword="null"/> for any other
    /// refusal and for an accepted profile, whose <see cref="Profile"/> carries it.</summary>
    public string? FailMode { get; }

    /// <summary>The profile that was refused only because it expired: its signature, organisation and repository checked out. Only the
    /// organisation's deny rules in it may still be used, as the organisation floor (ADR-108, #740); it never allows or loosens anything.
    /// <see langword="null"/> for any other outcome.</summary>
    public PolicyProfile? ExpiredProfile { get; }

    /// <summary>The profile, only when it was accepted.</summary>
    public PolicyProfile? Profile { get; }

    /// <summary><see cref="ProfileRejection.None"/> when accepted.</summary>
    public ProfileRejection Rejection { get; }

    /// <summary>True when the profile may be enforced.</summary>
    public bool IsAccepted => Rejection == ProfileRejection.None;

    internal static ProfileVerification Accepted(PolicyProfile profile, byte[]? endorsedKey = null) =>
        new(profile, ProfileRejection.None, endorsedKey);

    internal static ProfileVerification Rejected(ProfileRejection reason, string? failMode = null) => new(null, reason, null, failMode);

    internal static ProfileVerification Expired(PolicyProfile profile) =>
        new(null, ProfileRejection.Expired, null, profile.FailMode, profile);
}
