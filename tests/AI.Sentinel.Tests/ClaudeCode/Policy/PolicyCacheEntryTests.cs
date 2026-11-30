using System.Security.AccessControl;
using System.Security.Principal;
using AI.Sentinel.ClaudeCode.Policy.Rego;
using Xunit;

namespace AI.Sentinel.Tests.ClaudeCode.Policy;

/// <summary>A cache entry is trusted only when its own security descriptor is private, not only its directory (#712): a directory that
/// was open while another account wrote an entry, and was made private later, passes the directory check, and the entry can keep a write
/// grant for that account. On Windows the reader checks the owner and the access rules of the entry on the handle it reads from. An entry
/// that fails reads as absent for <see cref="PolicyCache.TryRead"/>, so the policy is rebuilt over it, and throws for
/// <see cref="PolicyCache.ReadFile"/>, so state that must fail closed blocks. The Windows tests run on the Windows CI leg.
/// <para>On Unix (#753) an entry is trusted when its group and others cannot write it and the user owns it. .NET reads no owner uid, so
/// setting the entry's own mode again on the read handle probes the owner: that fails unless the user owns the file or is root. The tests
/// with an entry another account owns need root rights to plant it and run in their own Linux CI step.</para></summary>
[Collection("NonParallel")]
public class PolicyCacheEntryTests : IDisposable
{
    private const string User = "S-1-5-21-1-2-3-1001";
    private const string SystemSid = "S-1-5-18";
    private const string Administrators = "S-1-5-32-544";

    private readonly string _cache = Path.Combine(Path.GetTempPath(), "sentinel-cache-entry-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        RegoPolicyTestSupport.Delete(_cache);
        RegoPolicyTestSupport.Delete(_cache + ".private");
        GC.SuppressFinalize(this);
    }

    [Theory]
    [InlineData(User)]
    [InlineData(SystemSid)]         // a file a service wrote for the user
    [InlineData(Administrators)] // the default owner of a file an elevated process of the user creates
    public void A_windows_entry_owned_by_the_user_the_system_or_the_administrators_with_only_their_rules_is_trusted(string owner)
    {
        PolicyCache.AccessRule[] rules = [new(true, User), new(true, SystemSid), new(true, Administrators), new(false, "S-1-1-0"), new(true, null)];

        Assert.True(PolicyCache.IsTrustedEntry(owner, User, rules));
        Assert.True(PolicyCache.IsTrustedEntry(owner.ToLowerInvariant(), User, rules));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("S-1-5-21-1-2-3-1002")] // another account wrote it
    [InlineData("S-1-5-32-545")]        // Users
    [InlineData("S-1-1-0")]             // Everyone
    public void A_windows_entry_owned_by_anyone_else_is_not_trusted(string? owner)
    {
        Assert.False(PolicyCache.IsTrustedEntry(owner, User, [new(true, User)]));
    }

    [Theory]
    [InlineData("S-1-1-0")]
    [InlineData("S-1-5-32-545")]
    [InlineData("S-1-5-11")]
    [InlineData("S-1-5-21-1-2-3-1002")]
    public void A_windows_entry_that_allows_anyone_else_is_not_trusted_even_when_the_user_owns_it(string other)
    {
        Assert.False(PolicyCache.IsTrustedEntry(User, User, [new(true, User), new(true, other)]));
    }

    [Fact]
    public void Without_a_user_sid_no_windows_directory_is_private_and_no_entry_is_trusted()
    {
        Assert.False(PolicyCache.IsPrivate(User, null, [new(true, User)]));
        Assert.False(PolicyCache.IsTrustedEntry(User, null, [new(true, User)]));
    }

    [Fact]
    public void A_windows_identity_that_is_missing_or_not_a_sid_has_no_sid()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        Assert.Null(PolicyCache.SidOf(null));
        Assert.Null(PolicyCache.SidOf(new NTAccount("someone")));
        Assert.Equal("S-1-5-32-545", PolicyCache.SidOf(UsersSid()));
    }

    [Fact]
    public void A_windows_cache_directory_is_created_with_its_missing_parents_and_kept_when_it_exists()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var nested = Path.Combine(_cache, "parent", "cache");

        Assert.Equal(nested, PolicyCache.Prepare(nested));
        Assert.Equal(nested, PolicyCache.Prepare(nested));
    }

    [Fact]
    public void An_entry_the_user_wrote_in_the_private_directory_reads_back()
    {
        var dir = PolicyCache.Prepare(_cache);
        var path = Path.Combine(dir, "entry.cwasm");
        PolicyCache.Write(path, [4, 5, 6]);

        Assert.Equal([4, 5, 6], PolicyCache.TryRead(path));
        Assert.NotNull(PolicyCache.ReadFile(path));
    }

    [Fact]
    public void A_windows_entry_that_grants_another_account_write_reads_as_absent_and_is_replaced_by_the_next_write()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var dir = PolicyCache.Prepare(_cache);
        var path = Path.Combine(dir, "planted.cwasm");
        PolicyCache.Write(path, [1, 2, 3]);
        GrantUsersWrite(path);

        Assert.Null(PolicyCache.TryRead(path));

        PolicyCache.Write(path, [7, 8, 9]);

        Assert.Equal([7, 8, 9], PolicyCache.TryRead(path));
        Assert.False(HasRuleForUsers(path));
    }

    [Fact]
    public void A_windows_entry_that_grants_another_account_write_throws_for_a_reader_that_must_fail_closed()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var dir = PolicyCache.Prepare(_cache);
        var path = Path.Combine(dir, "nodes.json");
        PolicyCache.Write(path, [1, 2, 3]);
        GrantUsersWrite(path);

        var e = Assert.Throws<UnauthorizedAccessException>(() => PolicyCache.ReadFile(path));
        Assert.Contains(path, e.Message, StringComparison.Ordinal);
    }

    private const UnixFileMode Private = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode Readable = Private | UnixFileMode.GroupRead | UnixFileMode.OtherRead;

    [Theory]
    [InlineData(Private)]
    [InlineData(Readable)]
    [InlineData(Readable | UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute)]
    public void A_unix_entry_the_user_owns_that_no_one_else_can_write_is_trusted(UnixFileMode mode)
    {
        var probes = 0;

        Assert.True(PolicyCache.IsTrustedEntry(mode, () => probes++));
        Assert.Equal(1, probes);
    }

    [Theory]
    [InlineData(Readable | UnixFileMode.GroupWrite)]
    [InlineData(Readable | UnixFileMode.OtherWrite)]
    [InlineData(Private | UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)]
    public void A_unix_entry_its_group_or_others_can_write_is_not_trusted_whoever_owns_it(UnixFileMode mode)
    {
        Assert.False(PolicyCache.IsTrustedEntry(mode, () => { }));
    }

    [Fact]
    public void A_unix_entry_whose_ownership_probe_is_refused_is_owned_by_another_account_and_not_trusted()
    {
        Assert.False(PolicyCache.IsTrustedEntry(Readable, () => throw new UnauthorizedAccessException("EPERM")));
    }

    [Fact]
    public void Any_other_failure_of_the_ownership_probe_is_thrown_not_read_as_an_answer()
    {
        var e = Assert.Throws<IOException>(() => PolicyCache.IsTrustedEntry(Readable, () => throw new IOException("read-only file system")));
        Assert.Equal("read-only file system", e.Message);
    }

    [Fact]
    public void A_unix_entry_is_written_readable_and_writable_by_the_user_alone_whatever_the_umask()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var path = Path.Combine(PolicyCache.Prepare(_cache), "entry.cwasm");
        PolicyCache.Write(path, [1, 2, 3]);

        Assert.Equal(Private, File.GetUnixFileMode(path) & ~UnixFileMode.UserExecute);
    }

    [Fact]
    public void A_unix_entry_its_group_can_write_reads_as_absent_throws_for_a_reader_that_must_fail_closed_and_is_replaced_by_the_next_write()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var path = Path.Combine(PolicyCache.Prepare(_cache), "nodes.json");
        PolicyCache.Write(path, [1, 2, 3]);
        File.SetUnixFileMode(path, Readable | UnixFileMode.GroupWrite);

        Assert.Null(PolicyCache.TryRead(path));
        var e = Assert.Throws<UnauthorizedAccessException>(() => PolicyCache.ReadFile(path));
        Assert.Contains(path, e.Message, StringComparison.Ordinal);

        PolicyCache.Write(path, [7, 8, 9]);

        Assert.Equal([7, 8, 9], PolicyCache.TryRead(path));
    }

    // Runs in the Linux CI step that sets RegoPolicyTestSupport.OtherAccountVariable; elsewhere it does nothing. A readable entry is
    // caught by the ownership probe, an owner-only one already by the open.
    [Theory]
    [InlineData(Readable)]
    [InlineData(Private)]
    public void An_entry_owned_by_another_unix_account_reads_as_absent_throws_for_a_reader_that_must_fail_closed_and_is_replaced(UnixFileMode mode)
    {
        var path = Path.Combine(PolicyCache.Prepare(_cache), "planted.cwasm");
        PolicyCache.Write(path, [1, 2, 3]);
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        File.SetUnixFileMode(path, mode);
        if (!RegoPolicyTestSupport.TryGiveToAnotherAccount(path))
        {
            return;
        }

        Assert.Null(PolicyCache.TryRead(path));
        var e = Assert.Throws<UnauthorizedAccessException>(() => PolicyCache.ReadFile(path));
        Assert.Contains(path, e.Message, StringComparison.Ordinal);

        PolicyCache.Write(path, [7, 8, 9]);

        Assert.Equal([7, 8, 9], PolicyCache.TryRead(path));
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void GrantUsersWrite(string path)
    {
        var info = new FileInfo(path);
        var security = info.GetAccessControl();
        security.AddAccessRule(new FileSystemAccessRule(UsersSid(), FileSystemRights.Write, AccessControlType.Allow));
        info.SetAccessControl(security);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static bool HasRuleForUsers(string path) =>
        new FileInfo(path).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .Any(rule => rule.IdentityReference.Equals(UsersSid()));

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static SecurityIdentifier UsersSid() => new(WellKnownSidType.BuiltinUsersSid, null);
}
