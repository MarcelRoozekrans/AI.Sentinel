using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

namespace AI.Sentinel.ClaudeCode.Policy.Rego;

/// <summary>
/// The compiled forms of a policy on disk: the WebAssembly module and the native code Wasmtime made from it. The native code
/// is loaded and run, so the directory is per user and owner-only, never the shared temp directory, and every file starts
/// with the sha256 digest of the rest. A reader checks the digest on the bytes it read, so the checked bytes are the loaded
/// bytes, and a file that is missing, short, damaged or half written reads as absent. A file is written whole under another
/// name and then moved, so a hook process that starts while another one writes sees the old file or the new one.
/// </summary>
/// <remarks>
/// The digest guards against damage and against a partly written file. It does not stop someone who can write to the
/// directory, because that person can write the digest too. The owner-only directory is what keeps other users out. A
/// directory that already exists and is open to others is not trusted: its entries could have been written by them. It is left
/// alone and a private sibling is used instead, where the policy is compiled again. The entries are never deleted, because
/// removing them in place would leave a window in which another hook could load one.
/// <para>A private directory is not enough on Windows: one that was open while another account wrote an entry, and was made private
/// later, passes its check, and the entry keeps that account as its owner or keeps an explicit grant for it (#712). Each entry is
/// therefore checked too, on the handle its bytes are read from, see <see cref="IsTrustedEntry(string?, string?, IEnumerable{AccessRule})"/>.</para>
/// <para>The same holds on Unix (#753): a directory made private later still holds the entries another account wrote while it was open.
/// An entry is trusted only when the user owns it and its group and others cannot write it, see
/// <see cref="IsTrustedEntry(UnixFileMode, Action)"/>. Entries are written readable and writable by the user alone, whatever the umask.</para>
/// </remarks>
internal static class PolicyCache
{
    private const int DigestLength = 32;
    private const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    /// <summary>The cache directory: <c>SENTINEL_HOOK_POLICY_CACHE_DIR</c> when set, otherwise one under the user's local
    /// application data.</summary>
    public static string DefaultDirectory(IReadOnlyDictionary<string, string?> env)
    {
        ArgumentNullException.ThrowIfNull(env);
        if (env.TryGetValue("SENTINEL_HOOK_POLICY_CACHE_DIR", out var configured) && !string.IsNullOrWhiteSpace(configured))
        {
            return configured;
        }

        var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrEmpty(baseDir))
        {
            baseDir = Path.Combine(Path.GetTempPath(), "ai-sentinel-" + Environment.UserName);
        }

        return Path.Combine(baseDir, "ai-sentinel", "policy-cache");
    }

    /// <summary>The directory the cache uses, private to the user: mode 700 on Unix, a protected ACL on Windows. A
    /// directory that is missing is created private, in one step. One that exists and is private is used. One that exists and
    /// is open to others is never used, changed or emptied: its entries could have been written by them, and tightening it
    /// would leave them there. The cache moves to a sibling named <c>&lt;dir&gt;.private</c>, created private in one step, and
    /// stays there, also after the open directory is later made private. A sibling that exists and is not private throws.</summary>
    /// <remarks>Every step is an atomic creation or a check of a directory that only its owner can change, so processes that
    /// start together reach the same directory and none of them reads an entry from a directory that was ever open. No lock
    /// and no purge are needed.</remarks>
    public static string Prepare(string dir)
    {
        ArgumentException.ThrowIfNullOrEmpty(dir);
        var sibling = Path.TrimEndingDirectorySeparator(dir) + ".private";
        if (!Directory.Exists(sibling))
        {
            CreatePrivate(dir);
            if (IsPrivate(dir))
            {
                return dir;
            }
        }

        CreatePrivate(sibling);
        return IsPrivate(sibling)
            ? sibling
            : throw new UnauthorizedAccessException($"the policy cache directory '{sibling}' exists and is open to other users");
    }

    private static void CreatePrivate(string dir)
    {
        if (OperatingSystem.IsWindows())
        {
            CreatePrivateWindows(dir);
            return;
        }

        Directory.CreateDirectory(dir, OwnerOnly);
    }

    private static bool IsPrivate(string dir)
    {
        if (OperatingSystem.IsWindows())
        {
            return IsPrivateWindows(dir);
        }

        return (File.GetUnixFileMode(dir) & ~OwnerOnly) == UnixFileMode.None;
    }

    [SupportedOSPlatform("windows")]
    private static void CreatePrivateWindows(string dir)
    {
        var user = WindowsIdentity.GetCurrent().User ?? throw new InvalidOperationException("the current Windows user has no SID");
        var info = new DirectoryInfo(dir);
        if (info.Exists)
        {
            return;
        }

        if (info.Parent is { Exists: false } parent)
        {
            Directory.CreateDirectory(parent.FullName);
        }

        try
        {
            info.Create(PrivateSecurity(user));
        }
        catch (IOException) when (Directory.Exists(dir))
        {
            // Another hook created it first, with the same private ACL or another one, which IsPrivate checks.
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool IsPrivateWindows(string dir)
    {
        var security = new DirectoryInfo(dir).GetAccessControl();
        return IsPrivate(SidOf(security.GetOwner(typeof(SecurityIdentifier))), SidOf(WindowsIdentity.GetCurrent().User), RulesOf(security));
    }

    [SupportedOSPlatform("windows")]
    private static bool IsTrustedEntryWindows(FileStream entry)
    {
        var security = entry.GetAccessControl();
        return IsTrustedEntry(SidOf(security.GetOwner(typeof(SecurityIdentifier))), SidOf(WindowsIdentity.GetCurrent().User), RulesOf(security));
    }

    /// <summary>The SID of an identity, or <see langword="null"/> when there is none or it is not a SID: a descriptor without an owner,
    /// or a token without a user. The checks read a missing SID as not trusted.</summary>
    [SupportedOSPlatform("windows")]
    internal static string? SidOf(IdentityReference? identity) => (identity as SecurityIdentifier)?.Value;

    [SupportedOSPlatform("windows")]
    private static IEnumerable<AccessRule> RulesOf(FileSystemSecurity security) =>
        security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .Select(rule => new AccessRule(rule.AccessControlType == AccessControlType.Allow, SidOf(rule.IdentityReference)));

    // Full control for the user alone, inherited by what is created inside, and nothing inherited from the parent.
    [SupportedOSPlatform("windows")]
    private static DirectorySecurity PrivateSecurity(SecurityIdentifier user)
    {
        var security = new DirectorySecurity();
        security.SetOwner(user);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(
            user, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None, AccessControlType.Allow));
        return security;
    }

    /// <summary>One access rule of a Windows ACL: whether it allows, and the SID it is for, <see langword="null"/> when the
    /// identity is not a SID.</summary>
    internal readonly record struct AccessRule(bool Allows, string? Sid);

    private const string LocalSystemSid = "S-1-5-18";
    private const string AdministratorsSid = "S-1-5-32-544";

    /// <summary>Whether a Windows ACL is private to <paramref name="userSid"/>: owned by the user, and no one but the user,
    /// the system and the administrators is allowed anything. A deny rule never opens a directory. Without a user SID nothing is private.</summary>
    internal static bool IsPrivate(string? ownerSid, string? userSid, IEnumerable<AccessRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        return userSid is not null && string.Equals(ownerSid, userSid, StringComparison.OrdinalIgnoreCase) && AllowsOnlyTrusted(rules, userSid);
    }

    /// <summary>Whether a Windows cache entry can be trusted: owned by the user, the system or the administrators, and no one else is
    /// allowed anything, as <see cref="IsPrivate(string?, string?, IEnumerable{AccessRule})"/> asks of the directory. The owner may be
    /// the system or the administrators because a file an elevated process creates is owned by the administrators by default, and both
    /// are trusted by the access rules already; another account can only make itself the owner.</summary>
    internal static bool IsTrustedEntry(string? ownerSid, string? userSid, IEnumerable<AccessRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        return userSid is not null && ownerSid is not null && IsTrusted(ownerSid, userSid) && AllowsOnlyTrusted(rules, userSid);
    }

    /// <summary>Whether a Unix cache entry with <paramref name="mode"/> can be trusted: its group and others cannot write it, and
    /// <paramref name="probe"/> shows that the user owns it. .NET reads no owner uid, so the probe sets the entry's own mode again on the
    /// read handle, which the system refuses unless the user owns the file or is root; root is trusted anyway. A refused probe means
    /// another account owns the entry. Any other failure of the probe is thrown, so the reader fails instead of guessing.</summary>
    internal static bool IsTrustedEntry(UnixFileMode mode, Action probe)
    {
        ArgumentNullException.ThrowIfNull(probe);
        if ((mode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != UnixFileMode.None)
        {
            return false;
        }

        try
        {
            probe();
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    [UnsupportedOSPlatform("windows")]
    private static bool IsTrustedEntryUnix(FileStream entry)
    {
        var handle = entry.SafeFileHandle;
        var mode = File.GetUnixFileMode(handle);
        return IsTrustedEntry(mode, () => File.SetUnixFileMode(handle, mode));
    }

    private static bool AllowsOnlyTrusted(IEnumerable<AccessRule> rules, string userSid) =>
        rules.All(rule => !rule.Allows || rule.Sid is null || IsTrusted(rule.Sid, userSid));

    private static bool IsTrusted(string sid, string userSid) =>
        string.Equals(sid, userSid, StringComparison.OrdinalIgnoreCase)
        || string.Equals(sid, LocalSystemSid, StringComparison.OrdinalIgnoreCase)
        || string.Equals(sid, AdministratorsSid, StringComparison.OrdinalIgnoreCase);

    /// <summary>Writes <paramref name="payload"/> with its digest in front, whole, under a temporary name first. On Unix the file is
    /// readable and writable by the user alone, so a umask that lets the group write does not make the entry untrusted.</summary>
    public static void Write(string path, byte[] payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        var bytes = new byte[DigestLength + payload.Length];
        SHA256.HashData(payload, bytes);
        payload.CopyTo(bytes, DigestLength);
        var temp = $"{path}.{Environment.ProcessId}.{Guid.NewGuid():N}.tmp";
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            using (var stream = new FileStream(temp, options))
            {
                stream.Write(bytes);
            }

            File.Move(temp, path, overwrite: true);
        }
        finally
        {
            File.Delete(temp);
        }
    }

    /// <summary>The payload of the file, or <see langword="null"/> when the file is missing, cannot be opened, is not trusted or does not
    /// match its digest.
    /// An entry that is not trusted reads as absent, so the caller builds it again and <see cref="Write"/> replaces it with one made in
    /// the private directory.</summary>
    public static byte[]? TryRead(string path) => Read(path, untrustedIsAbsent: true) is { } bytes ? Verify(bytes) : null;

    /// <summary>The bytes of the file, or <see langword="null"/> when the file is missing. Any other failure to read it throws, so a
    /// caller can tell a file that is not there from one it cannot read.</summary>
    /// <exception cref="UnauthorizedAccessException">The file is owned by or open to another account, see
    /// <see cref="IsTrustedEntry(string?, string?, IEnumerable{AccessRule})"/> on Windows and
    /// <see cref="IsTrustedEntry(UnixFileMode, Action)"/> on Unix.</exception>
    public static byte[]? ReadFile(string path) => Read(path, untrustedIsAbsent: false);

    private static byte[]? Read(string path, bool untrustedIsAbsent)
    {
        FileStream stream;
        try
        {
            // Shared for reading only, as File.ReadAllBytes: the open fails while anyone holds the file open for writing, and no one can
            // open it for writing until it is closed, so the descriptor checked and the bytes read belong to the same file.
            stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
        catch (UnauthorizedAccessException) when (untrustedIsAbsent)
        {
            // An entry the user may not even open, such as one another account wrote owner-only (#753), is not trusted either.
            return null;
        }

        using (stream)
        {
            if (!(OperatingSystem.IsWindows() ? IsTrustedEntryWindows(stream) : IsTrustedEntryUnix(stream)))
            {
                return untrustedIsAbsent ? null : throw new UnauthorizedAccessException($"the file '{path}' is owned by or open to another account");
            }

            using var bytes = new MemoryStream();
            stream.CopyTo(bytes);
            return bytes.ToArray();
        }
    }

    /// <summary>The payload of <paramref name="bytes"/>, or <see langword="null"/> when they do not match their digest.</summary>
    public static byte[]? Verify(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        if (bytes.Length < DigestLength)
        {
            return null;
        }

        var payload = bytes.AsSpan(DigestLength);
        return CryptographicOperations.FixedTimeEquals(SHA256.HashData(payload), bytes.AsSpan(0, DigestLength))
            ? payload.ToArray()
            : null;
    }
}
