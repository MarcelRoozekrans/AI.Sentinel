using Xunit;

namespace AI.Sentinel.Approvals.EntraPim.Tests;

public class RetryAfterTests
{
    [Fact]
    public void DeltaSeconds_IsReadFromTheHeader()
    {
        var headers = new Dictionary<string, IEnumerable<string>>(StringComparer.Ordinal)
        {
            ["retry-after"] = ["7"],
        };

        Assert.Equal(TimeSpan.FromSeconds(7), MicrosoftGraphRoleClient.TryParseRetryAfter(headers));
    }

    [Fact]
    public void MissingOrUnparseableHeader_ReturnsNull()
    {
        Assert.Null(MicrosoftGraphRoleClient.TryParseRetryAfter(null));
        Assert.Null(MicrosoftGraphRoleClient.TryParseRetryAfter(
            new Dictionary<string, IEnumerable<string>>(StringComparer.Ordinal) { ["Retry-After"] = ["soon"] }));
    }
}
