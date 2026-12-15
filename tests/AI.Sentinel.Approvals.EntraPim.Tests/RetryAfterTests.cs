using Microsoft.Graph.Models.ODataErrors;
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

    [Fact]
    public void HttpDate_IsTheTimeUntilThatDate()
    {
        var at = DateTimeOffset.UtcNow.AddMinutes(5).ToString("R", System.Globalization.CultureInfo.InvariantCulture);
        var headers = new Dictionary<string, IEnumerable<string>>(StringComparer.Ordinal) { ["Retry-After"] = ["", at] };

        var delay = MicrosoftGraphRoleClient.TryParseRetryAfter(headers);

        Assert.NotNull(delay);
        Assert.InRange(delay!.Value, TimeSpan.FromMinutes(4), TimeSpan.FromMinutes(5));
    }

    [Fact]
    public void HttpDateInThePast_WaitsOneSecond()
    {
        var at = DateTimeOffset.UtcNow.AddMinutes(-5).ToString("R", System.Globalization.CultureInfo.InvariantCulture);
        var headers = new Dictionary<string, IEnumerable<string>>(StringComparer.Ordinal) { ["Retry-After"] = [at] };

        Assert.Equal(TimeSpan.FromSeconds(1), MicrosoftGraphRoleClient.TryParseRetryAfter(headers));
    }

    [Theory]
    [InlineData(429)]
    [InlineData(503)]
    [InlineData(504)]
    public void ThrottledODataError_IsTransientAndHonoursRetryAfter(int status)
    {
        var error = new ODataError
        {
            ResponseStatusCode = status,
            ResponseHeaders = new Dictionary<string, IEnumerable<string>>(StringComparer.Ordinal) { ["Retry-After"] = ["3"] },
        };

        Assert.True(MicrosoftGraphRoleClient.IsTransient(error, attempt: 0, out var delay));
        Assert.Equal(TimeSpan.FromSeconds(3), delay);
    }

    [Fact]
    public void ThrottledODataErrorWithoutRetryAfter_BacksOffExponentially()
    {
        var error = new ODataError { ResponseStatusCode = 429 };

        Assert.True(MicrosoftGraphRoleClient.IsTransient(error, attempt: 2, out var delay));
        Assert.Equal(TimeSpan.FromSeconds(4), delay);
    }

    [Fact]
    public void OtherODataError_IsNotTransient()
    {
        var error = new ODataError { ResponseStatusCode = 403 };

        Assert.False(MicrosoftGraphRoleClient.IsTransient(error, attempt: 0, out _));
    }

    [Fact]
    public void TransportError_IsTransient()
    {
        Assert.True(MicrosoftGraphRoleClient.IsTransient(new HttpRequestException("reset"), attempt: 1, out var delay));
        Assert.Equal(TimeSpan.FromSeconds(2), delay);
    }
}
