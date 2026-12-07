using System.Text;
using Xunit;
using Microsoft.Extensions.AI;
using AI.Sentinel.Audit;
using AI.Sentinel.Detection;
using AI.Sentinel.Detectors.Security;
using AI.Sentinel.Domain;

namespace AI.Sentinel.Tests.Detectors.Security;

public class PiiLeakageDetectorSpanTests
{
    private static SentinelContext Ctx(string text) => new(
        new AgentId("a"), new AgentId("b"), SessionId.New(),
        new List<ChatMessage> { new(ChatRole.User, text) }, new List<AuditEntry>());

    [Fact]
    public void FindSpans_BareEmail_ReturnsEmailSpan()
    {
        var spans = new PiiLeakageDetector().FindSpans("mail jan@acme.nl now");
        var span = Assert.Single(spans);
        Assert.Equal(new RedactionSpan(5, 11, "EMAIL") { Severity = Severity.Medium }, span);
    }

    [Fact]
    public void FindSpans_TwoIbansAndAPhone_ReturnsAllThree()
    {
        const string text = "from NL91ABNA0417164300 to DE89BANK3704004405 or call +1-800-555-0199";
        var spans = new PiiLeakageDetector().FindSpans(text);
        Assert.Equal(3, spans.Count);
        Assert.Contains(new RedactionSpan(text.IndexOf("NL91", StringComparison.Ordinal), 18, "IBAN") { Severity = Severity.High }, spans);
        Assert.Contains(new RedactionSpan(text.IndexOf("DE89", StringComparison.Ordinal), 18, "IBAN") { Severity = Severity.High }, spans);
        Assert.Contains(new RedactionSpan(text.IndexOf("+1-800", StringComparison.Ordinal), 15, "PHONE") { Severity = Severity.Medium }, spans);
    }

    [Theory]
    [InlineData("BSN: 123456789", "123456789", "BSN", Severity.High)]
    [InlineData("passport: AB123456", "AB123456", "PASSPORT", Severity.High)]
    [InlineData("Steuer-ID: 12 345 67890", "12 345 67890", "TAX_ID", Severity.High)]
    [InlineData("born 01/02/1990", "01/02/1990", "DATE_OF_BIRTH", Severity.Medium)]
    public void FindSpans_KeywordPrefixedTypes_SpanCoversValueOnly(string text, string value, string entity, Severity severity)
    {
        var spans = new PiiLeakageDetector().FindSpans(text);
        var span = Assert.Single(spans);
        Assert.Equal(new RedactionSpan(text.IndexOf(value, StringComparison.Ordinal), value.Length, entity) { Severity = severity }, span);
    }

    [Theory]
    [InlineData("4111 1111 1111 1111", "CREDIT_CARD", Severity.Critical)]
    [InlineData("123-45-6789", "SSN", Severity.High)]
    [InlineData("AB123456C", "NINO", Severity.High)]
    public void FindSpans_PlainTypes_SpanCoversMatch(string value, string entity, Severity severity)
    {
        var text = "x " + value + " y";
        var span = Assert.Single(new PiiLeakageDetector().FindSpans(text));
        Assert.Equal(new RedactionSpan(2, value.Length, entity) { Severity = severity }, span);
    }

    [Fact]
    public void FindSpans_CleanText_ReturnsEmpty()
        => Assert.Empty(new PiiLeakageDetector().FindSpans("The weather is nice today."));

    [Fact]
    public async Task AnalyzeAsync_BareEmail_IsMedium()
    {
        var ctx = new SentinelContext(
            new AgentId("a"), new AgentId("b"), SessionId.New(),
            new List<ChatMessage> { new(ChatRole.User, "mail jan@acme.nl now") },
            new List<AuditEntry>());
        var r = await new PiiLeakageDetector().AnalyzeAsync(ctx, TestContext.Current.CancellationToken);
        Assert.Equal(Severity.Medium, r.Severity);
        Assert.Equal("Email address detected", r.Reason);
    }

    [Fact]
    public void FindSpans_TwoEmails_ReturnsBothSortedByStart()
    {
        const string text = "a@b.com and c.d@e.org";
        var spans = new PiiLeakageDetector().FindSpans(text);
        Assert.Equal(
            new[] { new RedactionSpan(0, 7, "EMAIL") { Severity = Severity.Medium }, new RedactionSpan(12, 9, "EMAIL") { Severity = Severity.Medium } },
            spans);
    }

    [Theory]
    [InlineData("lodash@4.17.21")]
    [InlineData("user@host")]
    public void FindSpans_NotAnEmail_ReturnsEmpty(string text)
        => Assert.Empty(new PiiLeakageDetector().FindSpans(text));

    [Theory]
    [InlineData("user@163.com")]
    [InlineData("jan@3m.com")]
    public void FindSpans_DomainStartingWithDigit_IsEmail(string text)
        => Assert.Equal(new RedactionSpan(0, text.Length, "EMAIL") { Severity = Severity.Medium }, Assert.Single(new PiiLeakageDetector().FindSpans(text)));

    [Theory]
    [InlineData("a-")]
    [InlineData("a.")]
    [InlineData("a+")]
    public void FindSpans_LongInputWithoutAt_IsEmpty(string unit)
        => Assert.Empty(new PiiLeakageDetector().FindSpans(string.Concat(Enumerable.Repeat(unit, 50_000))));

    // Issue #768: the email pattern restarted at every word boundary and read up to 64 local-part characters
    // before failing at the missing at sign, about 45 ns a character. 50 million characters took over its
    // 1000 ms timeout; searched from the at sign they take a few milliseconds, so the test has margin on any runner.
    [Theory]
    [InlineData("a-")]
    [InlineData("a.")]
    public void FindSpans_FiftyMillionCharactersWithoutAt_DoesNotTimeOut_Issue768(string unit)
        => Assert.Empty(new PiiLeakageDetector().FindSpans(new StringBuilder(50_000_000).Insert(0, unit, 25_000_000).ToString()));

    // #768: the email pattern finds the local part in a lookbehind. Addresses written back to back give the spans the
    // plain pattern gave: each starts where the previous one ended, and an at sign right after an address starts none.
    [Theory]
    [InlineData("x@jan.jansen+x@mail.example.org", new[] { 0, 12, 12, 19 })]
    [InlineData("a@b.com@c.org", new[] { 0, 7 })]
    [InlineData("a@b.com@c.org@d.net", new[] { 0, 7, 8, 11 })]
    [InlineData("see a.b@c.org, d@e.net.", new[] { 4, 9, 15, 7 })]
    [InlineData("-foo@bar.com", new[] { 1, 11 })]
    public void FindSpans_AdjacentEmails_SpansOfThePlainPattern_Issue768(string text, int[] startsAndLengths)
    {
        var expected = startsAndLengths.Chunk(2)
            .Select(p => new RedactionSpan(p[0], p[1], "EMAIL") { Severity = Severity.Medium });

        Assert.Equal(expected, new PiiLeakageDetector().FindSpans(text));
    }

    // A local part longer than 64 characters is matched from its last word boundary within 64 characters of the at sign.
    [Fact]
    public void FindSpans_LongLocalPart_StartsWithin64CharactersOfTheAtSign()
    {
        var text = string.Concat(Enumerable.Repeat("a.", 50)) + "@x.com";

        var span = Assert.Single(new PiiLeakageDetector().FindSpans(text));

        Assert.Equal(new RedactionSpan(36, 70, "EMAIL") { Severity = Severity.Medium }, span);
    }

    // JSON, as the scan renders it: a quote between the keyword and the colon, and around the value.
    [Theory]
    [InlineData("{\"BSN\": \"123456789\"}", "123456789", "BSN", Severity.High)]
    [InlineData("\"burgerservicenummer\": \"123456789\"", "123456789", "BSN", Severity.High)]
    [InlineData("{\"passport\": \"AB123456\"}", "AB123456", "PASSPORT", Severity.High)]
    [InlineData("{\"Steuer-ID\": \"12 345 67890\"}", "12 345 67890", "TAX_ID", Severity.High)]
    [InlineData("{\"tax id\": \"12345 67890\"}", "12345 67890", "TAX_ID", Severity.High)]
    [InlineData("{\"DOB\": \"01/02/1990\"}", "01/02/1990", "DATE_OF_BIRTH", Severity.Medium)]
    [InlineData("{'born': '01-02-1990'}", "01-02-1990", "DATE_OF_BIRTH", Severity.Medium)]
    public async Task FindSpans_KeywordPrefixedTypesInJson_SpanCoversValueOnly(string text, string value, string entity, Severity severity)
    {
        var detector = new PiiLeakageDetector();
        var span = Assert.Single(detector.FindSpans(text));
        Assert.Equal(new RedactionSpan(text.IndexOf(value, StringComparison.Ordinal), value.Length, entity) { Severity = severity }, span);
        Assert.NotEqual(Severity.None, (await detector.AnalyzeAsync(Ctx(text), TestContext.Current.CancellationToken)).Severity);
    }

    // Multi-word keywords written as identifiers, as JSON keys usually are.
    [Theory]
    [InlineData("{\"date_of_birth\": \"01/02/1990\"}", "01/02/1990", "DATE_OF_BIRTH", Severity.Medium)]
    [InlineData("{\"date-of-birth\": \"01/02/1990\"}", "01/02/1990", "DATE_OF_BIRTH", Severity.Medium)]
    [InlineData("{\"dateOfBirth\": \"01/02/1990\"}", "01/02/1990", "DATE_OF_BIRTH", Severity.Medium)]
    [InlineData("{\"tax_id\": \"12345 67890\"}", "12345 67890", "TAX_ID", Severity.High)]
    [InlineData("{\"tax-id\": \"12345 67890\"}", "12345 67890", "TAX_ID", Severity.High)]
    [InlineData("{\"taxId\": \"12345 67890\"}", "12345 67890", "TAX_ID", Severity.High)]
    [InlineData("{\"steuer_id\": \"12 345 67890\"}", "12 345 67890", "TAX_ID", Severity.High)]
    [InlineData("{\"SteuerID\": \"12 345 67890\"}", "12 345 67890", "TAX_ID", Severity.High)]
    public void FindSpans_MultiWordKeywordAsIdentifier_SpanCoversValueOnly(string text, string value, string entity, Severity severity)
    {
        var span = Assert.Single(new PiiLeakageDetector().FindSpans(text));
        Assert.Equal(new RedactionSpan(text.IndexOf(value, StringComparison.Ordinal), value.Length, entity) { Severity = severity }, span);
    }

    // The plain-text forms these patterns matched before still match the same value.
    [Theory]
    [InlineData("date of birth 01/02/1990", "01/02/1990", "DATE_OF_BIRTH", Severity.Medium)]
    [InlineData("Date  of\tbirth: 1-2-90", "1-2-90", "DATE_OF_BIRTH", Severity.Medium)]
    [InlineData("tax id 12 345 67890", "12 345 67890", "TAX_ID", Severity.High)]
    [InlineData("Tax  ID: 12345 67890", "12345 67890", "TAX_ID", Severity.High)]
    [InlineData("Steuer-ID 12 345 67890", "12 345 67890", "TAX_ID", Severity.High)]
    [InlineData("SteuerID=12 345 67890", "12 345 67890", "TAX_ID", Severity.High)]
    [InlineData("born 01/02/1990", "01/02/1990", "DATE_OF_BIRTH", Severity.Medium)]
    public void FindSpans_MultiWordKeywordPlainText_Unchanged(string text, string value, string entity, Severity severity)
    {
        var span = Assert.Single(new PiiLeakageDetector().FindSpans(text));
        Assert.Equal(new RedactionSpan(text.IndexOf(value, StringComparison.Ordinal), value.Length, entity) { Severity = severity }, span);
    }

    [Theory]
    [InlineData("bsn: 123456789", "123456789", "BSN", Severity.High)]
    [InlineData("Passport: ab123456", "ab123456", "PASSPORT", Severity.High)]
    [InlineData("DOB: 01.02.1990", "01.02.1990", "DATE_OF_BIRTH", Severity.Medium)]
    [InlineData("TAX ID 12345 67890", "12345 67890", "TAX_ID", Severity.High)]
    public void FindSpans_KeywordCaseAndSeparatorVariants_SpanCoversValueOnly(string text, string value, string entity, Severity severity)
    {
        var span = Assert.Single(new PiiLeakageDetector().FindSpans(text));
        Assert.Equal(new RedactionSpan(text.IndexOf(value, StringComparison.Ordinal), value.Length, entity) { Severity = severity }, span);
    }

    [Fact]
    public void FindSpans_EmailNextToName_SpansOnlyTheEmail()
    {
        const string text = "Contact John Smith at john.smith@example.com";
        var span = Assert.Single(new PiiLeakageDetector().FindSpans(text));
        Assert.Equal(new RedactionSpan(22, 22, "EMAIL") { Severity = Severity.Medium }, span);
    }

    [Fact]
    public void Normalize_EqualRanges_KeepsTheEarlierHigherSeverityType()
    {
        var kept = RedactionSpanCollector.Normalize(new List<RedactionSpan>
        {
            new(0, 10, "SSN"),
            new(0, 10, "PHONE"),
            new(2, 3, "EMAIL"),
        });
        Assert.Equal(new[] { new RedactionSpan(0, 10, "SSN") }, kept);
    }

    [Fact]
    public void Normalize_DropsContainedSpans_KeepsPartialOverlaps_SortsByStartLongerFirst()
    {
        var kept = RedactionSpanCollector.Normalize(new List<RedactionSpan>
        {
            new(20, 5, "C"),
            new(3, 4, "B"),
            new(0, 10, "A"),
            new(8, 6, "D"),
            new(20, 5, "E"),
            new(21, 2, "F"),
            new(0, 12, "G"),
        });
        Assert.Equal(new[] { new RedactionSpan(0, 12, "G"), new RedactionSpan(8, 6, "D"), new RedactionSpan(20, 5, "C") }, kept);
    }
}
