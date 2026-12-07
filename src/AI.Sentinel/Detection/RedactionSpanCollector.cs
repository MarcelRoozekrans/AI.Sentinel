using System.Text.RegularExpressions;
using AI.Sentinel.Domain;

namespace AI.Sentinel.Detection;

/// <summary>Shared helpers for <see cref="IRedactingDetector"/> implementations built from per-type regexes.</summary>
internal static class RedactionSpanCollector
{
    // Keyword-prefixed patterns name their value group, so the span excludes the keyword. Spans over the
    // current call's own placeholders are dropped by the redaction session, which knows which it minted.
    internal static void Collect(Regex pattern, string entityType, string text, List<RedactionSpan> spans,
        Severity? severity = null)
    {
        var previousEnd = 0;
        foreach (Match m in pattern.Matches(text))
        {
            if (Target(m, previousEnd) is not var (index, length))
            {
                continue;
            }
            spans.Add(new RedactionSpan(index, length, entityType) { Severity = severity });
            previousEnd = index + length;
        }
    }

    /// <summary>
    /// True when <paramref name="pattern"/> matches <paramref name="text"/> with a value that is not one of
    /// <paramref name="placeholders"/>: `api_key=[API_KEY_1_k3f9x2]` is what a redacted request looks like, and
    /// flagging it would block the very text redaction produced. Only the placeholders in
    /// <paramref name="placeholders"/> are exempt, so a real secret shaped like one still matches.
    /// </summary>
    internal static bool HasMatch(Regex pattern, string text, IReadOnlySet<string> placeholders)
    {
        var previousEnd = 0;
        foreach (Match m in pattern.Matches(text))
        {
            if (Target(m, previousEnd) is not var (index, length))
            {
                continue;
            }
            if (PlaceholderAt(text, index, length) is not { } token || !placeholders.Contains(token))
            {
                return true;
            }
            previousEnd = index + length;
        }
        return false;
    }

    /// <summary>
    /// The range a match stands for: its <c>value</c> group when it has one, so a keyword is not part of it; else the match,
    /// extended back over its <c>lead</c> group when it has one; null when that leaves nothing before the match.
    /// </summary>
    /// <remarks>
    /// A <c>lead</c> group is captured in a lookbehind, such as the local part before an email address's at sign: the engine
    /// then starts its search at the at sign, so the scan is one pass, instead of starting at every word boundary of a
    /// run without one (#768). A lookbehind can look into the previous match, where a pattern without one would have
    /// resumed, so the lead is clipped to start at <paramref name="previousEnd"/>, and a match with no lead left is
    /// skipped, as such a pattern would have found none there.
    /// </remarks>
    private static (int Index, int Length)? Target(Match m, int previousEnd)
    {
        var value = m.Groups["value"];
        if (value.Success)
        {
            return (value.Index, value.Length);
        }

        var lead = m.Groups["lead"];
        if (!lead.Success)
        {
            return (m.Index, m.Length);
        }

        var start = Math.Max(lead.Index, previousEnd);
        return start < m.Index ? (start, m.Index + m.Length - start) : null;
    }

    /// <summary>
    /// The placeholder, with its brackets, when the matched value is one of the form <c>[TYPE_n_tag]</c>, either
    /// including its brackets or sitting directly between them; otherwise null.
    /// </summary>
    internal static string? PlaceholderAt(string text, int index, int length)
    {
        var value = text.AsSpan(index, length);
        if (value.Length >= 2 && value[0] == '[' && value[^1] == ']')
        {
            return PlaceholderFormat.IsInner(value[1..^1]) ? value.ToString() : null;
        }

        return index > 0 && text[index - 1] == '['
            && index + length < text.Length && text[index + length] == ']'
            && PlaceholderFormat.IsInner(value)
            ? text.Substring(index - 1, length + 2)
            : null;
    }

    /// <summary>
    /// Drops every span contained in another and sorts the rest by Start ascending, longer first on equal
    /// starts. For equal ranges the earlier list entry wins, so callers pass spans in priority order.
    /// </summary>
    /// <remarks>
    /// Runs in O(k log k) for k spans: after sorting by start, then length descending, then list position, a
    /// span is contained exactly when an earlier span in that order ends at or after it. Comparing every pair
    /// instead made adversarial input with thousands of matches quadratic.
    /// </remarks>
    internal static List<RedactionSpan> Normalize(List<RedactionSpan> spans)
    {
        var order = new int[spans.Count];
        for (var i = 0; i < order.Length; i++)
        {
            order[i] = i;
        }

        Array.Sort(order, (a, b) =>
        {
            var x = spans[a];
            var y = spans[b];
            if (x.Start != y.Start) return x.Start.CompareTo(y.Start);
            if (x.Length != y.Length) return y.Length.CompareTo(x.Length);
            return a.CompareTo(b);
        });

        var kept = new List<RedactionSpan>(spans.Count);
        var maxEnd = int.MinValue;
        foreach (var index in order)
        {
            var span = spans[index];
            var end = span.Start + span.Length;
            if (end > maxEnd)
            {
                kept.Add(span);
                maxEnd = end;
            }
        }
        return kept;
    }
}
