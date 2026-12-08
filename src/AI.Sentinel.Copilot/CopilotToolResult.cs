using System.Collections.Frozen;
using System.Text.Json;

namespace AI.Sentinel.Copilot;

/// <summary>Reads the text the model receives from a Copilot tool result, shaped <c>{resultType, textResultForLlm}</c>,
/// or <c>{result_type, text_result_for_llm}</c> in the VS Code compatible payload.</summary>
internal static class CopilotToolResult
{
    /// <summary>The <c>textResultForLlm</c> or <c>text_result_for_llm</c> string of <paramref name="result"/>;
    /// <see langword="null"/> when the result is not an object holding one.</summary>
    internal static string? TextForLlm(JsonElement result)
    {
        if (result.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        if (result.TryGetProperty("textResultForLlm", out var text) && text.ValueKind == JsonValueKind.String)
        {
            return text.GetString();
        }

        return result.TryGetProperty("text_result_for_llm", out var snake) && snake.ValueKind == JsonValueKind.String
            ? snake.GetString()
            : null;
    }

    // Copilot's statuses of a tool result. Any other value, also an identifier-like one such as an IBAN a detector
    // flagged, is not carried into the replaced result, where the model would read it (#776).
    private static readonly FrozenSet<string> _resultTypes = FrozenSet.ToFrozenSet(
        ["success", "failure", "rejected", "denied"], StringComparer.Ordinal);

    /// <summary>The <c>resultType</c> or <c>result_type</c> string of <paramref name="result"/>: <c>success</c>,
    /// <c>failure</c>, <c>rejected</c> or <c>denied</c>; <see langword="null"/> when the result is not an object holding
    /// one, or the value is another, so neither free text nor a flagged value reaches the model through it.</summary>
    internal static string? ResultType(JsonElement result)
    {
        if (result.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        var value = result.TryGetProperty("resultType", out var type) && type.ValueKind == JsonValueKind.String
            ? type.GetString()
            : result.TryGetProperty("result_type", out var snake) && snake.ValueKind == JsonValueKind.String
                ? snake.GetString()
                : null;
        return value is not null && _resultTypes.Contains(value) ? value : null;
    }
}
