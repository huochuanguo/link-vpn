using System.Text.Json;
using System.Text.Json.Serialization;

namespace LinkVPN.Client.Models;

/// <summary>Outgoing frames. The Go server parses with DisallowUnknownFields,
/// so these serialize exactly the fields the server knows: v, type, request.</summary>
public sealed record HelloFrame(
    [property: JsonPropertyName("v")] int V,
    [property: JsonPropertyName("type")] string Type);

public sealed record ConnectRequest(
    [property: JsonPropertyName("server")] string Server,
    [property: JsonPropertyName("username")] string Username,
    [property: JsonPropertyName("password")] string Password,
    [property: JsonPropertyName("fingerprint")] string Fingerprint,
    [property: JsonPropertyName("allow_legacy")] bool AllowLegacy);

public sealed record ConnectFrame(
    [property: JsonPropertyName("v")] int V,
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("request")] ConnectRequest Request);

public sealed record CommandFrame(
    [property: JsonPropertyName("v")] int V,
    [property: JsonPropertyName("type")] string Type);

/// <summary>Parsed incoming frames. Event payloads are flattened to primitive
/// dictionaries on the reader thread so they can cross to the UI thread safely
/// (JsonDocument elements die with their document).</summary>
public abstract record IpcFrame
{
    public sealed record HelloOk(string Service, string Version, long Pid) : IpcFrame;
    public sealed record ServiceStatus(string State, int Attempt, string? Code, int? Seconds) : IpcFrame;
    public sealed record ServerError(string Code) : IpcFrame;
    public sealed record CoreEvent(string Name, IReadOnlyDictionary<string, object?> Fields) : IpcFrame;
    public sealed record Unknown() : IpcFrame;
}

public static class IpcFields
{
    public static string GetString(IReadOnlyDictionary<string, object?> fields, string key) =>
        fields.TryGetValue(key, out var value) ? value as string ?? "" : "";

    public static long GetLong(IReadOnlyDictionary<string, object?> fields, string key) =>
        fields.TryGetValue(key, out var value) ? value is long number ? number : Convert.ToInt64(value) : 0;

    public static bool GetBool(IReadOnlyDictionary<string, object?> fields, string key) =>
        fields.TryGetValue(key, out var value) && value is true;

    /// <summary>Recursively copies JSON primitive values out of a document so the
    /// result outlives the JsonDocument. Core events are flat; nesting is only
    /// tolerated defensively.</summary>
    public static Dictionary<string, object?> Flatten(JsonElement element)
    {
        var result = new Dictionary<string, object?>();
        if (element.ValueKind != JsonValueKind.Object) return result;
        foreach (var property in element.EnumerateObject())
        {
            result[property.Name] = property.Value.ValueKind switch
            {
                JsonValueKind.String => property.Value.GetString(),
                JsonValueKind.Number => property.Value.TryGetInt64(out var whole) ? whole : property.Value.GetDouble(),
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                JsonValueKind.Null => null,
                _ => property.Value.GetRawText(),
            };
        }
        return result;
    }
}