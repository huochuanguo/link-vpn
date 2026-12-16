using System.Text.Json.Serialization;

namespace LinkVPN.Client.Models;

/// <summary>One saved connection. Mirrors ui/storage.py profile fields exactly
/// (snake_case JSON) so profiles.json stays schema-identical to the desktop version.</summary>
public sealed class Profile
{
    [JsonPropertyName("id")] public string Id { get; set; } = "";
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    [JsonPropertyName("server")] public string Server { get; set; } = "";
    [JsonPropertyName("username")] public string Username { get; set; } = "";
    [JsonPropertyName("fingerprint")] public string Fingerprint { get; set; } = "";
    [JsonPropertyName("trusted_at")] public string TrustedAt { get; set; } = "";
    [JsonPropertyName("allow_legacy")] public bool AllowLegacy { get; set; }
    /// <summary>Nullable so a missing field in a hand-edited file means "on",
    /// matching Python's value.get('save_password', True).</summary>
    [JsonPropertyName("save_password")] public bool? SavePassword { get; set; }
    [JsonPropertyName("test_target")] public string TestTarget { get; set; } = "";
}

public sealed class ProfileData
{
    [JsonPropertyName("version")] public int Version { get; set; } = 1;
    [JsonPropertyName("active")] public string Active { get; set; } = "";
    [JsonPropertyName("profiles")] public List<Profile> Profiles { get; set; } = [];
}

/// <summary>Certificate observed by `link-core.exe --probe` (the "certificate" event).</summary>
public sealed record CertificateInfo(
    string Host,
    string Fingerprint,
    string Subject,
    string Issuer,
    string Expires,
    bool LegacyRequired,
    string TlsVersion,
    string Cipher);