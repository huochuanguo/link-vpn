using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LinkVPN.Client.Models;

namespace LinkVPN.Client.Services;

public sealed class ProfileStoreException(string message) : Exception(message);

/// <summary>Port of ui/storage.py normalize_server: accepts host[:port], a bare
/// IP, or an https:// endpoint and returns canonical "host:port".</summary>
public static class ServerAddress
{
    public const int DefaultPort = 443;

    private const string InvalidAddress = "地址格式无效，请使用域名或 IP，可附加端口；不支持路径或账号信息。";
    private const string EmptyAddress = "请输入有效的服务器地址。";

    private static readonly Regex LabelPattern = new(@"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", RegexOptions.Compiled);

    public static string Normalize(string? rawValue)
    {
        var value = (rawValue ?? "").Trim();
        if (value.Length == 0 || value.Length > 320 || value.Any(char.IsWhiteSpace))
        {
            throw new ProfileStoreException(EmptyAddress);
        }
        if (!value.Contains("://", StringComparison.Ordinal))
        {
            // Bracketed inputs always go through the full parser below; a bare
            // IP literal gets canonicalized here. (IPAddress.TryParse is
            // lenient in forms .NET accepts but Python's ip_address rejects,
            // so the bracket check keeps "[::1]:8443" from losing its port.)
            if (!value.StartsWith('[') && IPAddress.TryParse(value, out var bare))
            {
                value = bare.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{bare}]" : bare.ToString();
            }
            value = "https://" + value;
        }
        try
        {
            var schemeEnd = value.IndexOf("://", StringComparison.Ordinal);
            if (!string.Equals(value[..schemeEnd], "https", StringComparison.OrdinalIgnoreCase))
            {
                throw new FormatException();
            }
            var rest = value[(schemeEnd + 3)..];
            var cut = rest.Length;
            for (var i = 0; i < rest.Length; i++)
            {
                if (rest[i] is '/' or '?' or '#')
                {
                    cut = i;
                    break;
                }
            }
            var authority = rest[..cut];
            var tail = rest[cut..];
            if (tail is not ("" or "/"))
            {
                throw new FormatException();
            }
            if (authority.Length == 0 || authority.EndsWith(':') || authority.Contains('@'))
            {
                throw new FormatException();
            }

            string hostPart;
            string? portPart = null;
            if (authority.StartsWith('['))
            {
                var close = authority.IndexOf(']');
                if (close < 0)
                {
                    throw new FormatException();
                }
                hostPart = authority[..(close + 1)];
                var remainder = authority[(close + 1)..];
                if (remainder.Length > 0)
                {
                    if (!remainder.StartsWith(':'))
                    {
                        throw new FormatException();
                    }
                    portPart = remainder[1..];
                }
            }
            else
            {
                var colon = authority.LastIndexOf(':');
                if (colon >= 0)
                {
                    hostPart = authority[..colon];
                    portPart = authority[(colon + 1)..];
                }
                else
                {
                    hostPart = authority;
                }
            }
            if (hostPart.Length == 0 || hostPart.Contains('%'))
            {
                throw new FormatException();
            }

            var port = DefaultPort;
            if (portPart != null)
            {
                // Python's urlsplit accepts digits only; "+443" and " 443" are invalid.
                if (!portPart.All(char.IsAsciiDigit) || !int.TryParse(portPart, out port) || port is < 1 or > 65535)
                {
                    throw new FormatException();
                }
            }

            string host;
            if (hostPart.StartsWith('['))
            {
                // IPAddress.TryParse does not accept the bracketed form.
                if (!IPAddress.TryParse(hostPart[1..^1], out var v6) || v6.AddressFamily != AddressFamily.InterNetworkV6)
                {
                    throw new FormatException();
                }
                host = $"[{v6}]";
            }
            else if (IPAddress.TryParse(hostPart, out var ip))
            {
                host = ip.ToString();
            }
            else
            {
                var ascii = new IdnMapping().GetAscii(hostPart.TrimEnd('.'));
                host = ascii.ToLowerInvariant();
                if (host.Length > 253 || !host.Split('.').All(LabelPattern.IsMatch))
                {
                    throw new FormatException();
                }
            }
            return $"{host}:{port}";
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException or OverflowException)
        {
            throw new ProfileStoreException(InvalidAddress);
        }
    }
}

/// <summary>Port of ui/storage.py new_profile / sanitize_profile / update_endpoint.</summary>
public static class ProfileRules
{
    public const int MaxProfiles = 100;

    private static readonly Regex IdPattern = new("^[a-f0-9]{32}$", RegexOptions.Compiled);
    private static readonly Regex FingerprintPattern = new("^[a-f0-9]{64}$", RegexOptions.Compiled);

    public static Profile NewProfile() => new()
    {
        Id = Guid.NewGuid().ToString("N"),
        Name = "新连接",
        SavePassword = true,
    };

    private static string CheckField(string? value, int limit)
    {
        var text = value ?? "";
        if (text.Length > limit || text.Any(c => c < ' '))
        {
            throw new ProfileStoreException("连接信息格式无效。");
        }
        return text;
    }

    public static Profile Sanitize(Profile value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (!IdPattern.IsMatch(value.Id))
        {
            throw new ProfileStoreException("连接标识无效。");
        }
        var server = value.Server ?? "";
        var result = new Profile
        {
            Id = value.Id,
            Server = server.Length > 0 ? ServerAddress.Normalize(server) : "",
            Name = CheckField(value.Name, 80),
            Username = CheckField(value.Username, 256),
            TrustedAt = CheckField(value.TrustedAt, 80),
            TestTarget = CheckField(value.TestTarget, 320),
        };
        result.Name = result.Name.Trim();
        if (result.Name.Length == 0)
        {
            result.Name = result.Server.Length > 0 ? result.Server : "新连接";
        }
        var pin = value.Fingerprint ?? "";
        if (pin.Length > 0 && !FingerprintPattern.IsMatch(pin))
        {
            throw new ProfileStoreException("证书指纹无效。");
        }
        result.Fingerprint = result.Server.Length > 0 ? pin : "";
        result.AllowLegacy = result.Server.Length > 0 && value.AllowLegacy;
        result.SavePassword = value.SavePassword ?? true;
        if (result.TestTarget.Length > 0)
        {
            result.TestTarget = ServerAddress.Normalize(result.TestTarget);
        }
        return result;
    }

    /// <summary>Changed endpoints never inherit another server's trust or credentials.</summary>
    public static bool UpdateEndpoint(Profile profile, string? server)
    {
        var normalized = (server ?? "").Trim().Length > 0 ? ServerAddress.Normalize(server) : "";
        var changed = normalized != profile.Server;
        if (changed)
        {
            profile.Server = normalized;
            profile.Username = "";
            profile.Fingerprint = "";
            profile.TrustedAt = "";
            profile.AllowLegacy = false;
        }
        return changed;
    }

    public static void ValidateList(ProfileData data)
    {
        var ids = data.Profiles.Select(p => p.Id).ToList();
        if (data.Profiles.Count is 0 or > MaxProfiles || ids.Count != ids.Distinct(StringComparer.Ordinal).Count()
            || !ids.Contains(data.Active, StringComparer.Ordinal))
        {
            throw new ProfileStoreException("连接列表无效。");
        }
    }
}

/// <summary>Port of ui/storage.py load_profiles / save_profiles, retargeted at
/// %LOCALAPPDATA%\LinkVPN on Windows. Writes are atomic: temp file, flush to
/// disk, then an overwriting move (os.replace semantics).</summary>
public sealed class ProfileStore
{
    private static readonly JsonSerializerOptions WriteOptions = new() { WriteIndented = true };

    public ProfileStore(string? baseDirectory = null)
    {
        BaseDirectory = baseDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "LinkVPN");
    }

    public string BaseDirectory { get; }
    public string ProfilesPath => Path.Combine(BaseDirectory, "profiles.json");
    public string CredentialsDirectory => Path.Combine(BaseDirectory, "credentials");

    public ProfileData Load()
    {
        if (!File.Exists(ProfilesPath))
        {
            var profile = ProfileRules.NewProfile();
            return new ProfileData { Active = profile.Id, Profiles = [profile] };
        }
        ProfileData loaded;
        try
        {
            using var document = JsonDocument.Parse(File.ReadAllText(ProfilesPath));
            var root = document.RootElement;
            var profiles = new List<Profile>();
            foreach (var item in root.GetProperty("profiles").EnumerateArray())
            {
                profiles.Add(JsonSerializer.Deserialize<Profile>(item) ?? throw new FormatException());
            }
            var active = root.TryGetProperty("active", out var activeElement) ? activeElement.GetString() : null;
            loaded = new ProfileData { Active = active ?? "", Profiles = profiles };
            foreach (var profile in loaded.Profiles)
            {
                // Sanitize in place so the in-memory copy is already canonical.
                var sanitized = ProfileRules.Sanitize(profile);
                profile.Id = sanitized.Id;
                profile.Name = sanitized.Name;
                profile.Server = sanitized.Server;
                profile.Username = sanitized.Username;
                profile.Fingerprint = sanitized.Fingerprint;
                profile.TrustedAt = sanitized.TrustedAt;
                profile.AllowLegacy = sanitized.AllowLegacy;
                profile.SavePassword = sanitized.SavePassword;
                profile.TestTarget = sanitized.TestTarget;
            }
            var ids = loaded.Profiles.Select(p => p.Id).ToList();
            if (ids.Count == 0 || ids.Count > ProfileRules.MaxProfiles || ids.Count != ids.Distinct(StringComparer.Ordinal).Count())
            {
                throw new ProfileStoreException("连接列表无效。");
            }
            if (!ids.Contains(loaded.Active, StringComparer.Ordinal))
            {
                loaded.Active = ids[0];
            }
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or FormatException or ProfileStoreException)
        {
            throw new ProfileStoreException("连接列表无效。");
        }
        return loaded;
    }

    public void Save(ProfileData data)
    {
        var profiles = data.Profiles.Select(ProfileRules.Sanitize).ToList();
        var sanitized = new ProfileData { Version = 1, Active = data.Active, Profiles = profiles };
        ProfileRules.ValidateList(sanitized);
        Directory.CreateDirectory(BaseDirectory);
        var json = JsonSerializer.Serialize(sanitized, WriteOptions);
        var temporary = Path.Combine(BaseDirectory, ".profiles-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(Encoding.UTF8.GetBytes(json));
                stream.Flush();
                stream.Flush(true);
            }
            File.Move(temporary, ProfilesPath, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }
        }
    }
}