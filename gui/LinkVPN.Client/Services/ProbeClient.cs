using System.Diagnostics;
using System.IO;
using System.Text.Json;
using LinkVPN.Client.Models;

namespace LinkVPN.Client.Services;

/// <summary>Runs `link-core.exe --probe &lt;server&gt;` as a normal-user child
/// process and picks the "certificate" event out of its stdout JSON lines.
/// The probe is a read-only TLS handshake: no TUN, no credentials, no privilege.
/// Failure or timeout yields null — the caller shows the probe_failed message.
/// A missing core binary raises <see cref="CoreMissingException"/> instead:
/// the installed layout always ships it, so its absence means a broken run
/// layout and deserves a different message than a handshake failure.</summary>
public sealed class ProbeClient(string corePath)
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(50);

    public sealed class CoreMissingException : Exception
    {
        public CoreMissingException() : base("link-core.exe is not next to the client") { }
    }

    public async Task<CertificateInfo?> ProbeAsync(string server, CancellationToken cancellationToken = default)
    {
        if (!File.Exists(corePath))
        {
            throw new CoreMissingException();
        }
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(Timeout);
        try
        {
            using var process = new Process();
            process.StartInfo = new ProcessStartInfo
            {
                FileName = corePath,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            process.StartInfo.ArgumentList.Add("--probe");
            process.StartInfo.ArgumentList.Add(server);
            process.Start();
            process.ErrorDataReceived += (_, _) => { };
            process.BeginErrorReadLine(); // drain and discard; diagnostics never contain secrets
            using var registration = timeout.Token.Register(() => TryKill(process));
            using var stdout = process.StandardOutput;
            string? line;
            while ((line = await stdout.ReadLineAsync(timeout.Token)) != null)
            {
                if (line.Length > 16384)
                {
                    continue;
                }
                var info = TryParseCertificate(line, server);
                if (info != null)
                {
                    return info;
                }
            }
            await process.WaitForExitAsync(timeout.Token);
            return null;
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException or InvalidOperationException)
        {
            return null;
        }
    }

    private static void TryKill(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (InvalidOperationException)
        {
        }
    }

    internal static CertificateInfo? TryParseCertificate(string line, string server)
    {
        try
        {
            using var document = JsonDocument.Parse(line);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return null;
            }
            if (!root.TryGetProperty("event", out var eventProperty) || eventProperty.GetString() != "certificate")
            {
                return null;
            }
            var host = root.TryGetProperty("host", out var hostProperty) ? hostProperty.GetString() : null;
            if (host != server)
            {
                return null;
            }
            return new CertificateInfo(
                Host: host,
                Fingerprint: ReadString(root, "fingerprint"),
                Subject: ReadString(root, "subject"),
                Issuer: ReadString(root, "issuer"),
                Expires: ReadString(root, "expires"),
                LegacyRequired: root.TryGetProperty("legacy_required", out var legacy) && legacy.ValueKind == JsonValueKind.True,
                TlsVersion: ReadString(root, "tls_version"),
                Cipher: ReadString(root, "cipher"));
        }
        catch (JsonException)
        {
            return null;
        }
    }

    // The core emits tls_version and cipher as JSON numbers; GetString would
    // throw on those and the caller's defensive catch would turn the whole
    // probe into a generic failure.
    private static string ReadString(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var property))
        {
            return "";
        }
        return property.ValueKind switch
        {
            JsonValueKind.String => property.GetString() ?? "",
            JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False => property.ToString(),
            _ => "",
        };
    }
}