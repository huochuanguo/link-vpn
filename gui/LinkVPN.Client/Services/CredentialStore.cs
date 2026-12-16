using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace LinkVPN.Client.Services;

/// <summary>DPAPI CurrentUser credential blobs, one file per profile:
/// %LOCALAPPDATA%\LinkVPN\credentials\&lt;id&gt;.cred, envelope "LPVCRED\x01"
/// followed by the ProtectedData blob. The BCL passes CRYPTPROTECT_UI_FORBIDDEN
/// internally, so no UI can pop up on a headless path. Threat model matches the
/// Linux version: protects other local users; a malicious process running as the
/// same user is out of scope.</summary>
public static class CredentialStore
{
    private static readonly byte[] Magic = "LPVCRED\x01"u8.ToArray();

    private static string PathFor(string credentialsDirectory, string profileId) =>
        Path.Combine(credentialsDirectory, profileId + ".cred");

    public static void Put(string credentialsDirectory, string profileId, string password)
    {
        ArgumentException.ThrowIfNullOrEmpty(profileId);
        Directory.CreateDirectory(credentialsDirectory);
        var blob = ProtectedData.Protect(Encoding.UTF8.GetBytes(password), optionalEntropy: null,
            DataProtectionScope.CurrentUser);
        var contents = new byte[Magic.Length + blob.Length];
        Magic.CopyTo(contents, 0);
        blob.CopyTo(contents, Magic.Length);
        var target = PathFor(credentialsDirectory, profileId);
        var temporary = target + ".tmp";
        try
        {
            using (var stream = new FileStream(temporary, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                stream.Write(contents);
                stream.Flush();
                stream.Flush(true);
            }
            File.Move(temporary, target, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }
        }
    }

    /// <summary>Returns null when nothing is stored or the file is unreadable or
    /// malformed — callers fall back to asking the user, never to a hard error.</summary>
    public static string? Get(string credentialsDirectory, string profileId)
    {
        try
        {
            var target = PathFor(credentialsDirectory, profileId);
            if (!File.Exists(target))
            {
                return null;
            }
            var contents = File.ReadAllBytes(target);
            if (contents.Length <= Magic.Length || !contents.AsSpan(0, Magic.Length).SequenceEqual(Magic))
            {
                return null;
            }
            var plain = ProtectedData.Unprotect(contents[Magic.Length..], optionalEntropy: null,
                DataProtectionScope.CurrentUser);
            return Encoding.UTF8.GetString(plain);
        }
        catch (CryptographicException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
    }

    public static void Forget(string credentialsDirectory, string profileId)
    {
        try
        {
            var target = PathFor(credentialsDirectory, profileId);
            if (File.Exists(target))
            {
                File.Delete(target);
            }
        }
        catch (IOException)
        {
            // Best effort, same as the Linux forget path.
        }
    }
}