using System.Text;
using System.Text.Json;
using LinkVPN.Client.Models;
using LinkVPN.Client.Services;

namespace LinkVPN.Client.Tests;

public sealed class ProfileStoreTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "linkvpn-tests-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_directory))
            {
                Directory.Delete(_directory, recursive: true);
            }
        }
        catch (IOException)
        {
        }
    }

    private ProfileStore Store() => new(_directory);

    private static Profile Sample(string server = "vpn.example:443") => new()
    {
        Id = Guid.NewGuid().ToString("N"),
        Name = "校园",
        Server = server,
        Username = "student",
        Fingerprint = new string('b', 64),
        SavePassword = true,
    };

    [Fact]
    public void LoadWithoutFileReturnsOneFreshProfile()
    {
        var data = Store().Load();
        Assert.Single(data.Profiles);
        Assert.Equal(1, data.Version);
        Assert.Equal(data.Profiles[0].Id, data.Active);
        Assert.Equal("新连接", data.Profiles[0].Name);
    }

    [Fact]
    public void SaveThenLoadRoundTrips()
    {
        var store = Store();
        var profile = Sample();
        store.Save(new ProfileData { Active = profile.Id, Profiles = [profile] });

        var loaded = store.Load();
        var result = Assert.Single(loaded.Profiles);
        Assert.Equal(profile.Id, result.Id);
        Assert.Equal("校园", result.Name);
        Assert.Equal("vpn.example:443", result.Server);
        Assert.Equal("student", result.Username);
        Assert.Equal(new string('b', 64), result.Fingerprint);
        Assert.True(result.SavePassword);
    }

    [Fact]
    public void SaveWritesJsonWithSchemaVersionAndNoTempLeftovers()
    {
        var store = Store();
        var profile = Sample();
        store.Save(new ProfileData { Active = profile.Id, Profiles = [profile] });

        using var document = JsonDocument.Parse(File.ReadAllText(store.ProfilesPath));
        Assert.Equal(1, document.RootElement.GetProperty("version").GetInt32());
        Assert.Equal(profile.Id, document.RootElement.GetProperty("active").GetString());
        Assert.Single(Directory.GetFiles(_directory));
    }

    [Fact]
    public void LoadRejectsCorruptFile()
    {
        var store = Store();
        Directory.CreateDirectory(_directory);
        File.WriteAllText(store.ProfilesPath, "{ not json");
        var error = Assert.Throws<ProfileStoreException>(() => store.Load());
        Assert.Equal("连接列表无效。", error.Message);
    }

    [Fact]
    public void LoadFallsBackWhenActiveMissing()
    {
        var store = Store();
        Directory.CreateDirectory(_directory);
        var first = Sample();
        var second = Sample("other.example");
        // active points at an id that no longer exists in the list
        File.WriteAllText(store.ProfilesPath, JsonSerializer.Serialize(new ProfileData
        {
            Active = Guid.NewGuid().ToString("N"),
            Profiles = [first, second],
        }));

        var loaded = store.Load();
        Assert.Equal(first.Id, loaded.Active);
    }

    [Fact]
    public void LoadRejectsDuplicateIds()
    {
        var store = Store();
        var profile = Sample();
        var twin = new Profile { Id = profile.Id, Name = "twin" };
        store.Save(new ProfileData { Active = profile.Id, Profiles = [profile] });
        File.WriteAllText(store.ProfilesPath, JsonSerializer.Serialize(new ProfileData
        {
            Active = profile.Id,
            Profiles = [profile, twin],
        }));

        var error = Assert.Throws<ProfileStoreException>(() => store.Load());
        Assert.Equal("连接列表无效。", error.Message);
    }

    [Fact]
    public void SaveRejectsListsThatFailValidation()
    {
        var store = Store();
        var error = Assert.Throws<ProfileStoreException>(() =>
            store.Save(new ProfileData { Active = Guid.NewGuid().ToString("N"), Profiles = [] }));
        Assert.Equal("连接列表无效。", error.Message);
        Assert.False(File.Exists(store.ProfilesPath));
    }

    [Fact]
    public void SaveSanitizesBeforeWriting()
    {
        var store = Store();
        var profile = Sample("VPN.EXAMPLE.:8443");
        profile.Name = "  ";
        store.Save(new ProfileData { Active = profile.Id, Profiles = [profile] });

        var result = Assert.Single(store.Load().Profiles);
        Assert.Equal("vpn.example:8443", result.Server);
        Assert.Equal("vpn.example:8443", result.Name);
    }
}

public sealed class CredentialStoreTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "linkvpn-creds-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_directory))
            {
                Directory.Delete(_directory, recursive: true);
            }
        }
        catch (IOException)
        {
        }
    }

    [Fact]
    public void PutGetForgetRoundTrip()
    {
        var id = Guid.NewGuid().ToString("N");
        Assert.Null(CredentialStore.Get(_directory, id));

        CredentialStore.Put(_directory, id, "秘密密码·𝄞");
        Assert.Equal("秘密密码·𝄞", CredentialStore.Get(_directory, id));

        CredentialStore.Put(_directory, id, "轮换后");
        Assert.Equal("轮换后", CredentialStore.Get(_directory, id));

        CredentialStore.Forget(_directory, id);
        Assert.Null(CredentialStore.Get(_directory, id));
    }

    [Fact]
    public void BlobCarriesTheEnvelopeMagic()
    {
        var id = Guid.NewGuid().ToString("N");
        CredentialStore.Put(_directory, id, "x");
        var bytes = File.ReadAllBytes(Path.Combine(_directory, id + ".cred"));
        var magic = Encoding.ASCII.GetBytes("LPVCRED\x01");
        Assert.True(bytes.Length > magic.Length);
        Assert.Equal(magic, bytes.AsSpan(0, magic.Length).ToArray());
    }

    [Fact]
    public void CorruptOrForeignBlobReadsAsMissing()
    {
        var id = Guid.NewGuid().ToString("N");
        Directory.CreateDirectory(_directory);
        File.WriteAllBytes(Path.Combine(_directory, id + ".cred"), "not-our-envelope"u8.ToArray());
        Assert.Null(CredentialStore.Get(_directory, id));
    }
}