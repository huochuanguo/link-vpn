using System.Text.Json;
using LinkVPN.Client.Models;
using LinkVPN.Client.Services;
using LinkVPN.Client.ViewModels;

namespace LinkVPN.Client.Tests;

public sealed class MainViewModelTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "linkvpn-vm-" + Guid.NewGuid().ToString("N"));
    private readonly List<string> _probeCalls = [];
    private CertificateInfo? _probeResult;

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

    private MainViewModel NewViewModel() => new(
        new ProfileStore(_directory),
        _ => Task.CompletedTask,
        async (server, _) =>
        {
            _probeCalls.Add(server);
            await Task.Yield();
            return _probeResult;
        },
        _ => throw new NotSupportedException("pipe not used in these tests"),
        action => action());

    [Fact]
    public void FreshInstallStartsIdleWithOneProfile()
    {
        using var viewModel = NewViewModel();
        Assert.Equal("尚未连接", viewModel.StatusText);
        Assert.Single(viewModel.Profiles);
        Assert.False(viewModel.LoadError);
        Assert.True(viewModel.FormEnabled);
    }

    [Fact]
    public async Task ConnectWithoutServerToasts()
    {
        using var viewModel = NewViewModel();
        viewModel.ServerText = "";
        await viewModel.ConnectAsync();
        Assert.Equal("请先填写服务器地址。", viewModel.ToastMessage);
    }

    [Fact]
    public async Task ConnectWithoutFingerprintProbesFirst()
    {
        using var viewModel = NewViewModel();
        viewModel.ServerText = "vpn.example";
        viewModel.UsernameText = "student";
        viewModel.Password = "secret";
        _probeResult = null; // probe fails
        await viewModel.ConnectAsync();

        Assert.Equal(["vpn.example:443"], _probeCalls);
        Assert.Equal(Messages.Errors["probe_failed"], viewModel.ToastMessage);
    }

    [Fact]
    public async Task ConnectWithCredentialsButNoFingerprintStillProbes()
    {
        using var viewModel = NewViewModel();
        viewModel.ServerText = "vpn.example";
        await viewModel.ConnectAsync();
        Assert.Single(_probeCalls);
    }

    [Fact]
    public void CorruptProfilesFileEntersLoadErrorMode()
    {
        Directory.CreateDirectory(_directory);
        File.WriteAllText(Path.Combine(_directory, "profiles.json"), "{{{");
        using var viewModel = NewViewModel();
        Assert.True(viewModel.LoadError);
        Assert.False(viewModel.FormEnabled);
        Assert.False(viewModel.ConnectEnabled);
        Assert.Equal("连接配置无法读取，原文件已保留。请修复配置后重新打开应用。", viewModel.DetailText);
    }

    [Fact]
    public void SavePersistsNormalizedServer()
    {
        using var viewModel = NewViewModel();
        viewModel.ServerText = "VPN.EXAMPLE.:8443";
        viewModel.NameText = "  校园  ";
        viewModel.SaveClicked();

        using var document = JsonDocument.Parse(File.ReadAllText(Path.Combine(_directory, "profiles.json")));
        var profile = document.RootElement.GetProperty("profiles")[0];
        Assert.Equal("vpn.example:8443", profile.GetProperty("server").GetString());
        Assert.Equal("校园", profile.GetProperty("name").GetString());
        Assert.Equal("vpn.example:8443", viewModel.ServerText);
    }

    [Fact]
    public async Task ChangingServerResetsTrustAndToasts()
    {
        using var viewModel = NewViewModel();
        viewModel.ServerText = "vpn.example";
        _probeResult = new CertificateInfo("vpn.example:443", new string('a', 64), "subject", "issuer",
            "2027-01-01T00:00:00Z", false, "TLS1.2", "cipher");
        await viewModel.ConnectAsync(); // probes, dialog not shown in tests
        viewModel.ApplyFingerprint(_probeResult);
        Assert.Equal(new string('a', 64), viewModel.CurrentProfile.Fingerprint);
        Assert.True(viewModel.CurrentProfile.TrustedAt.Length > 0);

        viewModel.ServerText = "other.example";
        viewModel.SaveClicked();
        Assert.Equal("", viewModel.CurrentProfile.Fingerprint);
        Assert.Contains("服务器已更改", viewModel.ToastMessage);
    }

    [Fact]
    public void RepeatedUsernameChangedWithSameTextKeepsThePassword()
    {
        using var viewModel = NewViewModel();
        viewModel.UsernameText = "student";
        viewModel.UsernameChanged();
        viewModel.Password = "secret";
        // The view fires UsernameChanged on every TextChanged, including
        // programmatic pushes of unchanged text; only a real change clears it.
        viewModel.UsernameText = "student";
        viewModel.UsernameChanged();
        Assert.Equal("secret", viewModel.Password);
        viewModel.UsernameText = "other";
        viewModel.UsernameChanged();
        Assert.Equal("", viewModel.Password);
    }

    [Fact]
    public async Task ProbeAndFingerprintKeepTheTypedPassword()
    {
        using var viewModel = NewViewModel();
        viewModel.ServerText = "vpn.example";
        viewModel.UsernameText = "student";
        viewModel.Password = "secret";
        _probeResult = new CertificateInfo("vpn.example:443", new string('a', 64), "subject", "issuer",
            "2027-01-01T00:00:00Z", false, "TLS1.2", "cipher");
        await viewModel.ConnectAsync(); // probe path, no fingerprint pinned yet
        Assert.Equal("secret", viewModel.Password);
        viewModel.ApplyFingerprint(_probeResult);
        Assert.Equal("secret", viewModel.Password);
    }

    [Fact]
    public async Task BrokenPipeDuringConnectReportsInsteadOfCrashing()
    {
        // Production WER traces showed an unhandled IOException from a broken
        // pipe killing the window; the connect path must report and survive.
        using var viewModel = new MainViewModel(
            new ProfileStore(_directory),
            _ => Task.CompletedTask,
            async (server, _) =>
            {
                await Task.Yield();
                return new CertificateInfo("vpn.example:443", new string('a', 64), "subject", "issuer",
                    "2027-01-01T00:00:00Z", false, "TLS1.2", "cipher");
            },
            _ => throw new IOException("Pipe is broken."),
            action => action());
        viewModel.ServerText = "vpn.example";
        viewModel.UsernameText = "student";
        viewModel.Password = "secret";
        var certificate = new CertificateInfo("vpn.example:443", new string('a', 64), "subject", "issuer",
            "2027-01-01T00:00:00Z", false, "TLS1.2", "cipher");
        await viewModel.ConnectAsync(); // probes first: the fingerprint is not pinned yet
        viewModel.ApplyFingerprint(certificate);
        await viewModel.ConnectAsync(); // now reaches the pipe, which breaks
        Assert.Equal("连接未完成", viewModel.StatusText);
        Assert.Equal(Messages.TransportLost, viewModel.DetailText);
    }

    [Fact]
    public void AddProfileRespectsTheLimit()
    {
        using var viewModel = NewViewModel();
        for (var i = 0; i < 100; i++)
        {
            viewModel.AddProfile();
        }
        // The initial profile plus 99 additions: the 100th AddProfile call is refused.
        Assert.Equal(ProfileRules.MaxProfiles, viewModel.Profiles.Count);
        Assert.Equal("最多保存 100 个连接。", viewModel.ToastMessage);
        viewModel.AddProfile();
        Assert.Equal(ProfileRules.MaxProfiles, viewModel.Profiles.Count);
    }

    [Fact]
    public void DeleteProfileRemovesItAndKeepsOne()
    {
        using var viewModel = NewViewModel();
        viewModel.AddProfile();
        Assert.Equal(2, viewModel.Profiles.Count);
        viewModel.DeleteProfile(viewModel.CurrentProfile);
        Assert.Single(viewModel.Profiles);
        Assert.Equal(viewModel.CurrentProfile.Id, viewModel.Profiles[0].Id);
    }
}