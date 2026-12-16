using LinkVPN.Client.Models;
using LinkVPN.Client.Services;

namespace LinkVPN.Client.Tests;

public class ProfileRulesTests
{
    private static Profile ValidProfile() => new()
    {
        Id = Guid.NewGuid().ToString("N"),
        Name = "  校园 VPN  ",
        Server = "vpn.example:443",
        Username = "student",
        Fingerprint = new string('a', 64),
        TrustedAt = "2026-12-09T00:00:00Z",
        AllowLegacy = true,
        SavePassword = true,
        TestTarget = "10.0.0.1:22",
    };

    [Fact]
    public void NewProfileDefaults()
    {
        var profile = ProfileRules.NewProfile();
        Assert.Matches("^[a-f0-9]{32}$", profile.Id);
        Assert.Equal("新连接", profile.Name);
        Assert.Equal("", profile.Server);
        Assert.Equal(true, profile.SavePassword);
        Assert.False(profile.AllowLegacy);
    }

    [Fact]
    public void SanitizeTrimsNameAndNormalizesServer()
    {
        var result = ProfileRules.Sanitize(ValidProfile());
        Assert.Equal("校园 VPN", result.Name);
        Assert.Equal("vpn.example:443", result.Server);
        Assert.Equal("10.0.0.1:22", result.TestTarget);
        Assert.True(result.AllowLegacy);
    }

    [Fact]
    public void SanitizeEmptyNameFallsBackToServerThenDefault()
    {
        var profile = ValidProfile();
        profile.Name = "   ";
        Assert.Equal("vpn.example:443", ProfileRules.Sanitize(profile).Name);
        profile.Server = "";
        Assert.Equal("新连接", ProfileRules.Sanitize(profile).Name);
    }

    [Fact]
    public void SanitizeClearsTrustWhenServerEmpty()
    {
        var profile = ValidProfile();
        profile.Server = "";
        var result = ProfileRules.Sanitize(profile);
        Assert.Equal("", result.Fingerprint);
        Assert.False(result.AllowLegacy);
    }

    [Fact]
    public void SanitizeMissingSavePasswordMeansTrue()
    {
        var profile = ValidProfile();
        profile.SavePassword = null;
        Assert.True(ProfileRules.Sanitize(profile).SavePassword);
    }

    [Fact]
    public void SanitizeRejectsBadIdFingerprintAndFields()
    {
        var badId = ValidProfile();
        badId.Id = "not-an-id";
        Assert.Equal("连接标识无效。",
            Assert.Throws<ProfileStoreException>(() => ProfileRules.Sanitize(badId)).Message);

        var badPin = ValidProfile();
        badPin.Fingerprint = "ABCDEF";
        Assert.Equal("证书指纹无效。",
            Assert.Throws<ProfileStoreException>(() => ProfileRules.Sanitize(badPin)).Message);

        var control = ValidProfile();
        control.Name = "bad\u0001name";
        Assert.Equal("连接信息格式无效。",
            Assert.Throws<ProfileStoreException>(() => ProfileRules.Sanitize(control)).Message);

        var tooLong = ValidProfile();
        tooLong.Username = new string('u', 257);
        Assert.Equal("连接信息格式无效。",
            Assert.Throws<ProfileStoreException>(() => ProfileRules.Sanitize(tooLong)).Message);

        var badServer = ValidProfile();
        badServer.Server = "http://vpn.example";
        Assert.Equal("地址格式无效，请使用域名或 IP，可附加端口；不支持路径或账号信息。",
            Assert.Throws<ProfileStoreException>(() => ProfileRules.Sanitize(badServer)).Message);
    }

    [Fact]
    public void UpdateEndpointResetsTrustOnlyWhenServerChanged()
    {
        var profile = ValidProfile();
        Assert.False(ProfileRules.UpdateEndpoint(profile, "vpn.example:443"));
        Assert.Equal("student", profile.Username);
        Assert.True(profile.AllowLegacy);

        Assert.True(ProfileRules.UpdateEndpoint(profile, "other.example"));
        Assert.Equal("other.example:443", profile.Server);
        Assert.Equal("", profile.Username);
        Assert.Equal("", profile.Fingerprint);
        Assert.Equal("", profile.TrustedAt);
        Assert.False(profile.AllowLegacy);
    }

    [Fact]
    public void UpdateEndpointToEmptyClearsServer()
    {
        var profile = ValidProfile();
        Assert.True(ProfileRules.UpdateEndpoint(profile, "   "));
        Assert.Equal("", profile.Server);
    }

    [Fact]
    public void ValidateListEnforcesCountUniquenessAndActive()
    {
        var one = ValidProfile();
        ProfileRules.ValidateList(new ProfileData { Active = one.Id, Profiles = [one] });

        Assert.Throws<ProfileStoreException>(() =>
            ProfileRules.ValidateList(new ProfileData { Active = one.Id, Profiles = [] }));

        var duplicate = ValidProfile();
        duplicate.Id = one.Id;
        Assert.Throws<ProfileStoreException>(() =>
            ProfileRules.ValidateList(new ProfileData { Active = one.Id, Profiles = [one, duplicate] }));

        Assert.Throws<ProfileStoreException>(() =>
            ProfileRules.ValidateList(new ProfileData { Active = Guid.NewGuid().ToString("N"), Profiles = [one] }));

        var many = Enumerable.Range(0, 101).Select(_ =>
        {
            var profile = ValidProfile();
            return profile;
        }).ToList();
        Assert.Throws<ProfileStoreException>(() =>
            ProfileRules.ValidateList(new ProfileData { Active = many[0].Id, Profiles = many }));
    }
}