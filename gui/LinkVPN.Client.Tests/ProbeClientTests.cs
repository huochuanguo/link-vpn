using System.IO;
using LinkVPN.Client.Services;
using Xunit;

namespace LinkVPN.Client.Tests;

public class ProbeClientTests
{
    [Fact]
    public async Task MissingCoreIsReportedDistinctly()
    {
        var missing = Path.Combine(Path.GetTempPath(), "link-vpn-absent-" + Guid.NewGuid().ToString("N"), "link-core.exe");
        var client = new ProbeClient(missing);
        await Assert.ThrowsAsync<ProbeClient.CoreMissingException>(() => client.ProbeAsync("vpn.example:443"));
    }

    [Fact]
    public void CertificateLineWithNumericFieldsParses()
    {
        // The core reports tls_version and cipher as JSON numbers; the parse
        // must not throw on them or every probe degrades to a generic failure.
        string line = "{\"cipher\":5,\"event\":\"certificate\",\"expires\":\"2027-02-25T20:02:03Z\","
            + "\"fingerprint\":\"" + new string('a', 64) + "\","
            + "\"host\":\"vpn.example:8443\",\"issuer\":\"CN=sslvpn,O=sangfor,C=CN\","
            + "\"legacy_required\":true,\"subject\":\"CN=sslvpn,O=sangfor,C=CN\",\"tls_version\":770,\"trusted\":false}";
        var info = ProbeClient.TryParseCertificate(line, "vpn.example:8443");
        Assert.NotNull(info);
        Assert.Equal(new string('a', 64), info!.Fingerprint);
        Assert.True(info.LegacyRequired);
        Assert.Equal("770", info.TlsVersion);
        Assert.Equal("5", info.Cipher);
        Assert.Equal("2027-02-25T20:02:03Z", info.Expires);
    }
}