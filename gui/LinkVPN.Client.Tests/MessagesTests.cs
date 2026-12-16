using LinkVPN.Client.Services;

namespace LinkVPN.Client.Tests;

public class ServerAddressTests
{
    [Theory]
    [InlineData("vpn.example:8443", "vpn.example:8443")]
    [InlineData("VPN.EXAMPLE.:443", "vpn.example:443")]
    [InlineData("10.20.30.40:8443", "10.20.30.40:8443")]
    [InlineData("[2001:db8::1]:443", "[2001:db8::1]:443")]
    [InlineData("https://vpn.example", "vpn.example:443")]
    [InlineData("https://vpn.example/", "vpn.example:443")]
    [InlineData("HTTPS://vpn.example:8443", "vpn.example:8443")]
    [InlineData("  vpn.example  ", "vpn.example:443")]
    [InlineData("10.1.2.3", "10.1.2.3:443")]
    [InlineData("::1", "[::1]:443")]
    [InlineData("[::1]:8443", "[::1]:8443")]
    [InlineData("https://[2001:db8::1]:8443", "[2001:db8::1]:8443")]
    [InlineData("vpn.example:1", "vpn.example:1")]
    [InlineData("vpn.example:65535", "vpn.example:65535")]
    public void AcceptsAndCanonicalizes(string input, string expected) =>
        Assert.Equal(expected, ServerAddress.Normalize(input));

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("has space")]
    [InlineData("vpn\texample")]
    public void RejectsEmptyOrWhitespace(string input)
    {
        var error = Assert.Throws<ProfileStoreException>(() => ServerAddress.Normalize(input));
        Assert.Equal("请输入有效的服务器地址。", error.Message);
    }

    [Fact]
    public void RejectsOverlongInput()
    {
        var error = Assert.Throws<ProfileStoreException>(() => ServerAddress.Normalize(new string('a', 321)));
        Assert.Equal("请输入有效的服务器地址。", error.Message);
    }

    [Theory]
    [InlineData("http://vpn.example")]
    [InlineData("ftp://vpn.example")]
    [InlineData("://vpn.example")]
    [InlineData("vpn.example/path")]
    [InlineData("vpn.example?query=1")]
    [InlineData("vpn.example#fragment")]
    [InlineData("user:pass@vpn.example")]
    [InlineData("@vpn.example")]
    [InlineData("vpn.example:")]
    [InlineData("vpn.example:0")]
    [InlineData("vpn.example:65536")]
    [InlineData("vpn.example:abc")]
    [InlineData("vpn.example:+443")]
    [InlineData("vpn.example%eth0")]
    [InlineData("[2001:db8::1")]
    [InlineData("2001:db8::1]")]
    public void RejectsMalformedAddresses(string input)
    {
        var error = Assert.Throws<ProfileStoreException>(() => ServerAddress.Normalize(input));
        Assert.Equal("地址格式无效，请使用域名或 IP，可附加端口；不支持路径或账号信息。", error.Message);
    }

    [Theory]
    [InlineData("-bad.example")]
    [InlineData("bad-.example")]
    [InlineData("bad..label")]
    [InlineData("under_score.example")]
    [InlineData("-")]
    public void RejectsInvalidHostnameLabels(string input)
    {
        var error = Assert.Throws<ProfileStoreException>(() => ServerAddress.Normalize(input));
        Assert.Equal("地址格式无效，请使用域名或 IP，可附加端口；不支持路径或账号信息。", error.Message);
    }

    [Fact]
    public void RejectsOverlongHostname()
    {
        var host = string.Join('.', Enumerable.Repeat("abcdefgh", 32)); // 32*9-1 = 287 chars — under 253? no:
        Assert.True(host.Length > 253);
        var error = Assert.Throws<ProfileStoreException>(() => ServerAddress.Normalize(host));
        Assert.Equal("地址格式无效，请使用域名或 IP，可附加端口；不支持路径或账号信息。", error.Message);
    }

    [Fact]
    public void AcceptsHostnameAtLengthLimit()
    {
        // 63-char labels are legal; total stays at or under 253.
        var host = string.Join('.', Enumerable.Repeat(new string('a', 60), 4)); // 4*60+3 = 243
        Assert.Equal($"{host}:443", ServerAddress.Normalize(host));
    }
}

public class MessagesTests
{
    [Fact]
    public void ErrorTableCoversTheWholeVocabulary()
    {
        foreach (var code in new[]
        {
            "invalid_request", "isolation_failed", "legacy_confirmation_required", "certificate_changed",
            "certificate_expired", "authentication_failed", "resolve_failed", "tunnel_failed",
            "interface_failed", "no_routes", "privilege_drop_failed", "connection_lost", "probe_failed",
            "internal_error", "retry_exhausted",
        })
        {
            Assert.True(Messages.Errors.ContainsKey(code), $"missing message for {code}");
            Assert.False(string.IsNullOrWhiteSpace(Messages.Errors[code]));
        }
    }

    [Fact]
    public void DescribeErrorComposesConnectionLostDetails()
    {
        Assert.Equal("读取虚拟网卡失败：数据通道超时。",
            Messages.DescribeError("connection_lost", "interface_read", "timeout"));
        Assert.Equal("写入虚拟网卡失败：数据通道发生 I/O 错误。",
            Messages.DescribeError("connection_lost", "interface_write", null));
        Assert.Equal("发送 VPN 数据失败：VPN 服务器结束了当前会话。",
            Messages.DescribeError("connection_lost", "vpn_send", "session_ended"));
        // Unknown stage falls back to the plain connection_lost message.
        Assert.Equal(Messages.Errors["connection_lost"], Messages.DescribeError("connection_lost", "weird", "weird"));
    }

    [Fact]
    public void DescribeErrorUsesTableAndFallback()
    {
        Assert.Equal("连接资料不完整，请检查服务器、账号和密码。", Messages.DescribeError("invalid_request", null, null));
        Assert.Equal(Messages.FallbackError, Messages.DescribeError("some_new_code", null, null));
    }

    [Theory]
    [InlineData(0.0, "0.0 B")]
    [InlineData(999.0, "999.0 B")]
    [InlineData(1024.0, "1.0 KB")]
    [InlineData(1536.0, "1.5 KB")]
    [InlineData(1048576.0, "1.0 MB")]
    [InlineData(3.0 * 1024 * 1024 * 1024, "3.0 GB")]
    [InlineData(5.0 * 1024 * 1024 * 1024 * 1024, "5120.0 GB")]
    public void HumanBytesMatchesThePythonFormat(double input, string expected) =>
        Assert.Equal(expected, Messages.HumanBytes(input));

    [Fact]
    public void FormatTrafficRendersElapsedCounters()
    {
        Assert.Equal("01:05 · 已发送 1.0 KB · 已接收 2.0 KB",
            Messages.FormatTraffic(TimeSpan.FromSeconds(65), 1024, 2048, 0));
        Assert.EndsWith(" · 已过滤 3 个数据包",
            Messages.FormatTraffic(TimeSpan.FromSeconds(65), 1024, 2048, 3));
        Assert.Equal("00:00 · 已发送 0.0 B · 已接收 0.0 B",
            Messages.FormatTraffic(TimeSpan.Zero, 0, 0, 0));
    }
}