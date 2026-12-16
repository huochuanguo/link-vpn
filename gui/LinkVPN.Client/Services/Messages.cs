using System.Globalization;

namespace LinkVPN.Client.Services;

/// <summary>Chinese user-facing text, ported from ui/app.py (ERRORS, DATA_STAGES,
/// DATA_FAILURES) plus the service/transport-level codes that only exist on
/// the Windows architecture.</summary>
public static class Messages
{
    public static readonly IReadOnlyDictionary<string, string> Errors = new Dictionary<string, string>
    {
        ["invalid_request"] = "连接资料不完整，请检查服务器、账号和密码。",
        ["isolation_failed"] = "连接组件未能以隔离方式启动，已停止连接。",
        ["legacy_confirmation_required"] = "服务器需要兼容隧道，请先查看并确认兼容设置。",
        ["certificate_changed"] = "服务器证书与固定的指纹不符，已阻止连接。请联系管理员核验。",
        ["certificate_expired"] = "服务器证书已过期或尚未生效，已阻止连接。",
        ["authentication_failed"] = "VPN 会话未能建立，请检查网络、账号或服务器兼容性。",
        ["resolve_failed"] = "无法解析服务器地址，请检查地址和网络。",
        ["tunnel_failed"] = "未能建立数据隧道，请稍后重试。",
        ["interface_failed"] = "无法创建虚拟网卡，请检查是否已有连接。",
        ["no_routes"] = "没有可用的内网路由，请联系服务器管理员。",
        ["privilege_drop_failed"] = "网络管理权限未能释放，已停止连接。",
        ["connection_lost"] = "数据连接已断开，请重新连接。",
        ["probe_failed"] = "无法读取证书或完成协议握手，请检查地址、网络及服务器兼容性。",
        ["internal_error"] = "连接组件异常退出，虚拟网卡会随进程关闭。",
        // Service-level code emitted when the in-process retry window runs out.
        ["retry_exhausted"] = "自动重试已达上限，请检查网络与账号后手动重试。",
    };

    /// <summary>Transport-level error frames from the pipe server itself.</summary>
    public static readonly IReadOnlyDictionary<string, string> IpcErrors = new Dictionary<string, string>
    {
        ["forbidden_client"] = "本机已有其他连接占用了 Link VPN 服务，请重启服务后重试。",
        ["protocol"] = "客户端与服务端协议不一致，请更新 Link VPN。",
        ["frame_too_large"] = "请求数据过大，已被服务端拒绝。",
        ["service_stopped"] = "Link VPN 服务已停止。",
        ["ipc_identity_failed"] = "无法识别连接进程的身份，请重试；若持续出现请重启 Link VPN 服务。",
    };

    public static readonly IReadOnlyDictionary<string, string> DataStages = new Dictionary<string, string>
    {
        ["interface_read"] = "读取虚拟网卡",
        ["interface_write"] = "写入虚拟网卡",
        ["vpn_send"] = "发送 VPN 数据",
        ["vpn_receive"] = "接收 VPN 数据",
    };

    public static readonly IReadOnlyDictionary<string, string> DataFailures = new Dictionary<string, string>
    {
        ["session_ended"] = "VPN 服务器结束了当前会话。",
        ["reconnect_later"] = "VPN 服务器要求稍后重连。",
        ["stream_ended"] = "数据通道已关闭。",
        ["timeout"] = "数据通道超时。",
        ["invalid_packet"] = "收到无法识别的数据包。",
    };

    public const string FallbackError = "连接未完成，请检查网络后重试。";
    public const string TransportLost = "Link VPN 服务连接已中断，请重新连接。";

    /// <summary>Port of app.py's connection_lost detail composition.</summary>
    public static string DescribeError(string code, string? stage, string? reason)
    {
        var detail = Errors.TryGetValue(code, out var message) ? message : FallbackError;
        if (code == "connection_lost" && stage != null && DataStages.TryGetValue(stage, out var stageName))
        {
            var failure = reason != null && DataFailures.TryGetValue(reason, out var reasonText)
                ? reasonText
                : "数据通道发生 I/O 错误。";
            detail = $"{stageName}失败：{failure}";
        }
        return detail;
    }

    public static string DescribeIpcError(string code) =>
        IpcErrors.TryGetValue(code, out var message) ? message : $"服务返回了错误（{code}）。";

    /// <summary>Port of app.py's human_bytes.</summary>
    public static string HumanBytes(double value)
    {
        foreach (var unit in new[] { "B", "KB", "MB", "GB" })
        {
            if (value < 1024 || unit == "GB")
            {
                return $"{value.ToString("F1", CultureInfo.InvariantCulture)} {unit}";
            }
            value /= 1024;
        }
        throw new InvalidOperationException();
    }

    /// <summary>Port of app.py's traffic line: elapsed · sent · received [· filtered].</summary>
    public static string FormatTraffic(TimeSpan elapsed, long sent, long received, long filtered)
    {
        var text = $"{(int)elapsed.TotalMinutes:00}:{elapsed.Seconds:00} · 已发送 {HumanBytes(sent)} · 已接收 {HumanBytes(received)}";
        if (filtered > 0)
        {
            text += $" · 已过滤 {filtered} 个数据包";
        }
        return text;
    }
}