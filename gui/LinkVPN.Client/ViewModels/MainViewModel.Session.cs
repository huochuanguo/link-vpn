using System.IO;
using System.Net.Sockets;
using System.Security.Cryptography;
using LinkVPN.Client.Models;
using LinkVPN.Client.Services;

namespace LinkVPN.Client.ViewModels;

public sealed partial class MainViewModel
{
    private VpnPipeClient? _session;
    private bool _probing;
    private bool _stopping;
    private bool _lastError;
    private bool _closing;
    private DateTime? _connectedAt;
    private TaskCompletionSource? _sessionEnded;

    // ---- Certificate probe -------------------------------------------------

    public async Task ProbeAsync()
    {
        if (_probing || _session != null || _loadError)
        {
            return;
        }
        if (!Commit(showToast: false))
        {
            return;
        }
        if (_current.Server.Length == 0)
        {
            Toast("请先填写服务器地址。");
            return;
        }
        var snapshot = SnapshotCurrent();
        _probing = true;
        FormEnabled = false;
        ConnectEnabled = false;
        CertButtonText = "检查中…";
        CertificateInfo? info = null;
        string? probeError = null;
        try
        {
            info = await _probeCertificate(snapshot.Server, CancellationToken.None);
        }
        catch (OperationCanceledException)
        {
        }
        catch (ProbeClient.CoreMissingException)
        {
            probeError = "未找到界面同目录的 link-core.exe，请运行安装程序安装完整版后重试。";
        }
        _probing = false;
        FormEnabled = !_loadError;
        ConnectEnabled = true;
        CertButtonText = "检查证书";
        if (probeError != null)
        {
            Toast(probeError);
            return;
        }
        if (info == null)
        {
            Toast(Messages.Errors["probe_failed"]);
            return;
        }
        if (_current.Id != snapshot.Id || _current.Server != snapshot.Server)
        {
            return; // the user switched connections while the probe ran
        }
        LegacySubtitle = info.LegacyRequired
            ? "当前探测仅兼容 TLS 1.1 / RC4；请优先使用有额外加密的内网服务"
            : "当前服务器支持 TLS 1.2 / AES，无需开启兼容模式";
        ProbeObserved?.Invoke(info);
    }

    /// <summary>Pins the observed fingerprint after the user confirmed it in the
    /// dialog (port of app.py's trust response).</summary>
    public void ApplyFingerprint(CertificateInfo info)
    {
        if (_current.Server.Length == 0)
        {
            return;
        }
        _current.Fingerprint = info.Fingerprint;
        _current.TrustedAt = DateTime.UtcNow.ToString("o");
        try
        {
            _store.Save(_data);
            SyncProfiles();
            SelectedProfile = _current;
            RefreshCertificate();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ProfileStoreException)
        {
            Toast("指纹未能保存，请检查配置目录权限。");
        }
    }

    // ---- Connect / session -------------------------------------------------

    public async Task ConnectAsync()
    {
        if (_session != null)
        {
            await DisconnectAsync();
            return;
        }
        if (_probing || _loadError)
        {
            return;
        }
        if (!Commit(showToast: false))
        {
            return;
        }
        var profile = SnapshotCurrent();
        if (profile.Server.Length == 0)
        {
            Toast("请先填写服务器地址。");
            return;
        }
        if (profile.Fingerprint.Length == 0)
        {
            await ProbeAsync();
            return;
        }
        if (profile.Username.Length == 0 || Password.Length == 0)
        {
            Toast("请输入账号和密码。");
            return;
        }

        _lastError = false;
        _stopping = false;
        FormEnabled = false;
        ConnectButtonText = "取消连接";
        StatusText = "正在启动服务";
        DetailText = "正在准备 Link VPN 服务。";
        try
        {
            await _ensureServiceRunning(CancellationToken.None);
        }
        catch (Exception ex)
        {
            _lastError = true;
            StatusText = "连接未完成";
            DetailText = ex is ServiceNotInstalledException or InvalidOperationException
                ? ex.Message
                : "Link VPN 服务启动失败，请重试或以管理员身份检查服务。";
            RestoreControlsAfterSession();
            return;
        }

        StatusText = "正在连接";
        DetailText = "正在建立经过证书验证的连接。";
        VpnPipeClient pipe;
        try
        {
            pipe = await _connectPipe(CancellationToken.None);
        }
        catch (VpnPipeException ex)
        {
            _lastError = true;
            StatusText = "连接未完成";
            DetailText = ex.Message;
            RestoreControlsAfterSession();
            return;
        }
        catch (IOException)
        {
            // The service closed the pipe mid-handshake; never let that kill
            // the window — report it like any other transport failure.
            _lastError = true;
            StatusText = "连接未完成";
            DetailText = Messages.TransportLost;
            RestoreControlsAfterSession();
            return;
        }

        _session = pipe;
        var ended = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _sessionEnded = ended;
        pipe.StartReading(OnFrame, OnSessionClosed);
        try
        {
            // The password crosses the wire exactly once, here, and never again.
            await pipe.SendConnectAsync(new ConnectRequest(
                profile.Server, profile.Username, Password, profile.Fingerprint, profile.AllowLegacy),
                CancellationToken.None);
        }
        catch (VpnPipeException ex)
        {
            _lastError = true;
            DetailText = ex.Message;
            FinishSession();
        }
        catch (IOException)
        {
            _lastError = true;
            DetailText = Messages.TransportLost;
            FinishSession();
        }
    }

    private void OnFrame(IpcFrame frame) => _dispatch(() => HandleFrame(frame));

    private void HandleFrame(IpcFrame frame)
    {
        // While disconnecting, only the idle transition that ends the wait matters.
        if (_stopping && frame is not IpcFrame.ServiceStatus { State: "idle" })
        {
            return;
        }
        switch (frame)
        {
            case IpcFrame.CoreEvent core:
                HandleCoreEvent(core.Name, core.Fields);
                break;
            case IpcFrame.ServiceStatus status:
                HandleServiceStatus(status);
                break;
            case IpcFrame.ServerError error:
                _lastError = true;
                DetailText = Messages.DescribeIpcError(error.Code);
                FinishSession();
                break;
        }
    }

    private void HandleCoreEvent(string name, IReadOnlyDictionary<string, object?> fields)
    {
        switch (name)
        {
            case "status":
                StatusText = IpcFields.GetString(fields, "state") == "verifying" ? "正在验证服务器" : "正在登录";
                DetailText = "正在建立经过证书验证的连接。";
                break;
            case "connected":
                _connectedAt = DateTime.UtcNow;
                StatusText = "已连接";
                DetailText = $"{_current.Name} · 内网地址 {IpcFields.GetString(fields, "address")}";
                ConnectButtonText = "断开";
                var routeCount = IpcFields.GetLong(fields, "routes");
                var skippedRoutes = IpcFields.GetLong(fields, "skipped_routes");
                RouteSubtitle = skippedRoutes > 0
                    ? $"已配置 {routeCount} 条内网路由，跳过 {skippedRoutes} 条（默认路由或覆盖本机网络）"
                    : $"已配置 {routeCount} 条内网路由";
                TestEnabled = true;
                NoteText = IpcFields.GetBool(fields, "legacy")
                    ? "兼容隧道 TLS 1.1 / RC4：请优先使用 SSH、HTTPS 或启用 TLS 的服务。"
                    : "TLS 1.2 / AES 隧道。关闭窗口将断开连接。";
                SaveCredentialAfterConnect();
                break;
            case "traffic":
                if (_connectedAt is { } connectedAt)
                {
                    TrafficText = Messages.FormatTraffic(
                        DateTime.UtcNow - connectedAt,
                        IpcFields.GetLong(fields, "sent"),
                        IpcFields.GetLong(fields, "received"),
                        IpcFields.GetLong(fields, "filtered_packets"));
                }
                break;
            case "error":
                _lastError = true;
                DetailText = Messages.DescribeError(
                    IpcFields.GetString(fields, "code"),
                    Optional(IpcFields.GetString(fields, "stage")),
                    Optional(IpcFields.GetString(fields, "reason")));
                break;
        }
    }

    private static string? Optional(string value) => value.Length == 0 ? null : value;

    private void HandleServiceStatus(IpcFrame.ServiceStatus status)
    {
        switch (status.State)
        {
            case "connecting":
                StatusText = "正在连接";
                DetailText = "正在建立经过证书验证的连接。";
                break;
            case "retry_wait":
                StatusText = "正在等待重试";
                DetailText = status.Seconds is { } seconds
                    ? $"连接失败，{seconds} 秒后自动重试。"
                    : "连接失败，正在自动重试。";
                break;
            case "retry_exhausted":
                _lastError = true;
                DetailText = Messages.Errors["retry_exhausted"];
                FinishSession();
                break;
            case "error":
                _lastError = true;
                if (Optional(status.Code ?? "") is { } code)
                {
                    DetailText = Messages.DescribeError(code, null, null);
                }
                FinishSession();
                break;
            case "idle":
                _sessionEnded?.TrySetResult();
                break;
            case "connected":
                StatusText = "已连接";
                break;
        }
    }

    private void OnSessionClosed(Exception? fault) => _dispatch(() =>
    {
        _sessionEnded?.TrySetResult();
        if (_session == null)
        {
            return;
        }
        _lastError = true;
        DetailText = Messages.TransportLost;
        FinishSession();
    });

    private async Task DisconnectAsync()
    {
        var session = _session;
        if (session == null)
        {
            return;
        }
        _stopping = true;
        StatusText = "正在断开";
        ConnectEnabled = false;
        var ended = _sessionEnded;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            await session.SendDisconnectAsync(timeout.Token);
        }
        catch (Exception ex) when (ex is VpnPipeException or OperationCanceledException or ObjectDisposedException
                                       or IOException)
        {
        }
        if (ended != null)
        {
            await Task.WhenAny(ended.Task, Task.Delay(TimeSpan.FromSeconds(8)));
        }
        if (_session == null)
        {
            return; // OnSessionClosed already finished the session.
        }
        DetailText = "连接已关闭。";
        FinishSession();
    }

    private void FinishSession()
    {
        _session?.Dispose();
        _session = null;
        _sessionEnded = null;
        _stopping = false;
        _connectedAt = null;
        StatusText = _lastError ? "连接未完成" : "尚未连接";
        ConnectButtonText = "连接";
        ConnectEnabled = true;
        FormEnabled = !_loadError;
        TestEnabled = false;
        RouteSubtitle = "连接后配置，断开后自动移除";
        TrafficText = "";
        if (_closing)
        {
            RequestClose?.Invoke();
        }
    }

    private void RestoreControlsAfterSession()
    {
        ConnectButtonText = "连接";
        ConnectEnabled = true;
        FormEnabled = !_loadError;
        TestEnabled = false;
        RouteSubtitle = "连接后配置，断开后自动移除";
        TrafficText = "";
    }

    private void SaveCredentialAfterConnect()
    {
        var profile = SnapshotCurrent();
        var password = Password;
        _ = Task.Run(() =>
        {
            try
            {
                if (profile.SavePassword == true && password.Length > 0)
                {
                    CredentialStore.Put(_store.CredentialsDirectory, profile.Id, password);
                }
                else
                {
                    CredentialStore.Forget(_store.CredentialsDirectory, profile.Id);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
            {
                _dispatch(() => Toast("已连接，但密码未能保存到本机。"));
            }
        });
    }

    // ---- Window lifecycle ---------------------------------------------------

    /// <summary>Port of app.py's close_requested. Returns true when the window
    /// close must be blocked (a disconnect is now in flight, or the commit failed).</summary>
    public bool ShouldBlockClose()
    {
        if (_session != null)
        {
            _closing = true;
            _ = DisconnectAsync();
            return true;
        }
        if (_loadError || _probing)
        {
            return false;
        }
        return !Commit(showToast: false);
    }

    // ---- Connectivity test ---------------------------------------------------

    public async Task TestConnectionAsync()
    {
        string endpoint;
        try
        {
            endpoint = ServerAddress.Normalize(TestTargetText);
            _current.TestTarget = endpoint;
            _store.Save(_data);
        }
        catch (Exception ex) when (ex is ProfileStoreException or IOException or UnauthorizedAccessException)
        {
            Toast("请填写有效的测试地址和端口。");
            return;
        }
        var profileId = _current.Id;
        TestEnabled = false;
        TestSubtitle = "正在检查 TCP 端口…";
        string result;
        try
        {
            var (host, port) = SplitEndpoint(endpoint);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(6));
            using var client = new TcpClient();
            await client.ConnectAsync(host, port, timeout.Token);
            result = "TCP 端口可达 · " + endpoint;
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException or ArgumentOutOfRangeException
                                       or ArgumentException or ObjectDisposedException)
        {
            result = "暂不可达，请检查访问授权或服务状态";
        }
        _dispatch(() =>
        {
            if (_current.Id == profileId)
            {
                TestSubtitle = result;
            }
            TestEnabled = _connectedAt != null;
        });
    }

    private static (string Host, int Port) SplitEndpoint(string endpoint)
    {
        if (endpoint.StartsWith('['))
        {
            var close = endpoint.IndexOf(']');
            var port = int.Parse(endpoint[(close + 2)..], System.Globalization.CultureInfo.InvariantCulture);
            return (endpoint[1..close], port);
        }
        var colon = endpoint.LastIndexOf(':');
        return (endpoint[..colon], int.Parse(endpoint[(colon + 1)..], System.Globalization.CultureInfo.InvariantCulture));
    }

    public void Dispose()
    {
        _session?.Dispose();
        _session = null;
    }
}