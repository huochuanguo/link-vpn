using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text.Json;
using LinkVPN.Client.Models;

namespace LinkVPN.Client.Services;

public sealed class VpnPipeException(string code, string message) : Exception(message)
{
    public string Code { get; } = code;
}

/// <summary>Client for the resident service's message-mode named pipe
/// (\\.\pipe\Global\LinkVPN.Ipc.v1).
///
/// Two hard-won rules from the Go side apply here as well:
/// 1. All I/O is overlapped (PipeOptions.Asynchronous). A pending synchronous
///    read on a pipe handle blocks writes on the same handle, so the GUI must
///    never mix sync reads with writes.
/// 2. Client handles default to byte read mode, which merges consecutive server
///    messages; the handle is switched to message mode right after connecting so
///    every ReadAsync returns exactly one framed JSON document.
///
/// Server identity: pipe handles cannot expose their owner SID to the client
/// (GetSecurityInfo does not support pipes), so verification rests on the
/// Global\ namespace (only SeCreateGlobalPrivilege holders can create it), the
/// SCM LocalSystem check in ServiceControl, and the hello_ok fields validated
/// in the handshake.</summary>
public sealed class VpnPipeClient : IDisposable
{
    public const string PipeName = @"Global\LinkVPN.Ipc.v1";
    public const string ExpectedService = "link-vpn";
    private const int MaxFrame = 16384;
    private const int ConnectTimeoutMilliseconds = 10_000;
    private const int HandshakeTimeoutSeconds = 10;

    private const uint PipeReadModeMessage = 0x00000002;

    private readonly string _expectedVersion;
    private readonly string _pipeName;
    private readonly NamedPipeClientStream _stream;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private CancellationTokenSource? _readCancellation;
    private Task? _readLoop;
    private Action<IpcFrame>? _onFrame;
    private Action<Exception?>? _onClosed;
    private volatile bool _disposed;

    public VpnPipeClient(string expectedVersion, string? pipeNameOverride = null)
    {
        _expectedVersion = expectedVersion;
        _pipeName = pipeNameOverride ?? PipeName;
        _stream = new NamedPipeClientStream(".", _pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
    }

    /// <summary>Connects, forces message read mode, performs the hello handshake
    /// and validates the service identity fields.</summary>
    public async Task ConnectAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            await Task.Run(() => _stream.Connect(ConnectTimeoutMilliseconds), cancellationToken);
        }
        catch (Exception ex) when (ex is TimeoutException or IOException or UnauthorizedAccessException)
        {
            throw new VpnPipeException("connect_failed", "无法连接到 Link VPN 服务，请确认服务已启动。");
        }
        try
        {
            EnableMessageReadMode();
            await HandshakeAsync(cancellationToken);
        }
        catch
        {
            _stream.Dispose();
            throw;
        }
    }

    /// <summary>Starts the background frame reader. onFrame runs on the reader
    /// thread; onClosed fires exactly once when the pipe ends (exception null =
    /// clean end).</summary>
    public void StartReading(Action<IpcFrame> onFrame, Action<Exception?> onClosed)
    {
        ArgumentNullException.ThrowIfNull(onFrame);
        ArgumentNullException.ThrowIfNull(onClosed);
        _onFrame = onFrame;
        _onClosed = onClosed;
        _readCancellation = new CancellationTokenSource();
        _readLoop = Task.Run(() => ReadLoopAsync(_readCancellation.Token));
    }

    public Task SendConnectAsync(ConnectRequest request, CancellationToken cancellationToken = default) =>
        SendFrameAsync(new ConnectFrame(1, "connect", request), cancellationToken);

    public Task SendDisconnectAsync(CancellationToken cancellationToken = default) =>
        SendFrameAsync(new CommandFrame(1, "disconnect"), cancellationToken);

    public Task SendStatusAsync(CancellationToken cancellationToken = default) =>
        SendFrameAsync(new CommandFrame(1, "status"), cancellationToken);

    private async Task SendFrameAsync(object frame, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var payload = JsonSerializer.SerializeToUtf8Bytes(frame);
        if (payload.Length > MaxFrame)
        {
            throw new VpnPipeException("frame_too_large", "请求数据过大，已被客户端拒绝。");
        }
        await _writeLock.WaitAsync(cancellationToken);
        try
        {
            await _stream.WriteAsync(payload, cancellationToken);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private async Task HandshakeAsync(CancellationToken cancellationToken)
    {
        await SendFrameAsync(new HelloFrame(1, "hello"), cancellationToken);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(HandshakeTimeoutSeconds));
        var buffer = new byte[MaxFrame];
        int read;
        try
        {
            read = await _stream.ReadAsync(buffer, timeout.Token);
        }
        catch (OperationCanceledException)
        {
            throw new VpnPipeException("handshake_timeout", "Link VPN 服务没有响应，请重试。");
        }
        if (read == 0)
        {
            throw new VpnPipeException("service_stopped", "Link VPN 服务在握手时停止了。");
        }
        if (ParseFrame(buffer.AsSpan(0, read)) is not IpcFrame.HelloOk hello ||
            hello.Service != ExpectedService || hello.Version != _expectedVersion)
        {
            throw new VpnPipeException("version_mismatch",
                $"Link VPN 服务身份校验失败（{_expectedVersion}），请重新安装或重启服务。");
        }
    }

    private async Task ReadLoopAsync(CancellationToken cancellationToken)
    {
        var buffer = new byte[MaxFrame];
        Exception? fault = null;
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                var read = await _stream.ReadAsync(buffer, cancellationToken);
                if (read == 0)
                {
                    break;
                }
                _onFrame?.Invoke(ParseFrame(buffer.AsSpan(0, read)));
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not ObjectDisposedException)
        {
            fault = ex;
        }
        if (!_disposed)
        {
            _onClosed?.Invoke(fault);
        }
    }

    private static IpcFrame ParseFrame(ReadOnlySpan<byte> data)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(data.ToArray());
        }
        catch (JsonException)
        {
            throw new VpnPipeException("protocol", "服务端返回了无法解析的数据。");
        }
        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("v", out var version) || version.ValueKind != JsonValueKind.Number ||
                version.GetInt32() != 1 ||
                !root.TryGetProperty("type", out var type))
            {
                throw new VpnPipeException("protocol", "服务端返回了不符合协议的帧。");
            }
            switch (type.GetString())
            {
                case "hello_ok":
                    return new IpcFrame.HelloOk(
                        ReadRequiredString(root, "service"),
                        ReadRequiredString(root, "version"),
                        root.TryGetProperty("pid", out var pid) && pid.TryGetInt64(out var pidValue) ? pidValue : 0);
                case "status":
                    return new IpcFrame.ServiceStatus(
                        ReadRequiredString(root, "state"),
                        root.TryGetProperty("attempt", out var attempt) && attempt.TryGetInt32(out var attemptValue) ? attemptValue : 0,
                        root.TryGetProperty("code", out var code) ? code.GetString() : null,
                        root.TryGetProperty("seconds", out var seconds) && seconds.TryGetInt32(out var secondsValue) ? secondsValue : null);
                case "error":
                    return new IpcFrame.ServerError(ReadRequiredString(root, "code"));
                case "event":
                    return new IpcFrame.CoreEvent(ReadRequiredString(root, "event"), IpcFields.Flatten(root));
                default:
                    return new IpcFrame.Unknown();
            }
        }
    }

    private static string ReadRequiredString(JsonElement root, string name) =>
        root.TryGetProperty(name, out var property) && property.ValueKind == JsonValueKind.String
            ? property.GetString() ?? ""
            : throw new VpnPipeException("protocol", $"服务端帧缺少字段 {name}。");

    private void EnableMessageReadMode()
    {
        var handle = _stream.SafePipeHandle.DangerousGetHandle();
        var mode = PipeReadModeMessage;
        if (!SetNamedPipeHandleState(handle, ref mode, IntPtr.Zero, IntPtr.Zero))
        {
            throw new VpnPipeException("pipe_mode", "无法将管道切换到消息模式。");
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;
        try
        {
            _readCancellation?.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
        _stream.Dispose();
        _writeLock.Dispose();
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetNamedPipeHandleState(IntPtr hPipe, ref uint dwMode, IntPtr lpMaxCollectionCount, IntPtr lpCollectDataTimeout);
}