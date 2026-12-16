using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Text.Json;
using LinkVPN.Client.Models;
using LinkVPN.Client.Services;

namespace LinkVPN.Client.Tests;

/// <summary>End-to-end pipe transport tests against a real .NET message-mode
/// pipe server. These lock in the two rules the Go side proved the hard way:
/// overlapped I/O (concurrent read+write must not deadlock) and message-mode
/// reads (back-to-back server writes must arrive as separate frames).</summary>
public class PipeTransportTests
{
    private const string TestVersion = "9.9.9-test";

    private static readonly byte[] HelloOk =
        """{"v":1,"type":"hello_ok","service":"link-vpn","version":"9.9.9-test","pid":4242}"""u8.ToArray();

    private static readonly byte[] StatusFrame =
        """{"v":1,"type":"status","state":"idle","attempt":0}"""u8.ToArray();

    private static readonly byte[] TrafficFrame =
        """{"v":1,"type":"event","event":"traffic","sent":11,"received":13,"filtered_packets":0}"""u8.ToArray();

    private static string UniquePipeName() => "LinkVPN.Test." + Guid.NewGuid().ToString("N");

    /// <summary>Reads one message; returns null when the peer closed the pipe.</summary>
    private static async Task<JsonDocument?> ReadMessageAsync(Stream stream)
    {
        var buffer = new byte[16384];
        var read = await stream.ReadAsync(buffer);
        if (read == 0)
        {
            return null;
        }
        return JsonDocument.Parse(buffer.AsMemory(0, read));
    }

    [Fact]
    public async Task HandshakeKeepsEveryMessageSeparate()
    {
        var pipeName = UniquePipeName();
        using var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Message, PipeOptions.Asynchronous);
        var serverWork = Task.Run(async () =>
        {
            await server.WaitForConnectionAsync();
            using var hello = await ReadMessageAsync(server);
            Assert.NotNull(hello);
            Assert.Equal("hello", hello!.RootElement.GetProperty("type").GetString());
            await server.WriteAsync(HelloOk);
            // Serve commands until the client disconnects. On each status reply,
            // also push three traffic frames back-to-back: in byte read mode a
            // client would see them coalesced; in message mode it must see three.
            try
            {
                while (true)
                {
                    using var frame = await ReadMessageAsync(server);
                    if (frame == null)
                    {
                        break;
                    }
                    if (frame.RootElement.GetProperty("type").GetString() != "status")
                    {
                        continue;
                    }
                    await server.WriteAsync(StatusFrame);
                    await server.WriteAsync(TrafficFrame);
                    await server.WriteAsync(TrafficFrame);
                    await server.WriteAsync(TrafficFrame);
                }
            }
            catch (IOException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
            catch (OperationCanceledException)
            {
            }
        });

        using var client = new VpnPipeClient(TestVersion, pipeName);
        await client.ConnectAsync();

        var frames = new ConcurrentQueue<IpcFrame>();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var token = timeout.Token;
        client.StartReading(frame => frames.Enqueue(frame), _ => { });
        await client.SendStatusAsync(token);

        while (frames.Count(f => f is IpcFrame.CoreEvent { Name: "traffic" }) < 3 && !token.IsCancellationRequested)
        {
            await Task.Delay(50, token.IsCancellationRequested ? CancellationToken.None : token);
        }

        Assert.Single(frames.OfType<IpcFrame.ServiceStatus>());
        Assert.Equal(3, frames.Count(f => f is IpcFrame.CoreEvent { Name: "traffic" }));
        foreach (var traffic in frames.OfType<IpcFrame.CoreEvent>().Where(f => f.Name == "traffic"))
        {
            Assert.Equal(11L, IpcFields.GetLong(traffic.Fields, "sent"));
            Assert.Equal(13L, IpcFields.GetLong(traffic.Fields, "received"));
        }

        client.Dispose();
        await serverWork.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task ReadsAndWritesProceedConcurrently()
    {
        var pipeName = UniquePipeName();
        using var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Message, PipeOptions.Asynchronous);
        var serverWork = Task.Run(async () =>
        {
            await server.WaitForConnectionAsync();
            using var hello = await ReadMessageAsync(server);
            Assert.NotNull(hello);
            Assert.Equal("hello", hello!.RootElement.GetProperty("type").GetString());
            await server.WriteAsync(HelloOk);
            var served = 0;
            try
            {
                while (served < 5)
                {
                    using var frame = await ReadMessageAsync(server);
                    if (frame == null)
                    {
                        break;
                    }
                    if (frame.RootElement.GetProperty("type").GetString() != "status")
                    {
                        continue;
                    }
                    served++;
                    await server.WriteAsync(StatusFrame);
                    await server.WriteAsync(TrafficFrame);
                }
            }
            catch (IOException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        });

        using var client = new VpnPipeClient(TestVersion, pipeName);
        await client.ConnectAsync();
        var frames = new ConcurrentQueue<IpcFrame>();
        client.StartReading(frame => frames.Enqueue(frame), _ => { });

        // Five concurrent writes while the reader is already running: a pending
        // synchronous read would deadlock the writes here (the Go-side lesson).
        using var writesTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await Task.WhenAll(Enumerable.Range(0, 5)
            .Select(_ => client.SendStatusAsync(writesTimeout.Token)));

        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(10);
        while (frames.Count(f => f is IpcFrame.ServiceStatus) < 5 && DateTime.UtcNow < deadline)
        {
            await Task.Delay(50);
        }

        Assert.Equal(5, frames.Count(f => f is IpcFrame.ServiceStatus));
        Assert.Equal(5, frames.Count(f => f is IpcFrame.CoreEvent { Name: "traffic" }));

        client.Dispose();
        await serverWork.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task RejectsForeignServiceVersion()
    {
        var pipeName = UniquePipeName();
        using var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Message, PipeOptions.Asynchronous);
        var serverWork = Task.Run(async () =>
        {
            await server.WaitForConnectionAsync();
            await ReadMessageAsync(server); // hello, discarded
            await server.WriteAsync(
                """{"v":1,"type":"hello_ok","service":"link-vpn","version":"0.0.1-other","pid":1}"""u8.ToArray());
            await Task.Delay(200);
        });

        using var client = new VpnPipeClient(TestVersion, pipeName);
        var error = await Assert.ThrowsAsync<VpnPipeException>(() => client.ConnectAsync());
        Assert.Equal("version_mismatch", error.Code);

        await serverWork;
    }

    [Fact]
    public async Task RejectsForeignServiceName()
    {
        var pipeName = UniquePipeName();
        using var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Message, PipeOptions.Asynchronous);
        var serverWork = Task.Run(async () =>
        {
            await server.WaitForConnectionAsync();
            await ReadMessageAsync(server); // hello, discarded
            await server.WriteAsync(
                """{"v":1,"type":"hello_ok","service":"something-else","version":"9.9.9-test","pid":1}"""u8.ToArray());
            await Task.Delay(200);
        });

        using var client = new VpnPipeClient(TestVersion, pipeName);
        var error = await Assert.ThrowsAsync<VpnPipeException>(() => client.ConnectAsync());
        Assert.Equal("version_mismatch", error.Code);

        await serverWork;
    }
}