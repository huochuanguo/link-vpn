using System.ComponentModel;
using System.Runtime.InteropServices;
using System.ServiceProcess;

namespace LinkVPN.Client.Services;

public sealed class ServiceNotInstalledException(string message) : Exception(message);

/// <summary>Starts the resident "LinkVPN" service and verifies its identity
/// before the GUI is allowed to send credentials.
///
/// The service's pipe owner cannot be read back by the client (named pipe
/// handles are not queryable through GetSecurityInfo), so identity rests on
/// three checks that an ordinary user *can* perform:
/// 1. The pipe lives in Global\, where only SeCreateGlobalPrivilege holders
///    (SYSTEM and administrators) can create objects — no ordinary user can
///    squat the name.
/// 2. SCM reports the service Running and configured to run as LocalSystem;
///    the service DACL lets Authenticated Users read the config.
/// 3. The pipe handshake validates the hello_ok service/version fields.</summary>
public sealed class ServiceControl(string serviceName = "LinkVPN")
{
    private const int ScManagerConnect = 0x0001;
    private const int ServiceQueryConfig = 0x0001;
    private static readonly string[] TrustedAccounts = ["LocalSystem", "NT Authority\\LocalSystem"];

    public bool IsInstalled()
    {
        try
        {
            using var service = new ServiceController(serviceName);
            _ = service.Status;
            return true;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    public Task EnsureRunningAsync(CancellationToken cancellationToken = default) => Task.Run(() =>
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var service = new ServiceController(serviceName);
        ServiceControllerStatus status;
        try
        {
            status = service.Status;
        }
        catch (InvalidOperationException)
        {
            throw new ServiceNotInstalledException("未找到 Link VPN 服务，请先运行安装程序。");
        }

        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(20);
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (status == ServiceControllerStatus.Running)
            {
                VerifyTrustedAccount();
                return;
            }
            if (DateTime.UtcNow >= deadline)
            {
                throw new InvalidOperationException("Link VPN 服务启动超时，请重试或以管理员身份检查服务状态。");
            }
            if (status is ServiceControllerStatus.Stopped or ServiceControllerStatus.StopPending)
            {
                try
                {
                    service.Start();
                }
                catch (Win32Exception)
                {
                    throw new InvalidOperationException("Link VPN 服务启动被拒绝，请以管理员身份检查服务状态。");
                }
                catch (InvalidOperationException)
                {
                    // Already starting or started by someone else; the poll below
                    // picks the state up on the next round.
                }
            }
            Thread.Sleep(250);
            service.Refresh();
            status = service.Status;
        }
    }, cancellationToken);

    private void VerifyTrustedAccount()
    {
        var account = QueryServiceStartName(serviceName);
        if (account == null)
        {
            throw new InvalidOperationException("无法读取 Link VPN 服务的账户配置，为安全起见已拒绝连接。");
        }
        if (!TrustedAccounts.Any(trusted => string.Equals(trusted, account.Trim(), StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException("Link VPN 服务未配置为系统账户运行，为安全起见已拒绝连接。");
        }
    }

    private static string? QueryServiceStartName(string serviceName)
    {
        var manager = OpenSCManager(null, null, ScManagerConnect);
        if (manager == IntPtr.Zero)
        {
            return null;
        }
        try
        {
            var service = OpenService(manager, serviceName, ServiceQueryConfig);
            if (service == IntPtr.Zero)
            {
                return null;
            }
            try
            {
                var bufferSize = 8192;
                var buffer = Marshal.AllocHGlobal(bufferSize);
                try
                {
                    if (!QueryServiceConfig(service, buffer, bufferSize, out _))
                    {
                        return null;
                    }
                    var config = Marshal.PtrToStructure<QueryServiceConfigNative>(buffer);
                    return config.LpServiceStartName;
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
            finally
            {
                CloseServiceHandle(service);
            }
        }
        finally
        {
            CloseServiceHandle(manager);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct QueryServiceConfigNative
    {
        public int DwServiceType;
        public int DwStartType;
        public int DwErrorControl;
        [MarshalAs(UnmanagedType.LPWStr)] public string? LpBinaryPathName;
        [MarshalAs(UnmanagedType.LPWStr)] public string? LpLoadOrderGroup;
        public int DwTagId;
        public IntPtr LpDependencies;
        [MarshalAs(UnmanagedType.LPWStr)] public string? LpServiceStartName;
        [MarshalAs(UnmanagedType.LPWStr)] public string? LpDisplayName;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManager(string? machineName, string? databaseName, int access);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenService(IntPtr scmManager, string lpServiceName, int desiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryServiceConfig(IntPtr service, IntPtr serviceConfig, int cbBufSize, out int pcbBytesNeeded);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr handle);
}