using System.IO;
using System.Reflection;
using System.Windows;
using System.Windows.Threading;
using LinkVPN.Client.Services;
using LinkVPN.Client.ViewModels;
using LinkVPN.Client.Views;

namespace LinkVPN.Client;

public partial class App : Application
{
    /// <summary>Version this GUI expects from the service (hello_ok check).</summary>
    public static string ClientVersion { get; } = ReadVersion();

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        // A VPN client window dying on an unexpected exception leaves the user
        // with no error at all; surface it and keep the window alive.
        DispatcherUnhandledException += (_, args) =>
        {
            MessageBox.Show(
                $"发生未处理的错误，界面将继续运行。\n\n{args.Exception.Message}",
                "Link VPN", MessageBoxButton.OK, MessageBoxImage.Warning);
            args.Handled = true;
        };
        var store = new ProfileStore();
        var serviceControl = new ServiceControl();
        var probe = new ProbeClient(Path.Combine(AppContext.BaseDirectory, "link-core.exe"));
        var viewModel = new MainViewModel(
            store,
            cancellationToken => serviceControl.EnsureRunningAsync(cancellationToken),
            (server, cancellationToken) => probe.ProbeAsync(server, cancellationToken),
            async cancellationToken =>
            {
                var client = new VpnPipeClient(ClientVersion);
                try
                {
                    await client.ConnectAsync(cancellationToken);
                    return client;
                }
                catch
                {
                    client.Dispose();
                    throw;
                }
            },
            action => Dispatcher.Invoke(action));
        var window = new MainWindow(viewModel);
        MainWindow = window;
        window.Show();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        // The view disconnects before closing; nothing else holds resources.
        base.OnExit(e);
    }

    private static string ReadVersion()
    {
        var information = Assembly.GetExecutingAssembly()
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0";
        var plus = information.IndexOf('+');
        return plus >= 0 ? information[..plus] : information;
    }
}