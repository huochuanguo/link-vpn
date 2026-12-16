using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using LinkVPN.Client.Models;
using LinkVPN.Client.ViewModels;

namespace LinkVPN.Client.Views;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;
    private readonly DispatcherTimer _toastTimer;
    private bool _allowClose;
    private bool _suppressPasswordSync;

    public MainWindow(MainViewModel viewModel)
    {
        _viewModel = viewModel;
        InitializeComponent();
        DataContext = viewModel;
        _toastTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(4) };
        _toastTimer.Tick += (_, _) =>
        {
            _toastTimer.Stop();
            ToastBar.Visibility = Visibility.Collapsed;
            _viewModel.ClearToast();
        };
        viewModel.PropertyChanged += OnViewModelPropertyChanged;
        viewModel.ProbeObserved += info => ShowFingerprintDialog(info);
        viewModel.RequestClose += () =>
        {
            _allowClose = true;
            Close();
        };
        viewModel.ConfirmDeleteRequested += ConfirmDelete;
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        switch (e.PropertyName)
        {
            case nameof(MainViewModel.ToastMessage):
                if (_viewModel.ToastMessage != null)
                {
                    ToastText.Text = _viewModel.ToastMessage;
                    ToastBar.Visibility = Visibility.Visible;
                    _toastTimer.Stop();
                    _toastTimer.Start();
                }
                break;
            case nameof(MainViewModel.Password):
                if (PasswordInput.Password != _viewModel.Password)
                {
                    _suppressPasswordSync = true;
                    PasswordInput.Password = _viewModel.Password;
                    _suppressPasswordSync = false;
                }
                break;
        }
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_allowClose && _viewModel.ShouldBlockClose())
        {
            e.Cancel = true;
        }
        base.OnClosing(e);
    }

    private async void Connect_Click(object sender, RoutedEventArgs e) => await _viewModel.ConnectAsync();

    private void Add_Click(object sender, RoutedEventArgs e)
    {
        _viewModel.AddProfile();
        ServerInput.Focus();
        ServerInput.SelectAll();
    }

    private void Remove_Click(object sender, RoutedEventArgs e) => _viewModel.RequestDeleteCurrent();

    private void ConfirmDelete(Profile profile)
    {
        var choice = MessageBox.Show(this, "将删除连接配置和对应的本机密码。", "删除此连接？",
            MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (choice == MessageBoxResult.Yes)
        {
            _viewModel.DeleteProfile(profile);
        }
    }

    private void Save_Click(object sender, RoutedEventArgs e) => _viewModel.SaveClicked();

    private async void Probe_Click(object sender, RoutedEventArgs e) => await _viewModel.ProbeAsync();

    private async void Test_Click(object sender, RoutedEventArgs e) => await _viewModel.TestConnectionAsync();

    private void Username_Changed(object sender, TextChangedEventArgs e)
    {
        if (sender is TextBox box)
        {
            _viewModel.UsernameText = box.Text;
        }
        _viewModel.UsernameChanged();
    }

    private void Password_Changed(object sender, RoutedEventArgs e)
    {
        if (!_suppressPasswordSync)
        {
            _viewModel.SetPassword(PasswordInput.Password);
        }
    }

    private void About_Click(object sender, RoutedEventArgs e) => MessageBox.Show(this,
        $"Link VPN {App.ClientVersion}\n\n" +
        "Windows VPN 客户端\n\n" +
        "支持多个服务器配置、账号密码登录、内网直连和连接检查。\n\n" +
        "密码由本机 DPAPI 加密保存；服务器证书逐次验证；数据面由系统服务承载。\n\n" +
        "兼容模式的加密限制由服务器决定。本软件尚未经过独立安全审计。\n\n" +
        "许可证：AGPL-3.0。授权与来源说明见随附文档。",
        "关于 Link VPN", MessageBoxButton.OK, MessageBoxImage.Information);

    private void ShowFingerprintDialog(CertificateInfo info)
    {
        var currentPin = _viewModel.CurrentProfile.Fingerprint;
        var matches = string.Equals(info.Fingerprint, currentPin, StringComparison.OrdinalIgnoreCase);
        var dialog = new FingerprintDialog(info, matches, currentPin.Length > 0) { Owner = this };
        if (dialog.ShowDialog() == true)
        {
            _viewModel.ApplyFingerprint(info);
        }
    }
}