using System.Collections.ObjectModel;
using System.IO;
using System.Text.Json;
using LinkVPN.Client.Models;
using LinkVPN.Client.Services;

namespace LinkVPN.Client.ViewModels;

/// <summary>State machine and text for the main window, ported from ui/app.py's
/// Window class onto the Windows architecture (service + named pipe instead of
/// a pkexec helper process). UI-thread affinity is enforced through the injected
/// dispatch hook so the pipe reader thread can feed frames safely.</summary>
public sealed partial class MainViewModel : ViewModelBase, IDisposable
{
    private readonly ProfileStore _store;
    private readonly Func<CancellationToken, Task> _ensureServiceRunning;
    private readonly Func<string, CancellationToken, Task<CertificateInfo?>> _probeCertificate;
    private readonly Func<CancellationToken, Task<VpnPipeClient>> _connectPipe;
    private readonly Action<Action> _dispatch;

    private ProfileData _data = new();
    private Profile _current = new();
    private bool _loadError;
    private bool _loadingProfile;
    private int _generation;

    public MainViewModel(
        ProfileStore store,
        Func<CancellationToken, Task> ensureServiceRunning,
        Func<string, CancellationToken, Task<CertificateInfo?>> probeCertificate,
        Func<CancellationToken, Task<VpnPipeClient>> connectPipe,
        Action<Action> dispatch)
    {
        _store = store;
        _ensureServiceRunning = ensureServiceRunning;
        _probeCertificate = probeCertificate;
        _connectPipe = connectPipe;
        _dispatch = dispatch;
        try
        {
            _data = _store.Load();
            _current = _data.Profiles.First(p => p.Id == _data.Active);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ProfileStoreException
                                       or JsonException or FormatException)
        {
            _loadError = true;
            _current = ProfileRules.NewProfile();
            _data = new ProfileData { Active = _current.Id, Profiles = [_current] };
            DetailText = "连接配置无法读取，原文件已保留。请修复配置后重新打开应用。";
            FormEnabled = false;
            ConnectEnabled = false;
        }
        Profiles.Add(_current);
        _selectedProfile = _current;
        _loadingProfile = true;
        ShowProfileCore();
        _loadingProfile = false;
    }

    // ---- Bindable surface -------------------------------------------------

    private string _statusText = "尚未连接";
    public string StatusText { get => _statusText; private set => Set(ref _statusText, value); }

    private string _detailText = "选择或新建连接，访问授权的内网资源。";
    public string DetailText { get => _detailText; set => Set(ref _detailText, value); }

    private string _trafficText = "";
    public string TrafficText { get => _trafficText; private set => Set(ref _trafficText, value); }

    private string _noteText = "关闭窗口将断开连接。服务以系统账户运行，无需额外授权。";
    public string NoteText { get => _noteText; private set => Set(ref _noteText, value); }

    private string _connectButtonText = "连接";
    public string ConnectButtonText { get => _connectButtonText; private set => Set(ref _connectButtonText, value); }

    private bool _connectEnabled = true;
    public bool ConnectEnabled { get => _connectEnabled; private set => Set(ref _connectEnabled, value); }

    private bool _formEnabled = true;
    public bool FormEnabled { get => _formEnabled; private set => Set(ref _formEnabled, value); }

    private string _certTitle = "证书尚未确认";
    public string CertTitle { get => _certTitle; private set => Set(ref _certTitle, value); }

    private string _certSubtitle = "首次连接前，请检查并确认当前服务器证书";
    public string CertSubtitle { get => _certSubtitle; private set => Set(ref _certSubtitle, value); }

    private string _certButtonText = "检查证书";
    public string CertButtonText { get => _certButtonText; private set => Set(ref _certButtonText, value); }

    private string _routeSubtitle = "连接后配置，断开后自动移除";
    public string RouteSubtitle { get => _routeSubtitle; private set => Set(ref _routeSubtitle, value); }

    private string _testSubtitle = "检查指定内网服务的 TCP 端口";
    public string TestSubtitle { get => _testSubtitle; private set => Set(ref _testSubtitle, value); }

    private bool _testEnabled;
    public bool TestEnabled { get => _testEnabled; private set => Set(ref _testEnabled, value); }

    public ObservableCollection<Profile> Profiles { get; } = [];

    private Profile? _selectedProfile;
    public Profile? SelectedProfile
    {
        get => _selectedProfile;
        set
        {
            if (!Set(ref _selectedProfile, value))
            {
                return;
            }
            if (value != null)
            {
                SelectProfile(value);
            }
        }
    }

    private string _nameText = "";
    public string NameText { get => _nameText; set => Set(ref _nameText, value); }

    private string _serverText = "";
    public string ServerText { get => _serverText; set => Set(ref _serverText, value); }

    private string _usernameText = "";
    public string UsernameText { get => _usernameText; set => Set(ref _usernameText, value); }

    private string _password = "";
    /// <summary>Held in memory only; never written to disk except through the
    /// DPAPI credential store after a successful connection.</summary>
    public string Password { get => _password; set => Set(ref _password, value); }

    // Username value seen by the last UsernameChanged pass; the view fires that
    // method on every TextChanged, including programmatic pushes of the same
    // text, so only a genuine change may invalidate the typed password.
    private string _lastUsername = "";

    private bool _rememberPassword = true;
    public bool RememberPassword { get => _rememberPassword; set => Set(ref _rememberPassword, value); }

    private bool _allowLegacy;
    public bool AllowLegacy { get => _allowLegacy; set => Set(ref _allowLegacy, value); }

    private string _legacySubtitle = "旧版 TLS 1.1 / RC4；仅在服务器需要且你接受风险时开启";
    public string LegacySubtitle { get => _legacySubtitle; set => Set(ref _legacySubtitle, value); }

    private string _testTargetText = "";
    public string TestTargetText { get => _testTargetText; set => Set(ref _testTargetText, value); }

    private string? _toastMessage;
    public string? ToastMessage { get => _toastMessage; private set => Set(ref _toastMessage, value); }

    public bool LoadError => _loadError;

    /// <summary>The profile currently shown in the form (read-only use by views).</summary>
    public Profile CurrentProfile => _current;

    // ---- View interactions -------------------------------------------------

    public event Action<CertificateInfo>? ProbeObserved;
    public event Action? RequestClose;
    public event Action<Profile>? ConfirmDeleteRequested;

    public void Toast(string message) => _dispatch(() => ToastMessage = message);
    public void ClearToast() => ToastMessage = null;

    public void SetPassword(string value) => Password = value;

    public void RequestDeleteCurrent()
    {
        if (_session != null || _probing || _loadError)
        {
            return;
        }
        ConfirmDeleteRequested?.Invoke(_current);
    }

    public void DeleteProfile(Profile profile)
    {
        if (_session != null || _probing)
        {
            return;
        }
        try
        {
            CredentialStore.Forget(_store.CredentialsDirectory, profile.Id);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Toast("凭据未能删除，连接配置已保留。");
            return;
        }
        var profiles = _data.Profiles.Where(p => p.Id != profile.Id).ToList();
        Profile active;
        if (profiles.Count == 0)
        {
            active = ProfileRules.NewProfile();
            profiles.Add(active);
        }
        else
        {
            active = profiles[0];
        }
        _data = new ProfileData { Version = 1, Active = active.Id, Profiles = profiles };
        try
        {
            _store.Save(_data);
        }
        catch (Exception ex) when (ex is IOException or ProfileStoreException)
        {
            Toast("连接信息无法保存，请检查配置目录权限。");
            return;
        }
        _current = active;
        ShowProfileCore();
    }

    public void AddProfile()
    {
        if (!Commit(showToast: false))
        {
            return;
        }
        if (_data.Profiles.Count >= ProfileRules.MaxProfiles)
        {
            Toast("最多保存 100 个连接。");
            return;
        }
        var profile = ProfileRules.NewProfile();
        _data.Profiles.Add(profile);
        _data.Active = profile.Id;
        try
        {
            _store.Save(_data);
        }
        catch (Exception ex) when (ex is IOException or ProfileStoreException)
        {
            _data.Profiles.RemoveAt(_data.Profiles.Count - 1);
            Toast("连接信息无法保存，请检查配置目录权限。");
            return;
        }
        _current = profile;
        ShowProfileCore();
    }

    public void SaveClicked() => Commit(showToast: true);

    private void SelectProfile(Profile wanted)
    {
        if (_loadingProfile || _session != null || _probing || wanted.Id == _current.Id)
        {
            if (_loadingProfile && wanted.Id != _current.Id)
            {
                // The ComboBox moved before we could refuse; snap it back.
                _selectedProfile = _current;
                OnPropertyChanged(nameof(SelectedProfile));
            }
            return;
        }
        if (!Commit(showToast: false))
        {
            _selectedProfile = _current;
            OnPropertyChanged(nameof(SelectedProfile));
            return;
        }
        _data.Active = wanted.Id;
        try
        {
            _store.Save(_data);
        }
        catch (Exception ex) when (ex is IOException or ProfileStoreException)
        {
            _selectedProfile = _current;
            OnPropertyChanged(nameof(SelectedProfile));
            return;
        }
        _current = wanted;
        ShowProfileCore();
    }

    private void ShowProfileCore()
    {
        _loadingProfile = true;
        _generation++;
        var profile = _current;
        NameText = profile.Name;
        ServerText = profile.Server;
        UsernameText = profile.Username;
        _lastUsername = profile.Username;
        Password = "";
        RememberPassword = profile.SavePassword == true;
        AllowLegacy = profile.AllowLegacy;
        TestTargetText = profile.TestTarget;
        TestSubtitle = "检查指定内网服务的 TCP 端口";
        RefreshCertificate();
        SyncProfiles();
        SelectedProfile = profile;
        _loadingProfile = false;
        LoadSecret();
    }

    private void SyncProfiles()
    {
        // Commit/Add/Delete replace Profile instances (sanitize returns new
        // objects), so the ComboBox source is rebuilt from the live data.
        Profiles.Clear();
        foreach (var profile in _data.Profiles)
        {
            Profiles.Add(profile);
        }
    }

    private void RefreshCertificate()
    {
        var pin = _current.Fingerprint;
        CertTitle = pin.Length > 0 ? "证书指纹已固定" : "证书尚未确认";
        CertSubtitle = pin.Length > 0
            ? "SHA-256  " + pin[..16] + "…" + pin[^12..]
            : "首次连接前，请检查并确认当前服务器证书";
    }

    private Profile SnapshotCurrent() => new()
    {
        Id = _current.Id,
        Name = _current.Name,
        Server = _current.Server,
        Username = _current.Username,
        Fingerprint = _current.Fingerprint,
        TrustedAt = _current.TrustedAt,
        AllowLegacy = _current.AllowLegacy,
        SavePassword = _current.SavePassword,
        TestTarget = _current.TestTarget,
    };

    /// <summary>Port of app.py's commit(): validates, applies endpoint-change
    /// resets, sanitizes, saves atomically, and forgets stale credentials.</summary>
    public bool Commit(bool showToast = false)
    {
        if (_loadError || _session != null || _probing)
        {
            return false;
        }
        var old = SnapshotCurrent();
        var updated = SnapshotCurrent();
        try
        {
            var changed = ProfileRules.UpdateEndpoint(updated, ServerText);
            var reset = changed && old.Server.Length > 0;
            updated.Name = NameText.Trim();
            updated.Username = reset ? "" : UsernameText.Trim();
            updated.AllowLegacy = reset ? false : AllowLegacy;
            updated.SavePassword = RememberPassword;
            updated.TestTarget = TestTargetText.Trim();
            updated = ProfileRules.Sanitize(updated);
            var data = new ProfileData
            {
                Version = 1,
                Active = _data.Active,
                Profiles = _data.Profiles.Select(p => p.Id == old.Id ? updated : p).ToList(),
            };
            _store.Save(data);
            _data = data;
            _current = updated;
            ServerText = updated.Server;
            SyncProfiles();
            SelectedProfile = updated;
            RefreshCertificate();
            if (changed)
            {
                _generation++;
            }
            if (reset)
            {
                _loadingProfile = true;
                UsernameText = "";
                _lastUsername = "";
                Password = "";
                AllowLegacy = false;
                _loadingProfile = false;
                Toast("服务器已更改。请重新填写账号并确认新服务器证书。");
            }
            else if (showToast)
            {
                Toast("连接已保存。密码将在连接成功后按设置保存。");
            }
            if ((old.Server, old.Username) != (updated.Server, updated.Username) || updated.SavePassword != true)
            {
                ForgetPassword(old);
            }
            return true;
        }
        catch (ProfileStoreException ex)
        {
            Toast(ex.Message);
            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Toast("连接信息无法保存，请检查配置目录权限。");
            return false;
        }
    }

    private void LoadSecret()
    {
        var profile = SnapshotCurrent();
        profile.Username = UsernameText.Trim();
        var generation = _generation;
        if (!RememberPassword || profile.Server.Length == 0 || profile.Username.Length == 0)
        {
            return;
        }
        _ = Task.Run(() =>
        {
            var password = CredentialStore.Get(_store.CredentialsDirectory, profile.Id);
            if (password == null)
            {
                return;
            }
            _dispatch(() =>
            {
                if (generation == _generation && profile.Id == _current.Id && profile.Server == _current.Server
                    && UsernameText.Trim() == profile.Username && Password.Length == 0)
                {
                    Password = password;
                }
            });
        });
    }

    /// <summary>Port of app.py's username_changed: a new username invalidates the
    /// in-memory password and re-reads the credential for that account.</summary>
    public void UsernameChanged()
    {
        if (_loadingProfile)
        {
            return;
        }
        if (_usernameText == _lastUsername)
        {
            return;
        }
        _lastUsername = _usernameText;
        _generation++;
        Password = "";
        LoadSecret();
    }

    private void ForgetPassword(Profile old)
    {
        _ = Task.Run(() =>
        {
            try
            {
                CredentialStore.Forget(_store.CredentialsDirectory, old.Id);
            }
            catch (Exception)
            {
                _dispatch(() => Toast("旧凭据未能清除，请检查本机凭据目录。"));
            }
        });
    }
}