using System.Windows;
using LinkVPN.Client.Models;

namespace LinkVPN.Client.Views;

/// <summary>Port of app.py's probe_finished dialog: shows the observed
/// certificate and only lets the fingerprint be pinned after an explicit
/// confirmation (required when it does not match the stored one).</summary>
public partial class FingerprintDialog : Window
{
    public FingerprintDialog(CertificateInfo info, bool matches, bool hasExistingPin)
    {
        InitializeComponent();
        Heading.Text = matches ? "证书指纹一致" : hasExistingPin ? "服务器证书发生变化" : "确认服务器身份";
        BodyText.Text = matches
            ? "当前证书与固定的指纹一致。"
            : "这是当前网络观察到的证书，尚未独立核验。请通过可信渠道向服务器管理员核对指纹；首次信任仍有仿冒风险。";
        ServerBox.Text = info.Host;
        var pin = info.Fingerprint;
        FingerprintText.Text = string.Join('\n',
            pin.Length > 32 ? [pin[..32], pin[32..]] : new[] { pin });
        var expiry = info.Expires.Length >= 10 ? info.Expires[..10] : info.Expires;
        ExpiryText.Text = "SHA-256 · 有效期至 " + expiry;
        SubjectText.Text = "主体：" + info.Subject;
        IssuerText.Text = "颁发者：" + info.Issuer;
        if (!matches)
        {
            TrustCheck.Visibility = Visibility.Visible;
            TrustButton.Visibility = Visibility.Visible;
            CancelButton.Content = "暂不信任";
        }
    }

    private void TrustCheck_Changed(object sender, RoutedEventArgs e) =>
        TrustButton.IsEnabled = TrustCheck.IsChecked == true;

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    private void Trust_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = true;
        Close();
    }
}