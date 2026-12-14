using System.Windows;
using System.Windows.Input;

namespace ApiTester.App;

public enum DialogChoice { Cancel, Primary, Secondary }

/// <summary>A themed two-option confirmation dialog (plus Cancel).</summary>
public partial class ChoiceDialog : Window
{
    private DialogChoice _choice = DialogChoice.Cancel;

    private ChoiceDialog(string title, string message, string primaryLabel, string secondaryLabel)
    {
        InitializeComponent();
        Title = title;
        HeadingText.Text = title;
        MessageText.Text = message;
        PrimaryButton.Content = primaryLabel;
        SecondaryButton.Content = secondaryLabel;
        Loaded += (_, _) => CancelButton.Focus();
    }

    protected override void OnSourceInitialized(System.EventArgs e)
    {
        base.OnSourceInitialized(e);
        NativeTheme.ApplyTitleBar(this);
    }

    /// <summary>Show the dialog modally and return which option was chosen.</summary>
    public static DialogChoice Show(Window owner, string title, string message,
                                    string primaryLabel, string secondaryLabel, bool destructiveSecondary = false)
    {
        var dlg = new ChoiceDialog(title, message, primaryLabel, secondaryLabel) { Owner = owner };
        if (destructiveSecondary) dlg.SecondaryButton.Style = (Style)dlg.FindResource("DestructiveButton");
        dlg.ShowDialog();
        return dlg._choice;
    }

    /// <summary>A themed yes/no confirmation: one action button plus Cancel. Exists so a destructive
    /// action does not have to reach for an unthemed Win32 message box — this dialog already carries the
    /// app's palette and title-bar treatment, and a confirmation is the last place a user should be
    /// surprised by a different visual language.</summary>
    public static bool Confirm(Window owner, string title, string message, string confirmLabel, bool destructive = false)
    {
        var dlg = new ChoiceDialog(title, message, confirmLabel, "") { Owner = owner };
        dlg.SecondaryButton.Visibility = Visibility.Collapsed;
        if (destructive) dlg.PrimaryButton.Style = (Style)dlg.FindResource("DestructiveButton");
        dlg.ShowDialog();
        return dlg._choice == DialogChoice.Primary;
    }

    private void Primary_Click(object sender, RoutedEventArgs e) { _choice = DialogChoice.Primary; DialogResult = true; }
    private void Secondary_Click(object sender, RoutedEventArgs e) { _choice = DialogChoice.Secondary; DialogResult = true; }
    private void Cancel_Click(object sender, RoutedEventArgs e) { _choice = DialogChoice.Cancel; DialogResult = false; }

    private void Window_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape) { _choice = DialogChoice.Cancel; DialogResult = false; }
    }
}
