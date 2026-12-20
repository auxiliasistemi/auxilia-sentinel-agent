using System.IO.Compression;
using System.ServiceProcess;
using System.Text.Json;
using System.Windows.Forms;
using AuxiliaSentinel.BackupAgent;

namespace AuxiliaSentinel.BackupAgent.Manager;

/// <summary>
/// Auxilia Sentinel Backup Agent Manager: registrazione guidata (server, token, nome dispositivo,
/// verifica connessione, registrazione reale) e diagnostica locale (stato servizio, ultimo backup, log).
/// Non mostra mai le credenziali SMB.
/// </summary>
public sealed class MainForm : Form
{
    private const string DefaultServer = "https://sentinel.auxiliasistemi.it";
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(20) };

    private readonly TextBox _server = new() { Text = DefaultServer, Width = 360 };
    private readonly TextBox _device = new() { Text = Environment.MachineName, Width = 360, ReadOnly = true };
    private readonly TextBox _token = new() { Width = 360 };
    private readonly Label _regStatus = new() { AutoSize = true, MaximumSize = new Size(520, 0) };
    private readonly ProgressBar _progress = new() { Style = ProgressBarStyle.Marquee, Visible = false, Width = 520, Height = 12 };
    private readonly TextBox _diag = new() { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Width = 540, Height = 260 };

    public MainForm()
    {
        Text = $"Auxilia Sentinel Backup Agent Manager {AgentInfo.Version}";
        Width = 600;
        Height = 480;
        StartPosition = FormStartPosition.CenterScreen;
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;

        var tabs = new TabControl { Dock = DockStyle.Fill };
        tabs.TabPages.Add(BuildRegistrationTab());
        tabs.TabPages.Add(BuildDiagnosticsTab());
        Controls.Add(tabs);

        Load += (_, _) => RefreshDiagnostics();
    }

    // ------------------------------------------------------------------ Registrazione
    private TabPage BuildRegistrationTab()
    {
        var page = new TabPage("Registrazione");
        int y = 20;
        page.Controls.Add(new Label { Text = "Server Sentinel", Left = 20, Top = y, AutoSize = true });
        _server.Left = 180; _server.Top = y - 3; page.Controls.Add(_server); y += 36;
        page.Controls.Add(new Label { Text = "Nome dispositivo", Left = 20, Top = y, AutoSize = true });
        _device.Left = 180; _device.Top = y - 3; page.Controls.Add(_device); y += 36;
        page.Controls.Add(new Label { Text = "Token di registrazione", Left = 20, Top = y, AutoSize = true });
        _token.Left = 180; _token.Top = y - 3; page.Controls.Add(_token); y += 44;

        var btnVerify = new Button { Text = "Verifica connessione", Left = 180, Top = y, Width = 170 };
        var btnRegister = new Button { Text = "Registra", Left = 360, Top = y, Width = 110 };
        btnVerify.Click += async (_, _) => await VerifyAsync();
        btnRegister.Click += async (_, _) => await RegisterAsync(btnRegister);
        page.Controls.Add(btnVerify); page.Controls.Add(btnRegister); y += 44;

        _progress.Left = 20; _progress.Top = y; page.Controls.Add(_progress); y += 24;
        _regStatus.Left = 20; _regStatus.Top = y; page.Controls.Add(_regStatus);
        return page;
    }

    private async Task VerifyAsync()
    {
        _regStatus.Text = "Verifica del server in corso...";
        try
        {
            var url = _server.Text.TrimEnd('/') + "/healthz";
            using var resp = await Http.GetAsync(url);
            _regStatus.Text = resp.IsSuccessStatusCode
                ? "Server raggiungibile. Inserire il token e premere Registra."
                : $"Server raggiunto ma risposta {(int)resp.StatusCode}.";
        }
        catch (Exception ex)
        {
            _regStatus.Text = "Server non raggiungibile: " + ex.Message;
        }
    }

    private async Task RegisterAsync(Button btn)
    {
        if (string.IsNullOrWhiteSpace(_token.Text)) { _regStatus.Text = "Inserire il token di registrazione."; return; }
        btn.Enabled = false; _progress.Visible = true; _regStatus.Text = "Registrazione in corso...";
        try
        {
            // Registrazione reale: fallisce se il server non conferma. Non dichiara successi non confermati.
            await Enrollment.EnrollAsync(_server.Text.Trim(), _token.Text.Trim());
            TryRestartService();
            _regStatus.Text = $"Registrazione completata e confermata dal server.\r\n" +
                              $"Dispositivo: {Environment.MachineName} · Versione: {AgentInfo.Version}\r\n" +
                              $"L'agent comparirà nella console Sentinel.";
            _token.Text = "";
            RefreshDiagnostics();
        }
        catch (Exception ex)
        {
            _regStatus.Text = "Registrazione non riuscita: " + ex.Message;
        }
        finally { _progress.Visible = false; btn.Enabled = true; }
    }

    // ------------------------------------------------------------------ Diagnostica
    private TabPage BuildDiagnosticsTab()
    {
        var page = new TabPage("Diagnostica");
        _diag.Left = 20; _diag.Top = 20; page.Controls.Add(_diag);
        int y = 292;
        var btnRefresh = new Button { Text = "Aggiorna", Left = 20, Top = y, Width = 100 };
        var btnRestart = new Button { Text = "Riavvia servizio", Left = 128, Top = y, Width = 130 };
        var btnLogs = new Button { Text = "Visualizza log", Left = 266, Top = y, Width = 120 };
        var btnExport = new Button { Text = "Esporta diagnostica", Left = 394, Top = y, Width = 160 };
        btnRefresh.Click += (_, _) => RefreshDiagnostics();
        btnRestart.Click += (_, _) => { TryRestartService(); RefreshDiagnostics(); };
        btnLogs.Click += (_, _) => OpenLogs();
        btnExport.Click += (_, _) => ExportDiagnostics();
        page.Controls.Add(btnRefresh); page.Controls.Add(btnRestart); page.Controls.Add(btnLogs); page.Controls.Add(btnExport);
        return page;
    }

    private void RefreshDiagnostics()
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"Versione agent: {AgentInfo.Version}");
        sb.AppendLine($"Dispositivo: {Environment.MachineName}");
        sb.AppendLine($"Stato servizio: {ServiceStatus()}");
        sb.AppendLine($"Arruolamento: {(File.Exists(AgentPaths.AgentPfx) ? "registrato" : "NON registrato")}");
        try { sb.AppendLine($"Server: {ServerConfig.Load().AgentUrl}"); } catch { sb.AppendLine("Server: non configurato"); }
        sb.AppendLine($"rclone: {(File.Exists(AgentPaths.RcloneExe) ? "presente" : "assente")}");
        sb.AppendLine();
        sb.AppendLine(LastBackupSummary());
        _diag.Text = sb.ToString();
    }

    private static string ServiceStatus()
    {
        try { using var sc = new ServiceController(AgentInfo.ServiceName); return sc.Status.ToString(); }
        catch { return "non installato"; }
    }

    private static void TryRestartService()
    {
        try
        {
            using var sc = new ServiceController(AgentInfo.ServiceName);
            if (sc.Status == ServiceControllerStatus.Running)
            {
                sc.Stop(); sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(20));
            }
            sc.Start(); sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(20));
        }
        catch { /* se non installato o senza permessi, ignora: la diagnostica mostrerà lo stato reale */ }
    }

    private static string LastBackupSummary()
    {
        try
        {
            var dir = AgentPaths.Logs;
            if (!Directory.Exists(dir)) return "Ultimo backup: nessun dato locale.";
            var last = new DirectoryInfo(dir).GetFiles("report-*.json").OrderByDescending(f => f.Name).FirstOrDefault();
            if (last == null) return "Ultimo backup: nessun dato locale.";
            using var doc = JsonDocument.Parse(File.ReadAllText(last.FullName));
            var r = doc.RootElement;
            string Get(string k) => r.TryGetProperty(k, out var v) ? v.ToString() : "";
            return $"Ultimo backup: {Get("status")} · {Get("endedAt")}\r\n{Get("summary")}";
        }
        catch { return "Ultimo backup: dato non leggibile."; }
    }

    private static void OpenLogs()
    {
        try
        {
            AgentPaths.EnsureAll();
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = AgentPaths.Logs, UseShellExecute = true
            });
        }
        catch (Exception ex) { MessageBox.Show(ex.Message); }
    }

    private void ExportDiagnostics()
    {
        try
        {
            var desktop = Environment.GetFolderPath(Environment.SpecialFolder.Desktop);
            var outFile = Path.Combine(desktop, $"sentinel-diagnostica-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmmss}.zip");
            var tmp = Path.Combine(Path.GetTempPath(), "sentinel-diag-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tmp);
            // Solo log e configurazione non sensibile: niente segreti, niente chiavi.
            if (Directory.Exists(AgentPaths.Logs))
                foreach (var f in Directory.GetFiles(AgentPaths.Logs))
                    File.Copy(f, Path.Combine(tmp, Path.GetFileName(f)), true);
            foreach (var name in new[] { "server.json", "identity.json" })
            {
                var p = Path.Combine(AgentPaths.Config, name);
                if (File.Exists(p)) File.Copy(p, Path.Combine(tmp, name), true);
            }
            if (File.Exists(outFile)) File.Delete(outFile);
            ZipFile.CreateFromDirectory(tmp, outFile);
            Directory.Delete(tmp, true);
            MessageBox.Show("Diagnostica esportata sul Desktop:\r\n" + outFile, "Esporta diagnostica");
        }
        catch (Exception ex) { MessageBox.Show(ex.Message, "Esporta diagnostica"); }
    }
}
