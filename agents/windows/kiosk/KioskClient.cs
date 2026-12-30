using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

/// <summary>Texts follow the display language of Windows: German on German systems, otherwise English.</summary>
public static class Lang {
    public static readonly bool German = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "de";
    public static string T(string de, string en) { return German ? de : en; }

    // Replies of the service (service/Service.cs). It runs as SYSTEM and does not know the language of the user.
    private static readonly string[,] Replies = {
        { "[DONE] Vorgang abgeschlossen.", "[DONE] Finished." },
        { "[FEHLER] Server ausgelastet. Bitte kurz warten.", "[ERROR] Server busy. Please wait a moment." },
        { "[FEHLER] Zeitueberschreitung beim Lesen der Anfrage.", "[ERROR] Timeout while reading the request." },
        { "[FEHLER] Zeitueberschreitung beim Ausfuehren des Vorgangs.", "[ERROR] Timeout while running the operation." },
        { "[FEHLER] Zeitueberschreitung bei Windows Update.", "[ERROR] Timeout during Windows Update." },
        { "[OK] Job-Check gestartet.", "[OK] Job check started." },
        { "[START] Suche nach Windows Updates...", "[START] Searching for Windows updates..." },
        { "[START] Installiere Windows Updates...", "[START] Installing Windows updates..." },
        { "[FEHLER] Installationen und Updates sind fuer dieses Geraet gesperrt. Bitte an die IT wenden.", "[ERROR] Installations and updates are on hold for this device. Please contact your IT." },
        { "[FEHLER] Nicht autorisiert: Kiosk-Authentifizierung erforderlich.", "[ERROR] Not authorised: kiosk authentication required." },
        { "[FEHLER] Unbekannter Kiosk-Befehl.", "[ERROR] Unknown kiosk command." },
        { "[FEHLER] Deinstallationen erfordern lokale Administratorrechte (Kiosk bitte als Administrator starten).", "[ERROR] Uninstalling requires local administrator rights (please start the kiosk as administrator)." },
        { "[FEHLER] Keine Paketnamen angegeben.", "[ERROR] No package names given." },
        { "[FEHLER] Unzulaessige Sonderzeichen in Paketliste.", "[ERROR] Characters in the package list that are not allowed." },
        { "[FEHLER] Leere Paketliste.", "[ERROR] Empty package list." },
        { "[FEHLER] Parameter/Flags sind ueber die Kiosk-Pipe nicht erlaubt (", "[ERROR] Parameters/flags are not allowed through the kiosk pipe (" },
        { "[FEHLER] Massen-Operation 'all' ist ueber den lokalen Kiosk gesperrt.", "[ERROR] The bulk operation 'all' is blocked in the local kiosk." },
        { "[FEHLER] Sicherheits- oder Systempaket '", "[ERROR] Security or system package '" },
        { "' darf nicht lokal deinstalliert werden.", "' must not be uninstalled locally." },
        { "[FEHLER] Ungueltiger Paketname: ", "[ERROR] Invalid package name: " },
        { " fuer: ", " for: " },
        { "[FEHLER] ", "[ERROR] " }
    };

    public static string Service(string line) {
        // Only lines of the service itself, output of installers and of Windows Update stays as it is
        if (German || string.IsNullOrEmpty(line) || !Regex.IsMatch(line, @"^\[(DONE|OK|START|FEHLER)\]")) return line;
        for (int i = 0; i < Replies.GetLength(0); i++) line = line.Replace(Replies[i, 0], Replies[i, 1]);
        return line;
    }
}

public class DoubleBufferedPanel : FlowLayoutPanel {
    public DoubleBufferedPanel() {
        this.DoubleBuffered = true;
        this.SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer, true);
        this.UpdateStyles();
    }
}

public class PasswordPromptForm : Form {
    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    public static string CurrentSessionAuthHex = "";
    private TextBox txtPassword;
    private Label lblError;

    public static string ComputeSha256Hex(string input) {
        using (var sha = SHA256.Create()) {
            byte[] bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(input ?? ""));
            var sb = new StringBuilder(bytes.Length * 2);
            foreach (byte b in bytes) sb.AppendFormat("{0:x2}", b);
            return sb.ToString();
        }
    }

    public static string GetAuthPrefix() {
        string h = (CurrentSessionAuthHex ?? "").Trim();
        return h.Length == 64 ? ("AUTH:" + h + "|") : "";
    }

    public PasswordPromptForm() {
        this.Text = Lang.T("Kiosk Authentifizierung", "Kiosk authentication");
        this.Size = new Size(380, 200);
        this.FormBorderStyle = FormBorderStyle.FixedDialog;
        this.StartPosition = FormStartPosition.CenterScreen;
        this.MaximizeBox = false;
        this.MinimizeBox = false;
        this.BackColor = Color.FromArgb(15, 23, 42);
        this.ForeColor = Color.FromArgb(248, 250, 252);
        this.Font = new Font("Segoe UI", 9.5F, FontStyle.Regular);
        this.TopMost = true;

        int useDarkMode = 1;
        try { DwmSetWindowAttribute(this.Handle, 20, ref useDarkMode, sizeof(int)); } catch {}

        var lblInfo = new Label {
            Text = Lang.T("🔒 Administrator-Passwort eingeben:", "🔒 Enter the administrator password:"),
            Location = new Point(24, 20),
            AutoSize = true,
            Font = new Font("Segoe UI", 9.5F, FontStyle.Bold),
            ForeColor = Color.FromArgb(1, 160, 226)
        };

        txtPassword = new TextBox {
            Location = new Point(28, 52),
            Size = new Size(308, 26),
            PasswordChar = '●',
            BackColor = Color.FromArgb(30, 41, 59),
            ForeColor = Color.White,
            BorderStyle = BorderStyle.FixedSingle
        };

        lblError = new Label {
            Text = Lang.T("Ungültiges Passwort!", "Invalid password!"),
            Location = new Point(26, 85),
            AutoSize = true,
            ForeColor = Color.FromArgb(244, 63, 94),
            Visible = false
        };

        var btnLogin = new Button {
            Text = Lang.T("Entsperren", "Unlock"),
            Location = new Point(130, 115),
            Size = new Size(100, 30),
            BackColor = Color.FromArgb(0, 140, 199),
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat,
            Font = new Font("Segoe UI", 9F, FontStyle.Bold),
            DialogResult = DialogResult.None
        };
        btnLogin.FlatAppearance.BorderSize = 0;
        btnLogin.Click += delegate { ValidateAndAccept(); };

        var btnCancel = new Button {
            Text = Lang.T("Abbrechen", "Cancel"),
            Location = new Point(236, 115),
            Size = new Size(100, 30),
            BackColor = Color.FromArgb(51, 65, 85),
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat,
            Font = new Font("Segoe UI", 9F, FontStyle.Regular),
            DialogResult = DialogResult.Cancel
        };
        btnCancel.FlatAppearance.BorderSize = 0;

        txtPassword.KeyDown += delegate(object s, KeyEventArgs e) {
            if (e.KeyCode == Keys.Enter) {
                e.SuppressKeyPress = true;
                ValidateAndAccept();
            }
        };

        this.Controls.Add(lblInfo);
        this.Controls.Add(txtPassword);
        this.Controls.Add(lblError);
        this.Controls.Add(btnLogin);
        this.Controls.Add(btnCancel);
        this.AcceptButton = btnLogin;
        this.CancelButton = btnCancel;
    }

    private void ValidateAndAccept() {
        string candidateHash = ComputeSha256Hex(txtPassword.Text ?? "");
        bool accepted = false;
        bool pipeResponded = false;
        try {
            using (var pipe = new NamedPipeClientStream(".", "CrmmKioskPipe", PipeDirection.InOut)) {
                pipe.Connect(1200);
                var utf8NoBom = new UTF8Encoding(false);
                using (var writer = new StreamWriter(pipe, utf8NoBom) { AutoFlush = true })
                using (var reader = new StreamReader(pipe, utf8NoBom)) {
                    writer.WriteLine("AUTH:" + candidateHash + "|VERIFY_AUTH");
                    string resp = reader.ReadLine();
                    if (!string.IsNullOrEmpty(resp)) {
                        pipeResponded = true;
                        accepted = resp.Trim().Equals("[AUTH_OK]", StringComparison.OrdinalIgnoreCase);
                    }
                }
            }
        } catch {}

        if (!pipeResponded) {
            lblError.Text = Lang.T("Kiosk-Dienst (CrmmAgent) nicht erreichbar!", "Kiosk service (CrmmAgent) not reachable!");
            lblError.Visible = true;
            txtPassword.Focus();
            return;
        }

        if (accepted) {
            CurrentSessionAuthHex = candidateHash;
            this.DialogResult = DialogResult.OK;
            this.Close();
        } else {
            lblError.Text = Lang.T("Ungültiges Passwort!", "Invalid password!");
            lblError.Visible = true;
            txtPassword.SelectAll();
            txtPassword.Focus();
        }
    }
}

public class KioskTrayManager : IDisposable {
    private NotifyIcon trayIcon;
    private ContextMenuStrip trayMenu;
    private KioskForm mainForm;
    private const string PipeName = "CrmmKioskPipe";

    public KioskTrayManager(KioskForm form) {
        this.mainForm = form;
    }

    public void Initialize() {
        trayMenu = new ContextMenuStrip();

        var checkJobsItem = new ToolStripMenuItem(Lang.T("⚡ Jobs jetzt abrufen", "⚡ Fetch jobs now"), null, async delegate(object s, EventArgs e) {
            await TriggerJobCheckAsync();
        });
        checkJobsItem.Font = new Font(checkJobsItem.Font, FontStyle.Bold);

        var openKioskItem = new ToolStripMenuItem(Lang.T("📦 Software-Kiosk öffnen", "📦 Open software kiosk"), null, delegate(object s, EventArgs e) {
            ShowKioskWindowWithAuth();
        });

        var exitItem = new ToolStripMenuItem(Lang.T("Beenden", "Exit"), null, delegate(object s, EventArgs e) {
            if (trayIcon != null) trayIcon.Visible = false;
            Application.Exit();
        });

        trayMenu.Items.Add(checkJobsItem);
        trayMenu.Items.Add(new ToolStripSeparator());
        trayMenu.Items.Add(openKioskItem);
        trayMenu.Items.Add(new ToolStripSeparator());
        trayMenu.Items.Add(exitItem);

        Icon iconToUse = null;
        try {
            if (File.Exists("app.ico")) {
                iconToUse = new Icon("app.ico");
            } else {
                var stream = System.Reflection.Assembly.GetExecutingAssembly().GetManifestResourceStream("app.ico");
                if (stream != null) iconToUse = new Icon(stream);
            }
        } catch { }

        if (iconToUse == null) {
            try { iconToUse = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { iconToUse = SystemIcons.Application; }
        }

        trayIcon = new NotifyIcon {
            Icon = iconToUse,
            ContextMenuStrip = trayMenu,
            Text = "Software Kiosk",
            Visible = true
        };

        trayIcon.DoubleClick += delegate(object s, EventArgs e) {
            ShowKioskWindowWithAuth();
        };
    }

    public async Task TriggerJobCheckAsync() {
        try {
            using (var pipeClient = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut)) {
                await pipeClient.ConnectAsync(1500);
                byte[] buffer = Encoding.UTF8.GetBytes("FORCE_CHECK_JOBS\n");
                await pipeClient.WriteAsync(buffer, 0, buffer.Length);
                await pipeClient.FlushAsync();
            }

            trayIcon.ShowBalloonTip(2000, "Software Kiosk", Lang.T("Remote-Jobs werden sofort abgerufen...", "Remote jobs are being fetched now..."), ToolTipIcon.Info);
        } catch {
            trayIcon.ShowBalloonTip(3000, "Software Kiosk", Lang.T("Hintergrunddienst nicht erreichbar oder beschäftigt.", "Background service not reachable or busy."), ToolTipIcon.Warning);
        }
    }

    public void ShowKioskWindowWithAuth() {
        if (mainForm != null && !mainForm.IsDisposed) {
            using (var auth = new PasswordPromptForm()) {
                if (auth.ShowDialog() == DialogResult.OK) {
                    mainForm.Show();
                    mainForm.WindowState = FormWindowState.Normal;
                    mainForm.BringToFront();
                }
            }
        }
    }

    public void Dispose() {
        if (trayIcon != null) {
            trayIcon.Visible = false;
            trayIcon.Dispose();
            trayIcon = null;
        }
        if (trayMenu != null) {
            trayMenu.Dispose();
            trayMenu = null;
        }
    }
}

public class KioskForm : Form {
    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    [DllImport("shell32.dll", SetLastError = true)]
    private static extern void SetCurrentProcessExplicitAppUserModelID([MarshalAs(UnmanagedType.LPWStr)] string AppID);

    private ComboBox cmbCategories;
    private TextBox txtSearch;
    private DoubleBufferedPanel pnlPackages;
    private FlowLayoutPanel pnlSelectedQueue;
    private Panel pnlQueueContainer;
    private Label lblSelectedCount;
    private Label lblStats;
    private Button btnInstallSelected;
    private Button btnUninstallSelected;
    private Button btnFilterInstalled;
    private Button btnFilterSelected;
    private Button btnLoadMore;
    private Button btnWinUpdates;
    private TextBox txtLogs;
    private ToolTip toolTip;
    private Timer searchDebounceTimer;

    private HashSet<string> selectedPackages = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    private HashSet<string> installedPackages = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    private List<PkgItem> allPackages = new List<PkgItem>();
    private List<PkgItem> currentFiltered = new List<PkgItem>();
    private int visibleCount = 100;
    private bool showOnlyInstalled = false;
    private bool showOnlySelected = false;

    public static readonly string[] FullCategories = new string[] {
        Lang.T("Alle Pakete anzeigen (Gesamtes Repo)", "Show all packages (complete repo)"),
        "01. Client Staging Basics", Lang.T("02. Remoting & Fernwartung", "02. Remoting & Remote Support"), Lang.T("03. Web-Browser", "03. Web Browsers"), Lang.T("04. Office & Produktivitaet", "04. Office & Productivity"),
        Lang.T("05. PDF & Dokumenten-Tools", "05. PDF & Document Tools"), Lang.T("06. Archivierung & Kompression", "06. Archiving & Compression"), "07. Sysadmin Essentials & Sysinternals",
        Lang.T("08. Netzwerkdiagnose & Portscanner", "08. Network Diagnostics & Port Scanners"), "09. Security & Antivirus Agents", "10. VPN & Secure Gateway",
        Lang.T("11. Virtualisierung & Container", "11. Virtualisation & Containers"), "12. Backup, Recovery & Image Tools", "13. Dev Editors & IDEs",
        Lang.T("14. Versionsverwaltung & Git Tools", "14. Version Control & Git Tools"), "15. Runtime Environments & Frameworks", Lang.T("16. Skripting & Automatisierung", "16. Scripting & Automation"),
        Lang.T("17. Datenbank-Clients & DB-Admin", "17. Database Clients & DB Admin"), "18. Cloud Storage & Enterprise Sync", "19. VoIP, PBX & UC",
        "20. Messaging & Collaboration", Lang.T("21. Passwort- & Secret-Management", "21. Password & Secret Management"), "22. SSH, Telnet & Serial Consoles",
        Lang.T("23. Dateimanagement & Transfer", "23. File Management & Transfer"), "24. System-Monitoring & Agents", Lang.T("25. Disk & Speicher-Analyse", "25. Disk & Storage Analysis"),
        Lang.T("26. Hardware-Diagnose & Sensorik", "26. Hardware Diagnostics & Sensors"), Lang.T("27. Bildbearbeitung & Vektorgrafik", "27. Image Editing & Vector Graphics"), "28. Video-Player & Transcoding",
        Lang.T("29. Audiobearbeitung & Media-Tools", "29. Audio Editing & Media Tools"), "30. Screenshot & Screen-Recording", Lang.T("31. 3D-Druck, Slicer & CAD", "31. 3D Printing, Slicers & CAD"),
        Lang.T("32. Medical & Labor-Infrastruktur", "32. Medical & Lab Infrastructure"), "33. Barcode, Label & Printer Services", Lang.T("34. Fonts, Encoding & Hex-Editoren", "34. Fonts, Encoding & Hex Editors"),
        "35. CLI & Terminal Enhancements", Lang.T("36. Windows UI Tweaks & Ergonomie", "36. Windows UI Tweaks & Ergonomics"), "37. Package Management & Choco Tools",
        "38. Automation, CI/CD & Orchestration", Lang.T("39. System-Bereinigung & Privacy", "39. System Cleanup & Privacy"), "40. IT Emergency & Rescue Tools",
        Lang.T("41. Sonstige Tools & Utilities", "41. Other Tools & Utilities")
    };

    public KioskForm() {
        this.Text = "Software Kiosk";
        this.Size = new Size(1220, 800);
        this.MinimumSize = new Size(980, 640);
        this.StartPosition = FormStartPosition.CenterScreen;
        this.BackColor = Color.FromArgb(15, 23, 42);
        this.ForeColor = Color.FromArgb(248, 250, 252);
        this.Font = new Font("Segoe UI", 9.5F, FontStyle.Regular);

        int useDarkMode = 1;
        try { DwmSetWindowAttribute(this.Handle, 20, ref useDarkMode, sizeof(int)); } catch {}
        
        try {
            if (File.Exists("app.ico")) {
                this.Icon = new Icon("app.ico");
            } else {
                var stream = System.Reflection.Assembly.GetExecutingAssembly().GetManifestResourceStream("app.ico");
                if (stream != null) this.Icon = new Icon(stream);
                else this.Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            }
        } catch {}

        toolTip = new ToolTip { AutoPopDelay = 9000, InitialDelay = 200, ReshowDelay = 100 };

        searchDebounceTimer = new Timer { Interval = 250 };
        searchDebounceTimer.Tick += delegate(object s, EventArgs e) {
            searchDebounceTimer.Stop();
            visibleCount = 100;
            ApplyFilter();
        };

        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | (SecurityProtocolType)3072;
        ServicePointManager.ServerCertificateValidationCallback = delegate(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors sslPolicyErrors) {
            return sslPolicyErrors == SslPolicyErrors.None;
        };

        this.FormClosing += delegate(object sender, FormClosingEventArgs e) {
            if (e.CloseReason == CloseReason.UserClosing) {
                e.Cancel = true;
                this.Hide();
            }
        };

        InitializeUI();
        ScanLocalInstalledPackages();
        LoadCatalogData();
    }

    private void InitializeUI() {
        var pnlHeader = new Panel { Dock = DockStyle.Top, Height = 65, Padding = new Padding(20, 10, 20, 0) };
        var lblTitle = new Label { Text = "Software Kiosk", Font = new Font("Segoe UI", 15F, FontStyle.Bold), ForeColor = Color.FromArgb(1, 160, 226), AutoSize = true, Location = new Point(16, 10) };
        var lblSub = new Label { Text = Lang.T("Self-Service Softwarekatalog für verwaltete Arbeitsplätze", "Self-service software catalogue for managed workplaces"), ForeColor = Color.FromArgb(148, 163, 184), AutoSize = true, Location = new Point(18, 38) };
        
        var pnlProfileButtons = new FlowLayoutPanel { Dock = DockStyle.Right, Width = 560, Height = 55, FlowDirection = FlowDirection.RightToLeft, Padding = new Padding(0, 10, 10, 0) };
        
        var btnProfileStaging = CreateProfileButton(Lang.T("📦 Standard-Basis (13)", "📦 Standard basics (13)"), new string[] { "7zip.install", "googlechrome", "powertoys", "pdf24", "notepadplusplus", "teamviewer", "vlc", "winscp", "k-litecodecpackbasic", "rufus", "putty.install", "keepassxc", "sysinternals" });
        var btnProfileAdmin   = CreateProfileButton("IT Toolbox", new string[] { "vscode", "winscp", "wireshark", "sysinternals" });
        var btnProfileOffice  = CreateProfileButton(Lang.T("Standard Büro", "Standard office"), new string[] { "7zip", "adobereader", "googlechrome", "pdf24" });

        pnlProfileButtons.Controls.Add(btnProfileStaging);
        pnlProfileButtons.Controls.Add(btnProfileAdmin);
        pnlProfileButtons.Controls.Add(btnProfileOffice);

        pnlHeader.Controls.Add(lblTitle);
        pnlHeader.Controls.Add(lblSub);
        pnlHeader.Controls.Add(pnlProfileButtons);

        var pnlFilter = new Panel { Dock = DockStyle.Top, Height = 48, Padding = new Padding(20, 5, 20, 5) };
        var lblCat = new Label { Text = Lang.T("Kategorie:", "Category:"), Location = new Point(18, 12), AutoSize = true, ForeColor = Color.FromArgb(203, 213, 225) };
        
        cmbCategories = new ComboBox { Location = new Point(92, 8), Size = new Size(260, 28), DropDownStyle = ComboBoxStyle.DropDownList, BackColor = Color.FromArgb(30, 41, 59), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
        cmbCategories.Items.AddRange(FullCategories);
        cmbCategories.SelectedIndex = 0;
        cmbCategories.SelectedIndexChanged += delegate(object s, EventArgs e) { visibleCount = 100; ApplyFilter(); };

        var lblSearch = new Label { Text = Lang.T("Suche:", "Search:"), Location = new Point(365, 12), AutoSize = true, ForeColor = Color.FromArgb(203, 213, 225) };
        txtSearch = new TextBox { Location = new Point(415, 9), Size = new Size(160, 26), BackColor = Color.FromArgb(30, 41, 59), ForeColor = Color.White, BorderStyle = BorderStyle.FixedSingle };
        txtSearch.TextChanged += delegate(object s, EventArgs e) {
            searchDebounceTimer.Stop();
            searchDebounceTimer.Start();
        };

        btnFilterSelected = new Button { Text = Lang.T("🎯 Nur Auswahl", "🎯 Selected only"), Location = new Point(590, 7), Size = new Size(120, 28), BackColor = Color.FromArgb(30, 41, 59), ForeColor = Color.FromArgb(1, 160, 226), FlatStyle = FlatStyle.Flat, Font = new Font("Segoe UI", 8.5F, FontStyle.Bold) };
        btnFilterSelected.FlatAppearance.BorderColor = Color.FromArgb(1, 160, 226);
        btnFilterSelected.Click += delegate(object s, EventArgs e) {
            showOnlySelected = !showOnlySelected;
            btnFilterSelected.BackColor = showOnlySelected ? Color.FromArgb(0, 140, 199) : Color.FromArgb(30, 41, 59);
            btnFilterSelected.ForeColor = Color.White;
            visibleCount = 100;
            ApplyFilter();
        };

        btnFilterInstalled = new Button { Text = Lang.T("📦 Installiert", "📦 Installed"), Location = new Point(720, 7), Size = new Size(110, 28), BackColor = Color.FromArgb(30, 41, 59), ForeColor = Color.FromArgb(1, 160, 226), FlatStyle = FlatStyle.Flat, Font = new Font("Segoe UI", 8.5F, FontStyle.Bold) };
        btnFilterInstalled.FlatAppearance.BorderColor = Color.FromArgb(1, 160, 226);
        btnFilterInstalled.Click += delegate(object s, EventArgs e) {
            showOnlyInstalled = !showOnlyInstalled;
            btnFilterInstalled.BackColor = showOnlyInstalled ? Color.FromArgb(0, 140, 199) : Color.FromArgb(30, 41, 59);
            btnFilterInstalled.ForeColor = Color.White;
            visibleCount = 100;
            ApplyFilter();
        };

        var btnClear = new Button { Text = Lang.T("Auswahl leeren", "Clear selection"), Location = new Point(840, 7), Size = new Size(115, 28), BackColor = Color.FromArgb(51, 65, 85), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
        btnClear.FlatAppearance.BorderSize = 0;
        btnClear.Click += delegate(object s, EventArgs e) { 
            selectedPackages.Clear(); 
            ApplyFilter();
            UpdateSelectedQueueView();
        };

        btnWinUpdates = new Button { Text = "🛡️ Windows Updates", Location = new Point(965, 7), Size = new Size(145, 28), BackColor = Color.FromArgb(109, 40, 217), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Font = new Font("Segoe UI", 8.5F, FontStyle.Bold) };
        btnWinUpdates.FlatAppearance.BorderSize = 0;
        toolTip.SetToolTip(btnWinUpdates, Lang.T("Lokale Suche und Installation von Windows Updates ausführen", "Search for and install Windows updates on this device"));
        btnWinUpdates.Click += async delegate(object s, EventArgs e) {
            await ShowWindowsUpdateDialogAsync();
        };

        pnlFilter.Controls.Add(lblCat);
        pnlFilter.Controls.Add(cmbCategories);
        pnlFilter.Controls.Add(lblSearch);
        pnlFilter.Controls.Add(txtSearch);
        pnlFilter.Controls.Add(btnFilterSelected);
        pnlFilter.Controls.Add(btnFilterInstalled);
        pnlFilter.Controls.Add(btnClear);
        pnlFilter.Controls.Add(btnWinUpdates);

        pnlQueueContainer = new Panel { Dock = DockStyle.Top, Height = 42, Padding = new Padding(20, 4, 20, 4), BackColor = Color.FromArgb(11, 19, 36), Visible = false };
        var lblQueueTitle = new Label { Text = Lang.T("Ausgewählt:", "Selected:"), Location = new Point(20, 10), AutoSize = true, Font = new Font("Segoe UI", 9F, FontStyle.Bold), ForeColor = Color.FromArgb(251, 146, 60) };
        pnlSelectedQueue = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoScroll = true, WrapContents = false, Padding = new Padding(90, 0, 0, 0), BackColor = Color.Transparent };
        pnlQueueContainer.Controls.Add(lblQueueTitle);
        pnlQueueContainer.Controls.Add(pnlSelectedQueue);

        pnlPackages = new DoubleBufferedPanel { Dock = DockStyle.Fill, AutoScroll = true, Padding = new Padding(15), BackColor = Color.FromArgb(15, 23, 42) };

        var pnlBottom = new Panel { Dock = DockStyle.Bottom, Height = 210, Padding = new Padding(18, 8, 18, 12) };
        var pnlActionBar = new Panel { Dock = DockStyle.Top, Height = 38 };
        
        lblSelectedCount = new Label { Text = Lang.T("0 Paket(e) ausgewählt", "0 package(s) selected"), Location = new Point(0, 8), AutoSize = true, Font = new Font("Segoe UI", 9.5F, FontStyle.Bold), ForeColor = Color.FromArgb(1, 160, 226) };
        lblStats = new Label { Text = Lang.T("Zeige 0 von 0 Paketen", "Showing 0 of 0 packages"), Location = new Point(190, 8), AutoSize = true, ForeColor = Color.FromArgb(148, 163, 184) };
        btnLoadMore = new Button { Text = Lang.T("⬇ Mehr (+100)", "⬇ More (+100)"), Location = new Point(410, 3), Size = new Size(130, 30), BackColor = Color.FromArgb(30, 41, 59), ForeColor = Color.FromArgb(1, 160, 226), FlatStyle = FlatStyle.Flat, Font = new Font("Segoe UI", 8.5F, FontStyle.Bold), Visible = false };
        btnLoadMore.FlatAppearance.BorderColor = Color.FromArgb(1, 160, 226);
        btnLoadMore.Click += delegate(object s, EventArgs e) {
            visibleCount += 100;
            RenderVisiblePackages();
        };

        var pnlRightButtons = new FlowLayoutPanel { Dock = DockStyle.Right, Width = 430, Height = 36, FlowDirection = FlowDirection.RightToLeft };
        btnUninstallSelected = new Button { Text = Lang.T("🗑 Deinstallieren", "🗑 Uninstall"), Size = new Size(180, 32), Margin = new Padding(6, 0, 0, 0), BackColor = Color.FromArgb(225, 29, 72), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Font = new Font("Segoe UI", 9.5F, FontStyle.Bold) };
        btnUninstallSelected.FlatAppearance.BorderSize = 0;
        btnUninstallSelected.Click += async delegate(object s, EventArgs e) {
            var res = MessageBox.Show(this, Lang.T("Möchtest du die ausgewählten Pakete wirklich vollständig deinstallieren?", "Really uninstall the selected packages completely?"), Lang.T("Software deinstallieren", "Uninstall software"), MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (res == DialogResult.Yes) {
                await ExecutePipeActionAsync("UNINSTALL:");
            }
        };

        btnInstallSelected = new Button { Text = Lang.T("⚡ Ausgewählte installieren", "⚡ Install selected"), Size = new Size(220, 32), Margin = new Padding(0, 0, 0, 0), BackColor = Color.FromArgb(0, 140, 199), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Font = new Font("Segoe UI", 9.5F, FontStyle.Bold) };
        btnInstallSelected.FlatAppearance.BorderSize = 0;
        btnInstallSelected.Click += async delegate(object s, EventArgs e) {
            await ExecutePipeActionAsync("INSTALL:");
        };

        pnlRightButtons.Controls.Add(btnUninstallSelected);
        pnlRightButtons.Controls.Add(btnInstallSelected);

        pnlActionBar.Controls.Add(lblSelectedCount);
        pnlActionBar.Controls.Add(lblStats);
        pnlActionBar.Controls.Add(btnLoadMore);
        pnlActionBar.Controls.Add(pnlRightButtons);

        txtLogs = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BackColor = Color.FromArgb(11, 19, 36), ForeColor = Color.FromArgb(148, 163, 184), BorderStyle = BorderStyle.FixedSingle, Font = new Font("Consolas", 9F) };

        var pnlLogWrapper = new Panel { Dock = DockStyle.Fill, Padding = new Padding(0, 6, 0, 0) };
        pnlLogWrapper.Controls.Add(txtLogs);

        pnlBottom.Controls.Add(pnlLogWrapper);
        pnlBottom.Controls.Add(pnlActionBar);

        this.Controls.Add(pnlPackages);
        this.Controls.Add(pnlBottom);
        this.Controls.Add(pnlQueueContainer);
        this.Controls.Add(pnlFilter);
        this.Controls.Add(pnlHeader);
    }

    private async Task ShowWindowsUpdateDialogAsync() {
    txtLogs.AppendText(Lang.T("[WINUPDATE] Starte lokale Windows-Update Suche...", "[WINUPDATE] Starting local search for Windows updates...") + "\r\n");
    btnWinUpdates.Enabled = false;

    string pipePendingJson = "";
    await Task.Run(new Action(delegate() {
        try {
            using (var pipe = new NamedPipeClientStream(".", "CrmmKioskPipe", PipeDirection.InOut)) {
                pipe.Connect(6000);
                using (var writer = new StreamWriter(pipe) { AutoFlush = true })
                using (var reader = new StreamReader(pipe)) {
                    writer.WriteLine(PasswordPromptForm.GetAuthPrefix() + "WINUPDATE_SEARCH");
                    string line;
                    while ((line = reader.ReadLine()) != null) {
                        string local = line;
                        if (local.StartsWith("[PENDING_JSON]")) {
                            pipePendingJson = local.Substring(14).Trim();
                            continue;
                        }
                        this.Invoke((MethodInvoker)delegate() { txtLogs.AppendText(Lang.Service(local) + "\r\n"); });
                        if (local.StartsWith("[DONE]")) break;
                    }
                }
            }
        } catch (Exception ex) {
            this.Invoke((MethodInvoker)delegate() {
                txtLogs.AppendText(Lang.T("[FEHLER] Windows-Update Suche fehlgeschlagen: ", "[ERROR] Search for Windows updates failed: ") + ex.Message + "\r\n");
            });
        }
    }));

    btnWinUpdates.Enabled = true;

    string wuFile = @"C:\ProgramData\CRMM\pending_updates.json";
    string json = pipePendingJson;
    if (string.IsNullOrWhiteSpace(json) && File.Exists(wuFile)) {
        try { json = File.ReadAllText(wuFile); } catch {}
    }
    if (!string.IsNullOrWhiteSpace(json)) {
        try {
            var js = new JavaScriptSerializer();
            
            List<Dictionary<string, object>> updates = new List<Dictionary<string, object>>();
            try {
                // Versuch 1: Als Array einlesen
                var arr = js.Deserialize<List<Dictionary<string, object>>>(json);
                if (arr != null && arr.Count == 1 && arr[0] != null && arr[0].ContainsKey("pendingUpdates")) {
                    var innerArr = arr[0]["pendingUpdates"] as System.Collections.IEnumerable;
                    if (innerArr != null) {
                        foreach (var item in innerArr) {
                            var dict = item as Dictionary<string, object>;
                            if (dict != null) updates.Add(dict);
                        }
                    }
                } else if (arr != null) {
                    updates = arr;
                }
            } catch {
                try {
                    // Versuch 2: Falls ein Wrapper-Objekt { rebootRequired, pendingUpdates: [...] } oder Einzelobjekt vorliegt
                    var single = js.Deserialize<Dictionary<string, object>>(json);
                    if (single != null && single.ContainsKey("pendingUpdates")) {
                        var innerArr = single["pendingUpdates"] as System.Collections.IEnumerable;
                        if (innerArr != null) {
                            foreach (var item in innerArr) {
                                var dict = item as Dictionary<string, object>;
                                if (dict != null) updates.Add(dict);
                            }
                        }
                    } else if (single != null) {
                        updates.Add(single);
                    }
                } catch {}
            }

            string formattedList = "";
            if (updates != null && updates.Count > 0) {
                foreach (var u in updates) {
                    string kbId = "";
                    if (u.ContainsKey("id") && u["id"] != null) kbId = u["id"].ToString().ToUpper();
                    else if (u.ContainsKey("Id") && u["Id"] != null) kbId = u["Id"].ToString().ToUpper();

                    string size = "";
                    if (u.ContainsKey("version") && u["version"] != null) size = u["version"].ToString();
                    else if (u.ContainsKey("Version") && u["Version"] != null) size = u["Version"].ToString();

                    if (!string.IsNullOrEmpty(kbId)) {
                        formattedList += "• " + kbId + (string.IsNullOrEmpty(size) ? "" : " (" + size + ")") + "\r\n";
                    }
                }
            }

            if (string.IsNullOrWhiteSpace(formattedList)) {
                MessageBox.Show(this, Lang.T("Keine pendenten Windows Updates gefunden oder System ist bereits aktuell.", "No pending Windows updates found or the system is already up to date."), "Windows Updates", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            var res = MessageBox.Show(this, Lang.T("Suchlauf abgeschlossen. Folgende Updates sind pendent:", "Search finished. The following updates are pending:") + "\n\n" + formattedList + "\n" + Lang.T("Möchtest du diese jetzt installieren?", "Install them now?"), "Windows Updates", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (res == DialogResult.Yes) {
                await InstallWindowsUpdatesAsync();
            }
        } catch (Exception ex) {
            MessageBox.Show(this, Lang.T("Fehler beim Verarbeiten der Pendenzen: ", "Error while processing the pending updates: ") + ex.Message, "Windows Updates", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    } else {
        MessageBox.Show(this, Lang.T("Keine pendenten Windows Updates gefunden oder System ist bereits aktuell.", "No pending Windows updates found or the system is already up to date."), "Windows Updates", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }
}
    private async Task InstallWindowsUpdatesAsync() {
        txtLogs.AppendText(Lang.T("[WINUPDATE] Starte Installation von Windows Updates...", "[WINUPDATE] Starting installation of Windows updates...") + "\r\n");

        await Task.Run(new Action(delegate() {
            try {
                using (var pipe = new NamedPipeClientStream(".", "CrmmKioskPipe", PipeDirection.InOut)) {
                    pipe.Connect(6000);
                    using (var writer = new StreamWriter(pipe) { AutoFlush = true })
                    using (var reader = new StreamReader(pipe)) {
                        writer.WriteLine(PasswordPromptForm.GetAuthPrefix() + "WINUPDATE_INSTALL");
                        string line;
                        while ((line = reader.ReadLine()) != null) {
                            string local = line;
                            this.Invoke((MethodInvoker)delegate() { txtLogs.AppendText(Lang.Service(local) + "\r\n"); });
                            if (local.StartsWith("[DONE]")) break;
                        }
                    }
                }
            } catch (Exception ex) {
                this.Invoke((MethodInvoker)delegate() {
                    txtLogs.AppendText(Lang.T("[FEHLER] Windows-Update Installation fehlgeschlagen: ", "[ERROR] Installation of Windows updates failed: ") + ex.Message + "\r\n");
                });
            }
        }));

        MessageBox.Show(this, Lang.T("Windows-Update Installationsprozess beendet. Bitte Logs im unteren Bereich prüfen.", "The installation of Windows updates has finished. Please check the logs at the bottom."), "Windows Updates", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private Button CreateProfileButton(string text, string[] packages) {
        var btn = new Button { Text = text, Size = new Size(160, 30), Margin = new Padding(4, 0, 4, 0), BackColor = Color.FromArgb(30, 41, 59), ForeColor = Color.FromArgb(1, 160, 226), FlatStyle = FlatStyle.Flat, Font = new Font("Segoe UI", 8.5F, FontStyle.Bold) };
        btn.FlatAppearance.BorderColor = Color.FromArgb(1, 160, 226);
        
        toolTip.SetToolTip(btn, Lang.T("Pakete in diesem Profil:", "Packages in this profile:") + "\n• " + string.Join("\n• ", packages));

        btn.Click += delegate(object s, EventArgs e) {
            bool allSelected = packages.All(p => selectedPackages.Contains(p));
            if (allSelected) {
                foreach (string p in packages) { selectedPackages.Remove(p); }
                btn.BackColor = Color.FromArgb(30, 41, 59);
                btn.ForeColor = Color.FromArgb(1, 160, 226);
                txtLogs.AppendText(Lang.T("[PROFIL] '", "[PROFILE] '") + text + Lang.T("' abgewählt.", "' deselected.") + "\r\n");
            } else {
                foreach (string p in packages) { selectedPackages.Add(p); }
                btn.BackColor = Color.FromArgb(0, 140, 199);
                btn.ForeColor = Color.White;
                txtLogs.AppendText(Lang.T("[PROFIL] '", "[PROFILE] '") + text + Lang.T("' aktiviert (", "' activated (") + packages.Length + Lang.T(" Pakete).", " packages).") + "\r\n");
            }
            
            ApplyFilter();
            UpdateSelectedQueueView();
        };
        return btn;
    }

    private void UpdateSelectedQueueView() {
        if (selectedPackages.Count == 0) {
            pnlQueueContainer.Visible = false;
            pnlSelectedQueue.Controls.Clear();
            return;
        }

        pnlQueueContainer.Visible = true;
        pnlSelectedQueue.SuspendLayout();
        pnlSelectedQueue.Controls.Clear();

        foreach (string pkgId in selectedPackages) {
            string currentId = pkgId;
            var tag = new Button {
                Text = currentId + "  ✕",
                AutoSize = true,
                Height = 26,
                Margin = new Padding(2, 2, 4, 2),
                BackColor = Color.FromArgb(0, 111, 161),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 8F, FontStyle.Bold),
                Cursor = Cursors.Hand
            };
            tag.FlatAppearance.BorderSize = 0;
            toolTip.SetToolTip(tag, Lang.T("Klicken zum Entfernen aus der Auswahl", "Click to remove from the selection"));
            tag.Click += delegate(object s, EventArgs e) {
                selectedPackages.Remove(currentId);
                ApplyFilter();
                UpdateSelectedQueueView();
            };
            pnlSelectedQueue.Controls.Add(tag);
        }

        pnlSelectedQueue.ResumeLayout();
    }

    private void ScanLocalInstalledPackages() {
        installedPackages.Clear();
        try {
            string chocoLib = @"C:\ProgramData\chocolatey\lib";
            if (Directory.Exists(chocoLib)) {
                foreach (string d in Directory.GetDirectories(chocoLib)) {
                    installedPackages.Add(Path.GetFileName(d).ToLower());
                }
            }
        } catch {}
    }

    private async void LoadCatalogData() {
        txtLogs.AppendText(Lang.T("[KIOSK] Synchronisiere Repository von ", "[KIOSK] Synchronising repository from ") + "__RMM_BASE_URL__/catalog.json...\r\n");

        await Task.Run(new Action(delegate() {
            // Per user: the data folder below ProgramData is only accessible for administrators
            string cacheFolder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CRMM");
            string cacheFile = Path.Combine(cacheFolder, "catalog.json");

            try {
                if (!Directory.Exists(cacheFolder)) Directory.CreateDirectory(cacheFolder);

                string json = "";
                using (var client = new WebClient()) {
                    client.Encoding = System.Text.Encoding.UTF8;
                    json = client.DownloadString("__RMM_BASE_URL__/catalog.json");
                    File.WriteAllText(cacheFile, json, System.Text.Encoding.UTF8);
                }

                ParseCatalogJson(json);
            } catch (Exception ex) {
                if (File.Exists(cacheFile)) {
                    string cachedJson = File.ReadAllText(cacheFile, System.Text.Encoding.UTF8);
                    ParseCatalogJson(cachedJson);
                    this.Invoke((MethodInvoker)delegate() {
                        txtLogs.AppendText(Lang.T("[OFFLINE] Lokalen Katalog geladen: ", "[OFFLINE] Local catalogue loaded: ") + allPackages.Count + Lang.T(" Pakete verfügbar.", " packages available.") + "\r\n");
                    });
                } else {
                    this.Invoke((MethodInvoker)delegate() {
                        txtLogs.AppendText(Lang.T("[FEHLER] Online-Katalog konnte nicht geladen werden: ", "[ERROR] The online catalogue could not be loaded: ") + ex.Message + "\r\n");
                    });
                }
            }
        }));

        txtLogs.AppendText("[KIOSK] " + allPackages.Count + Lang.T(" Pakete geladen.", " packages loaded.") + "\r\n");
        ApplyFilter();
    }

    private void ParseCatalogJson(string json) {
        var js = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
        var items = js.Deserialize<List<Dictionary<string, object>>>(json);

        var list = new List<PkgItem>();
        foreach (var item in items) {
            string id = item.ContainsKey("id") ? item["id"].ToString() : (item.ContainsKey("Id") ? item["Id"].ToString() : "");
            string name = item.ContainsKey("name") ? item["name"].ToString() : (item.ContainsKey("Title") ? item["Title"].ToString() : id);
            string cat = item.ContainsKey("category") ? item["category"].ToString() : (item.ContainsKey("Category") ? item["Category"].ToString() : "01. Client Staging Basics");
            if (!string.IsNullOrEmpty(id)) {
                list.Add(new PkgItem(id, name, cat));
            }
        }
        allPackages = list;
    }

    private void ApplyFilter() {
        bool allCategories = cmbCategories.SelectedIndex <= 0;   // the first entry stands for the complete repo
        string cat = allCategories ? "" : cmbCategories.SelectedItem.ToString();
        string search = txtSearch.Text.Trim();
        string catNum = (cat.Length >= 2 && char.IsDigit(cat[0])) ? cat.Substring(0, 2) : "";

        var filtered = allPackages.FindAll(delegate(PkgItem p) {
            bool matchesCat = allCategories || p.Category.Equals(cat, StringComparison.OrdinalIgnoreCase) || (!string.IsNullOrEmpty(catNum) && p.Category.StartsWith(catNum));
            bool matchesSearch = string.IsNullOrEmpty(search) ||
                                 p.Name.IndexOf(search, StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 p.Id.IndexOf(search, StringComparison.OrdinalIgnoreCase) >= 0;
            bool matchesInstalled = !showOnlyInstalled || installedPackages.Contains(p.Id.ToLower());
            bool matchesSelected = !showOnlySelected || selectedPackages.Contains(p.Id);

            return matchesCat && matchesSearch && matchesInstalled && matchesSelected;
        });

        currentFiltered = filtered.OrderByDescending(p => selectedPackages.Contains(p.Id)).ThenBy(p => p.Name).ToList();
        RenderVisiblePackages();
    }

    private void RenderVisiblePackages() {
        int countToRender = Math.Min(visibleCount, currentFiltered.Count);
        lblStats.Text = string.Format(Lang.T("Zeige {0} von {1} Paketen", "Showing {0} of {1} packages"), countToRender, currentFiltered.Count);
        btnLoadMore.Visible = countToRender < currentFiltered.Count;

        pnlPackages.SuspendLayout();
        pnlPackages.Controls.Clear();

        for (int i = 0; i < countToRender; i++) {
            PkgItem item = currentFiltered[i];
            bool isInstalled = installedPackages.Contains(item.Id.ToLower());
            bool isSelected = selectedPackages.Contains(item.Id);
            string pkgId = item.Id;

            var pnlCard = new Panel {
                Size = new Size(215, 75),
                Margin = new Padding(6),
                BackColor = isSelected ? Color.FromArgb(0, 111, 161) : Color.FromArgb(30, 41, 59),
                Tag = pkgId,
                Cursor = Cursors.Hand
            };

            var lblName = new Label { Text = item.Name, Location = new Point(8, 8), Size = new Size(195, 20), Font = new Font("Segoe UI", 9.5F, FontStyle.Bold), ForeColor = Color.White };
            var lblId   = new Label { Text = "(" + item.Id + ")", Location = new Point(8, 28), Size = new Size(195, 16), Font = new Font("Segoe UI", 8F), ForeColor = Color.FromArgb(148, 163, 184) };
            var lblBadge = new Label {
                Text = isSelected ? Lang.T("★ Ausgewählt", "★ Selected") : (isInstalled ? Lang.T("✓ Installiert", "✓ Installed") : Lang.T("+ Bereit", "+ Available")),
                Location = new Point(8, 50),
                AutoSize = true,
                Font = new Font("Segoe UI", 8F, FontStyle.Bold),
                ForeColor = isSelected ? Color.FromArgb(251, 146, 60) : (isInstalled ? Color.FromArgb(34, 197, 94) : Color.FromArgb(148, 163, 184))
            };

            pnlCard.Controls.Add(lblName);
            pnlCard.Controls.Add(lblId);
            pnlCard.Controls.Add(lblBadge);

            EventHandler clickHandler = delegate(object s, EventArgs e) {
                if (selectedPackages.Contains(pkgId)) selectedPackages.Remove(pkgId);
                else selectedPackages.Add(pkgId);
                ApplyFilter();
                UpdateSelectedQueueView();
            };

            pnlCard.Click += clickHandler;
            lblName.Click += clickHandler;
            lblId.Click += clickHandler;
            lblBadge.Click += clickHandler;

            pnlPackages.Controls.Add(pnlCard);
        }

        pnlPackages.ResumeLayout();
        UpdateButtonStates();
    }

    private void UpdateButtonStates() {
        lblSelectedCount.Text = selectedPackages.Count.ToString() + Lang.T(" Paket(e) ausgewählt", " package(s) selected");
        btnInstallSelected.Enabled = selectedPackages.Count > 0;
        btnUninstallSelected.Enabled = selectedPackages.Count > 0;
    }

    private async Task ExecutePipeActionAsync(string actionPrefix) {
        if (selectedPackages.Count == 0) return;
        string pkgList = string.Join(" ", selectedPackages);

        btnInstallSelected.Enabled = false;
        btnUninstallSelected.Enabled = false;
        txtLogs.AppendText("==================================================\r\n");
        txtLogs.AppendText(Lang.T("[KIOSK] Sende Auftrag (", "[KIOSK] Sending job (") + actionPrefix.Replace(":", "") + Lang.T(") für: ", ") for: ") + pkgList + "\r\n");

        await Task.Run(new Action(delegate() {
            try {
                using (var pipe = new NamedPipeClientStream(".", "CrmmKioskPipe", PipeDirection.InOut)) {
                    pipe.Connect(6000);
                    using (var writer = new StreamWriter(pipe) { AutoFlush = true })
                    using (var reader = new StreamReader(pipe)) {
                        writer.WriteLine(PasswordPromptForm.GetAuthPrefix() + actionPrefix + pkgList);
                        
                        string line;
                        while ((line = reader.ReadLine()) != null) {
                            string local = line;
                            this.Invoke((MethodInvoker)delegate() { txtLogs.AppendText(Lang.Service(local) + "\r\n"); });
                            if (local.StartsWith("[DONE]")) break;
                        }
                    }
                }
            } catch (Exception ex) {
                this.Invoke((MethodInvoker)delegate() {
                    if (!txtLogs.Text.EndsWith(Lang.Service("[DONE] Vorgang abgeschlossen.") + "\r\n")) {
                        txtLogs.AppendText(Lang.T("[FEHLER] Verbindung: ", "[ERROR] Connection: ") + ex.Message + "\r\n");
                    }
                });
            }
        }));

        selectedPackages.Clear();
        ScanLocalInstalledPackages();
        ApplyFilter();
        UpdateSelectedQueueView();

        UpdateButtonStates();
    }

    [STAThread]
    public static void Main() {
        try { SetCurrentProcessExplicitAppUserModelID("Crmm.SoftwareKiosk"); } catch {}
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);

        var form = new KioskForm();
        using (var tray = new KioskTrayManager(form)) {
            tray.Initialize();

            using (var auth = new PasswordPromptForm()) {
                if (auth.ShowDialog() == DialogResult.OK) {
                    Application.Run(form);
                } else {
                    Application.Run();
                }
            }
        }
    }
}

public class PkgItem {
    public string Id { get; set; }
    public string Name { get; set; }
    public string Category { get; set; }
    public PkgItem(string id, string name, string cat) { Id = id; Name = name; Category = cat; }
}