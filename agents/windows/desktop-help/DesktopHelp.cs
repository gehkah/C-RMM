// Panel on the Windows desktop: device information and a button to request remote support.
// It has no access to the server or to the secret of the device. All requests go through the named pipe of the agent service.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace CrmmDesktopHelp {
    internal static class Ui {
        public static readonly bool German = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "de";
        public static string T(string de, string en) { return German ? de : en; }

        public static readonly Color Back = Color.FromArgb(15, 23, 42), Field = Color.FromArgb(30, 41, 59), Muted = Color.FromArgb(148, 163, 184),
            Text = Color.FromArgb(241, 245, 249), Accent = Color.FromArgb(56, 189, 248), Green = Color.FromArgb(52, 211, 153);

        public static Button Button(string text, Color back, DialogResult result) {
            var b = new Button { Text = text, BackColor = back, ForeColor = Color.White, FlatStyle = FlatStyle.Flat, AutoSize = true, DialogResult = result,
                Padding = new Padding(10, 4, 10, 4), Margin = new Padding(8, 0, 0, 0), Cursor = Cursors.Hand };
            b.FlatAppearance.BorderSize = 0;
            return b;
        }
    }

    internal sealed class SupportState {
        public bool Ok, Active, Connected;
        public string RustDeskId = "", Error = "";
    }

    internal static class Agent {
        // Blocks until the agent answers, therefore only called from worker threads
        public static SupportState Send(string command) {
            var state = new SupportState();
            try {
                using (var pipe = new NamedPipeClientStream(".", "CrmmKioskPipe", PipeDirection.InOut)) {
                    pipe.Connect(3000);
                    byte[] data = Encoding.UTF8.GetBytes(command + "\n");
                    pipe.Write(data, 0, data.Length);
                    pipe.Flush();
                    string line;
                    using (var reader = new StreamReader(pipe, new UTF8Encoding(false))) line = reader.ReadLine() ?? "";
                    var m = Regex.Match(line, @"^\[SUPPORT\] active=([01]);connected=([01]);rustdesk=(\d*)$");
                    if (m.Success) {
                        state.Ok = true;
                        state.Active = m.Groups[1].Value == "1";
                        state.Connected = m.Groups[2].Value == "1";
                        state.RustDeskId = m.Groups[3].Value;
                    } else {
                        state.Error = line;
                    }
                }
            } catch (Exception ex) { state.Error = ex.Message; }
            return state;
        }
    }

    internal sealed class RequestDialog : Form {
        private readonly TextBox _comment;
        public string Comment { get { return _comment.Text.Trim(); } }

        public RequestDialog(string rustDeskId, bool active) {
            Text = Ui.T("Remote-Hilfe anfordern", "Request remote support");
            Font = new Font("Segoe UI", 9.75f);
            AutoScaleDimensions = new SizeF(96, 96);
            AutoScaleMode = AutoScaleMode.Dpi;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterScreen;
            TopMost = true;
            BackColor = Ui.Back;
            ForeColor = Ui.Text;
            ClientSize = new Size(500, 262);

            var title = new Label { Location = new Point(20, 16), Size = new Size(460, 26), Font = new Font("Segoe UI", 12.5f, FontStyle.Bold), ForeColor = active ? Ui.Green : Ui.Accent,
                Text = active ? Ui.T("Ihre Anfrage ist aktiv", "Your request is active") : Ui.T("Remote-Hilfe anfordern", "Request remote support") };
            var info = new Label { Location = new Point(20, 46), Size = new Size(460, 22), ForeColor = Ui.Muted,
                Text = Environment.MachineName + "  ·  " + Environment.UserName + (rustDeskId.Length > 0 ? "  ·  RustDesk " + rustDeskId : "") };
            var label = new Label { Location = new Point(20, 80), Size = new Size(460, 22), Text = Ui.T("Wobei brauchen Sie Hilfe? (optional)", "What do you need help with? (optional)") };
            _comment = new TextBox { Location = new Point(20, 104), Size = new Size(460, 90), Multiline = true, MaxLength = 240, BackColor = Ui.Field, ForeColor = Ui.Text, BorderStyle = BorderStyle.FixedSingle };

            var row = new FlowLayoutPanel { Location = new Point(12, 208), Size = new Size(468, 42), FlowDirection = FlowDirection.RightToLeft, WrapContents = false };
            var send = Ui.Button(active ? Ui.T("Nachricht senden", "Send message") : Ui.T("Hilfe anfordern", "Request help"), Color.FromArgb(2, 132, 199), DialogResult.OK);
            var cancel = Ui.Button(Ui.T("Abbrechen", "Cancel"), Color.FromArgb(51, 65, 85), DialogResult.Cancel);
            row.Controls.Add(send);
            row.Controls.Add(cancel);
            if (active) row.Controls.Add(Ui.Button(Ui.T("Erledigt", "Resolved"), Color.FromArgb(4, 120, 87), DialogResult.Yes));
            Controls.AddRange(new Control[] { title, info, label, _comment, row });
            CancelButton = cancel;
            Shown += delegate { Activate(); _comment.Focus(); };
        }
    }

    internal sealed class DesktopPanel : Form {
        [DllImport("user32.dll")] private static extern bool SetWindowPos(IntPtr hWnd, IntPtr after, int x, int y, int cx, int cy, uint flags);
        [DllImport("kernel32.dll")] private static extern ulong GetTickCount64();
        [StructLayout(LayoutKind.Sequential)] private struct WINDOWPOS { public IntPtr hwnd, after; public int x, y, cx, cy; public uint flags; }
        private static readonly IntPtr DesktopLayer = new IntPtr(1);

        private readonly System.Windows.Forms.Timer _pin = new System.Windows.Forms.Timer { Interval = 2000 };
        private readonly System.Windows.Forms.Timer _refresh = new System.Windows.Forms.Timer { Interval = 60000 };
        private readonly System.Windows.Forms.Timer _poll = new System.Windows.Forms.Timer { Interval = 5000 };
        private readonly float _scale;
        private List<KeyValuePair<string, string>> _rows = new List<KeyValuePair<string, string>>();
        private SupportState _state = new SupportState();
        private DateTime _nextPoll = DateTime.MinValue;
        private string _notice = "";
        private bool _busy, _hover;

        public DesktopPanel() {
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.Manual;
            DoubleBuffered = true;
            BackColor = Ui.Back;
            Text = "C'RMM";
            using (Graphics g = CreateGraphics()) _scale = Math.Max(1f, g.DpiX / 96f);
            RefreshInfo();

            MouseMove += delegate(object s, MouseEventArgs e) { SetHover(ButtonRect().Contains(e.Location)); };
            MouseLeave += delegate { SetHover(false); };
            MouseClick += delegate(object s, MouseEventArgs e) { if (e.Button == MouseButtons.Left && ButtonRect().Contains(e.Location)) OpenDialog(); };
            SystemEvents.DisplaySettingsChanged += OnDisplayChanged;
            Shown += delegate { SendToBottom(); };

            // "Show desktop" minimises every window, the panel has to come back
            _pin.Tick += delegate { if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal; SendToBottom(); };
            _refresh.Tick += delegate { RefreshInfo(); };
            _poll.Tick += delegate { if (!_busy && DateTime.UtcNow >= _nextPoll) Ask("SUPPORT_STATUS"); };
            _pin.Start(); _refresh.Start(); _poll.Start();
        }

        protected override void OnFormClosed(FormClosedEventArgs e) {
            SystemEvents.DisplaySettingsChanged -= OnDisplayChanged;
            base.OnFormClosed(e);
        }

        protected override CreateParams CreateParams {
            get { var cp = base.CreateParams; cp.ExStyle |= 0x80; return cp; }   // WS_EX_TOOLWINDOW: not in Alt+Tab
        }

        protected override void WndProc(ref Message m) {
            if (m.Msg == 0x0046) {   // WM_WINDOWPOSCHANGING: always stay behind all other windows
                var wp = (WINDOWPOS)Marshal.PtrToStructure(m.LParam, typeof(WINDOWPOS));
                wp.after = DesktopLayer;
                wp.flags &= ~0x0004u;   // SWP_NOZORDER
                Marshal.StructureToPtr(wp, m.LParam, false);
            }
            base.WndProc(ref m);
        }

        private int S(float v) { return (int)Math.Round(v * _scale); }
        private void SendToBottom() { SetWindowPos(Handle, DesktopLayer, 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0010); }
        private Rectangle ButtonRect() { return new Rectangle(S(14), Height - S(48), Width - S(28), S(34)); }
        private void SetHover(bool on) { if (_hover == on) return; _hover = on; Cursor = on ? Cursors.Hand : Cursors.Default; Invalidate(); }
        private void OnDisplayChanged(object sender, EventArgs e) { try { BeginInvoke((MethodInvoker)PlacePanel); } catch (InvalidOperationException) { } }

        private void PlacePanel() {
            Size = new Size(S(330), S(16) + _rows.Count * S(22) + S(58));
            var area = Screen.PrimaryScreen.WorkingArea;
            Location = new Point(area.Right - Width - S(16), area.Bottom - Height - S(16));
            Invalidate();
        }

        private void Ask(string command) {
            _busy = true;
            bool userAction = command != "SUPPORT_STATUS";
            if (userAction) { _notice = Ui.T("Wird gesendet …", "Sending …"); Invalidate(); }
            ThreadPool.QueueUserWorkItem(delegate {
                var answer = Agent.Send(command);
                try {
                    BeginInvoke((MethodInvoker)delegate {
                        _busy = false;
                        if (answer.Ok) { _state = answer; _notice = ""; }
                        else if (userAction) _notice = Ui.T("Nicht gesendet, bitte erneut versuchen", "Not sent, please try again");
                        // While a request is open the user waits for a reaction, otherwise a rare check is enough
                        _nextPoll = DateTime.UtcNow.AddSeconds(!answer.Ok ? 60 : answer.Active ? 10 : 300);
                        RefreshInfo();
                    });
                } catch (InvalidOperationException) { }   // panel was closed in the meantime
            });
        }

        private void OpenDialog() {
            if (_busy) return;
            using (var dlg = new RequestDialog(_state.RustDeskId, _state.Active)) {
                switch (dlg.ShowDialog()) {
                    case DialogResult.OK: Ask("SUPPORT_REQUEST|" + Convert.ToBase64String(Encoding.UTF8.GetBytes(dlg.Comment))); break;
                    case DialogResult.Yes: Ask("SUPPORT_RESOLVE"); break;
                }
            }
        }

        private void RefreshInfo() {
            var rows = new List<KeyValuePair<string, string>>();
            Action<string, Func<string>> add = delegate(string name, Func<string> read) {
                string value;
                try { value = read(); } catch { value = ""; }
                if (!string.IsNullOrEmpty(value)) rows.Add(new KeyValuePair<string, string>(name, value));
            };
            add("Computer", delegate { return Environment.MachineName; });
            add(Ui.T("Benutzer", "User"), delegate { return Environment.UserDomainName + "\\" + Environment.UserName; });
            add(Ui.T("IP-Adresse", "IP address"), ReadIpAddress);
            add("Windows", ReadWindowsVersion);
            add(Ui.T("Gestartet", "Started"), delegate { return DateTime.Now.AddMilliseconds(-(double)GetTickCount64()).ToString("g"); });
            add(Ui.T("Frei auf C:", "Free on C:"), delegate {
                var d = new DriveInfo(Path.GetPathRoot(Environment.SystemDirectory));
                return (d.AvailableFreeSpace >> 30) + " / " + (d.TotalSize >> 30) + " GB";
            });
            add("RustDesk-ID", delegate { return _state.RustDeskId; });
            _rows = rows;
            PlacePanel();
        }

        private static string ReadIpAddress() {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces()) {
                if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                var ip = nic.GetIPProperties();
                bool hasGateway = false;
                foreach (var gw in ip.GatewayAddresses) if (gw.Address.AddressFamily == AddressFamily.InterNetwork && gw.Address.ToString() != "0.0.0.0") hasGateway = true;
                if (!hasGateway) continue;
                foreach (var a in ip.UnicastAddresses) if (a.Address.AddressFamily == AddressFamily.InterNetwork) return a.Address.ToString();
            }
            return "";
        }

        private static string ReadWindowsVersion() {
            using (var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var k = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion")) {
                string name = (k.GetValue("ProductName") as string ?? "").Replace("Microsoft ", "").Replace("Windows ", "");
                int build;
                int.TryParse(k.GetValue("CurrentBuildNumber") as string, out build);
                if (build >= 22000 && name.StartsWith("10")) name = "11" + name.Substring(2);   // Windows 11 still calls itself 10 there
                return (name + " " + (k.GetValue("DisplayVersion") as string ?? "")).Trim();
            }
        }

        protected override void OnPaint(PaintEventArgs e) {
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using (var small = new Font("Segoe UI", 9f))
            using (var bold = new Font("Segoe UI", 9f, FontStyle.Bold))
            using (var big = new Font("Segoe UI", 10f, FontStyle.Bold)) {
                const TextFormatFlags flags = TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix;
                int y = S(10);
                foreach (var row in _rows) {
                    TextRenderer.DrawText(g, row.Key, small, new Rectangle(S(14), y, S(92), S(22)), Ui.Muted, flags);
                    TextRenderer.DrawText(g, row.Value, bold, new Rectangle(S(106), y, Width - S(120), S(22)), Ui.Text, flags);
                    y += S(22);
                }
                var r = ButtonRect();
                using (var back = new SolidBrush(_state.Active ? Color.FromArgb(6, 78, 59) : _hover ? Color.FromArgb(2, 132, 199) : Ui.Field)) g.FillRectangle(back, r);
                using (var pen = new Pen(_state.Active ? Ui.Green : Ui.Accent, _scale)) g.DrawRectangle(pen, r);
                string text = _notice.Length > 0 ? _notice
                    : _state.Connected ? Ui.T("Techniker ist verbunden", "Technician is connected")
                    : _state.Active ? Ui.T("Hilfe ist angefordert", "Help is requested")
                    : Ui.T("Remote-Hilfe anfordern", "Request remote support");
                TextRenderer.DrawText(g, text, big, r, Color.White, flags | TextFormatFlags.HorizontalCenter);
            }
        }
    }

    internal static class Program {
        [DllImport("user32.dll")] private static extern bool SetProcessDPIAware();

        [STAThread]
        private static void Main() {
            bool first;
            using (new Mutex(true, @"Local\CrmmDesktopHelp", out first)) {   // one panel per session
                if (!first) return;
                SetProcessDPIAware();
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new DesktopPanel());
            }
        }
    }
}
