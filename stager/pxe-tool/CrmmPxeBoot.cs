using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("PXE-Boot Starter")]
[assembly: AssemblyDescription("Boots this UEFI device over PXE once (BootNext) for C'RMM WindowsStager")]
[assembly: AssemblyCompany("C'RMM contributors")]
[assembly: AssemblyProduct("C'RMM WindowsStager")]
[assembly: AssemblyVersion("1.2.0.0")]
[assembly: AssemblyFileVersion("1.2.0.0")]

namespace CrmmPxeBoot
{
    /// <summary>German on German systems, otherwise English.</summary>
    internal static class Lang
    {
        private static readonly bool German = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "de";
        public static string T(string de, string en) { return German ? de : en; }
    }

    internal sealed class FirmwareEntry
    {
        public string Guid { get; set; }
        public string Description { get; set; }
        public int Score { get; set; }
        public bool IsIpv4Pxe { get; set; }
        public bool IsIpv6Pxe { get; set; }

        public override string ToString()
        {
            string tag = IsIpv4Pxe ? Lang.T("[EMPFOHLEN · IPv4 PXE] ", "[RECOMMENDED · IPv4 PXE] ") : (IsIpv6Pxe ? "[IPv6 PXE] " : "");
            return tag + Description + "  (" + Guid + ")";
        }
    }

    internal sealed class NicSummary
    {
        public string Name { get; set; }
        public string MacFormatted { get; set; }
        public string MacCompact { get; set; }
        public string Ipv4 { get; set; }
    }

    internal static class FirmwareHelper
    {
        private static readonly HashSet<string> SystemManagerGuids = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "{a5a30fa2-3d06-4e9f-b5f4-a01df9d1fcba}", // {fwbootmgr}
            "{9dea862c-5cdd-4e70-acc1-f32b344d4795}", // {bootmgr} Windows Boot Manager
            "{b2721d73-1db4-4c62-bf78-c548a880142d}", // {memdiag}
            "{7ea2e1ac-2e61-4728-aaa3-896d9d0a9f0e}",
        };

        private static readonly Regex GuidRx = new Regex(@"\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}", RegexOptions.Compiled);
        private static readonly Regex DescKeyRx = new Regex(@"^\s*(description|beschreibung|descrizione)\s{2,}(.+)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex IdKeyRx = new Regex(@"^\s*(identifier|bezeichner|identificateur|identificatore)\s{2,}(\{[0-9a-fA-F\-]{36}\})\s*$", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        public static string ResolveSystemTool(string exeName)
        {
            // Auf 64-Bit Windows immer System32 / Sysnative bevorzugen
            string sysnative = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Sysnative", exeName);
            if (File.Exists(sysnative)) return sysnative;
            string sys32 = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), exeName);
            if (File.Exists(sys32)) return sys32;
            return exeName;
        }

        public static int RunProcess(string fileName, string arguments, out string stdout, out string stderr)
        {
            Encoding oemEnc;
            try
            {
                oemEnc = Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage);
            }
            catch
            {
                oemEnc = Encoding.Default;
            }

            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                StandardOutputEncoding = oemEnc,
                StandardErrorEncoding = oemEnc,
            };

            using (var proc = Process.Start(psi))
            {
                stdout = proc.StandardOutput.ReadToEnd();
                stderr = proc.StandardError.ReadToEnd();
                proc.WaitForExit(15000);
                return proc.ExitCode;
            }
        }

        public static List<FirmwareEntry> DiscoverFirmwareEntries(string activeMacCompact, out string rawDiagnostic, out string errorMsg)
        {
            errorMsg = null;
            string bcdedit = ResolveSystemTool("bcdedit.exe");
            string stdout, stderr;
            int rc = RunProcess(bcdedit, "/enum firmware /v", out stdout, out stderr);
            rawDiagnostic = (stdout ?? "") + (string.IsNullOrWhiteSpace(stderr) ? "" : ("\nSTDERR:\n" + stderr));

            if (rc != 0)
            {
                errorMsg = Lang.T("bcdedit /enum firmware fehlgeschlagen (Exit ", "bcdedit /enum firmware failed (exit ") + rc + Lang.T("). Läuft dieses Gerät im Legacy-BIOS/MBR-Modus oder ohne Admin-Rechte?", "). Does this device run in legacy BIOS/MBR mode or without administrator rights?");
                return new List<FirmwareEntry>();
            }

            var entries = new List<FirmwareEntry>();
            string[] lines = (stdout ?? "").Replace("\r\n", "\n").Split('\n');

            string currentGuid = null;
            string currentDesc = null;
            bool inHeaderSection = false;
            var blockLines = new List<string>();

            Action flushBlock = () =>
            {
                if (!string.IsNullOrEmpty(currentGuid) && !SystemManagerGuids.Contains(currentGuid))
                {
                    if (string.IsNullOrWhiteSpace(currentDesc))
                    {
                        // Fallback für andere Windows-Anzeigesprachen: Zeile mit 2+ Spaces suchen, die kein Pfad/Device/GUID ist
                        foreach (string bl in blockLines)
                        {
                            var parts = Regex.Split(bl.Trim(), @"\s{2,}");
                            if (parts.Length >= 2)
                            {
                                string val = parts[parts.Length - 1].Trim();
                                if (!GuidRx.IsMatch(val) &&
                                    !val.StartsWith("\\", StringComparison.OrdinalIgnoreCase) &&
                                    !val.StartsWith("partition=", StringComparison.OrdinalIgnoreCase) &&
                                    !val.Equals("unknown", StringComparison.OrdinalIgnoreCase) &&
                                    !val.Equals("unbekannt", StringComparison.OrdinalIgnoreCase))
                                {
                                    currentDesc = val;
                                    break;
                                }
                            }
                        }
                    }

                    if (!string.IsNullOrWhiteSpace(currentDesc))
                    {
                        var fe = ScoreEntry(currentGuid, currentDesc.Trim(), activeMacCompact);
                        entries.Add(fe);
                    }
                }
                currentGuid = null;
                currentDesc = null;
                inHeaderSection = false;
                blockLines.Clear();
            };

            foreach (string rawLine in lines)
            {
                string line = rawLine.TrimEnd();
                if (string.IsNullOrWhiteSpace(line))
                {
                    flushBlock();
                    continue;
                }

                // Unterstreichungszeile "-------------------" markiert neuen Block-Header
                if (line.StartsWith("---"))
                {
                    inHeaderSection = true;
                    continue;
                }

                if (!inHeaderSection && blockLines.Count > 0 && !line.Contains("  "))
                {
                    // Neuer Blocktitel direkt nach Leerzeile
                    flushBlock();
                    continue;
                }

                blockLines.Add(line);

                var idM = IdKeyRx.Match(line);
                if (idM.Success)
                {
                    currentGuid = idM.Groups[2].Value.Trim();
                    continue;
                }

                // Fallback für andere Sprachen: Erste Zeile mit einzelnem GUID-Wert, aber NICHT aus displayorder-Listen
                if (currentGuid == null)
                {
                    var parts = Regex.Split(line.Trim(), @"\s{2,}");
                    if (parts.Length == 2 && GuidRx.IsMatch(parts[1]) && parts[1].Trim().Length == 38)
                    {
                        currentGuid = parts[1].Trim();
                        continue;
                    }
                }

                var descM = DescKeyRx.Match(line);
                if (descM.Success)
                {
                    currentDesc = descM.Groups[2].Value.Trim();
                }
            }
            flushBlock();

            return entries
                .OrderByDescending(e => e.Score)
                .ThenBy(e => e.Description, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        private static FirmwareEntry ScoreEntry(string guid, string desc, string activeMacCompact)
        {
            string u = desc.ToUpperInvariant();

            bool isWinOrDisk =
                u.Contains("WINDOWS BOOT MANAGER") ||
                u.Contains("NVME") ||
                u.Contains("SSD") ||
                u.Contains("SATA") ||
                u.Contains("HARD DRIVE") ||
                u.Contains("FESTPLATTE") ||
                u.Contains("CDROM") ||
                u.Contains("CD/DVD") ||
                u.Contains("INTERNAL SHELL") ||
                u.Contains("UEFI SHELL");

            bool hasNetKeyword =
                u.Contains("PXE") ||
                u.Contains("NETWORK") ||
                u.Contains("NETZWERK") ||
                u.Contains("IPV4") ||
                u.Contains("IP4") ||
                u.Contains("IPV6") ||
                u.Contains("IP6") ||
                u.Contains("ETHERNET") ||
                u.Contains("ONBOARD NIC") ||
                u.Contains("PCI LAN") ||
                u.Contains("USB NIC") ||
                u.Contains("IBA GE") ||
                u.Contains("VIRTIO") ||
                u.Contains("NETKVM") ||
                u.Contains("REALTEK PCI") ||
                u.Contains("INTEL(R) ETHERNET") ||
                u.Contains("I219") ||
                u.Contains("I225") ||
                u.Contains("I226");

            bool isV6 = u.Contains("IPV6") || u.Contains("IP6") || u.Contains("PXEV6") || u.Contains("V6 ");
            bool isV4Explicit = u.Contains("IPV4") || u.Contains("IP4") || u.Contains("PXEV4") || u.Contains("V4 ");

            int score = 0;
            bool isIpv4Pxe = false;
            bool isIpv6Pxe = false;

            if (isWinOrDisk && !u.Contains("PXE"))
            {
                score = -100;
            }
            else if (hasNetKeyword)
            {
                if (isV6 && !isV4Explicit)
                {
                    isIpv6Pxe = true;
                    score = 20; // ProxyDHCP nutzt IPv4 -> IPv6 nur als nachrangige Auswahl
                }
                else
                {
                    isIpv4Pxe = true;
                    score = 100;
                    if (u.Contains("PXE")) score += 30;
                    if (isV4Explicit) score += 25;
                    if (u.Contains("ONBOARD") || u.Contains("PCI LAN") || u.Contains("INTEL") || u.Contains("REALTEK")) score += 10;

                    if (!string.IsNullOrEmpty(activeMacCompact) && activeMacCompact.Length == 12)
                    {
                        string strippedDesc = Regex.Replace(u, @"[^0-9A-F]", "");
                        if (strippedDesc.Contains(activeMacCompact))
                        {
                            score += 50; // Exakte Übereinstimmung mit der aktuell verbundenen LAN-Karte!
                        }
                    }
                }
            }

            return new FirmwareEntry
            {
                Guid = guid,
                Description = desc,
                Score = score,
                IsIpv4Pxe = isIpv4Pxe,
                IsIpv6Pxe = isIpv6Pxe,
            };
        }

        public static bool SetBootNextAndReboot(string firmwareGuid, out string error)
        {
            error = null;
            string bcdedit = ResolveSystemTool("bcdedit.exe");
            string stdout, stderr;
            int rc = RunProcess(bcdedit, "/set \"{fwbootmgr}\" bootsequence \"" + firmwareGuid + "\"", out stdout, out stderr);
            if (rc != 0)
            {
                error = Lang.T("bcdedit konnte BootNext nicht setzen (Exit ", "bcdedit could not set BootNext (exit ") + rc + "):\n" + (stdout + "\n" + stderr).Trim();
                return false;
            }

            string shutdown = ResolveSystemTool("shutdown.exe");
            string sOut, sErr;
            int sRc = RunProcess(shutdown, "/r /t 2 /f /c \"" + Lang.T("C'RMM WindowsStager: Einmaliger UEFI-PXE-Boot (BootNext) aktiviert.", "C'RMM WindowsStager: one-time UEFI PXE boot (BootNext) activated.") + "\"", out sOut, out sErr);
            if (sRc != 0)
            {
                error = Lang.T("BootNext wurde gesetzt, aber Neustart (shutdown.exe) meldete Exit ", "BootNext was set, but the restart (shutdown.exe) returned exit code ") + sRc + ":\n" + (sOut + "\n" + sErr).Trim();
                return false;
            }
            return true;
        }

        public static bool RebootToUefiSetup(out string error)
        {
            error = null;
            string shutdown = ResolveSystemTool("shutdown.exe");
            string sOut, sErr;
            int rc = RunProcess(shutdown, "/r /fw /t 1 /f", out sOut, out sErr);
            if (rc != 0)
            {
                error = Lang.T("Direktstart ins UEFI-Menü fehlgeschlagen (Exit ", "Starting directly into the UEFI menu failed (exit ") + rc + "):\n" + (sOut + "\n" + sErr).Trim();
                return false;
            }
            return true;
        }

        public static NicSummary GetPrimaryEthernetNic()
        {
            try
            {
                var nics = NetworkInterface.GetAllNetworkInterfaces()
                    .Where(n =>
                        n.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                        n.NetworkInterfaceType != NetworkInterfaceType.Tunnel &&
                        !n.Description.ToUpperInvariant().Contains("VIRTUAL") &&
                        !n.Description.ToUpperInvariant().Contains("HYPER-V") &&
                        !n.Description.ToUpperInvariant().Contains("WIREGUARD") &&
                        !n.Description.ToUpperInvariant().Contains("VMWARE") &&
                        !n.Description.ToUpperInvariant().Contains("TAP-WINDOWS") &&
                        n.GetPhysicalAddress().GetAddressBytes().Length == 6)
                    .OrderByDescending(n => n.OperationalStatus == OperationalStatus.Up ? 1 : 0)
                    .ThenByDescending(n => n.NetworkInterfaceType == NetworkInterfaceType.Ethernet ? 1 : 0)
                    .ToList();

                var best = nics.FirstOrDefault();
                if (best == null)
                {
                    best = NetworkInterface.GetAllNetworkInterfaces()
                        .FirstOrDefault(n => n.GetPhysicalAddress().GetAddressBytes().Length == 6);
                }
                if (best == null) return null;

                byte[] macBytes = best.GetPhysicalAddress().GetAddressBytes();
                string macFmt = string.Join(":", macBytes.Select(b => b.ToString("X2")));
                string macCompact = string.Join("", macBytes.Select(b => b.ToString("X2")));

                string ipv4 = "--";
                var ipProps = best.GetIPProperties();
                var uni = ipProps.UnicastAddresses
                    .FirstOrDefault(u => u.Address.AddressFamily == AddressFamily.InterNetwork);
                if (uni != null) ipv4 = uni.Address.ToString();

                return new NicSummary
                {
                    Name = best.Description,
                    MacFormatted = macFmt,
                    MacCompact = macCompact,
                    Ipv4 = ipv4,
                };
            }
            catch
            {
                return null;
            }
        }

        public static string ReadExistingRmmHostSecret()
        {
            try
            {
                using (var hklm64 = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (var sub = hklm64.OpenSubKey(@"SOFTWARE\CRMM", false))
                {
                    if (sub != null)
                    {
                        string val = Convert.ToString(sub.GetValue("Secret", "")).Trim();
                        if (!string.IsNullOrEmpty(val)) return val;
                    }
                }
            }
            catch { }
            return "";
        }
    }

    internal sealed class MainForm : Form
    {
        private readonly ComboBox _cboBootEntries;
        private readonly Label _lblStatusBadge;
        private readonly Label _lblExplain;
        private readonly Button _btnPxeReboot;
        private readonly Button _btnBiosFallback;
        private readonly NicSummary _nic;
        private readonly string _rmmSecret;
        private List<FirmwareEntry> _entries = new List<FirmwareEntry>();

        // Dark Palette
        private static readonly Color BgBase = Color.FromArgb(11, 17, 32);
        private static readonly Color BgSurface = Color.FromArgb(21, 31, 50);
        private static readonly Color BgInput = Color.FromArgb(15, 23, 42);
        private static readonly Color BorderCol = Color.FromArgb(51, 65, 85);
        private static readonly Color TextMain = Color.FromArgb(248, 250, 252);
        private static readonly Color TextMuted = Color.FromArgb(148, 163, 184);
        private static readonly Color Accent = Color.FromArgb(1, 160, 226);
        private static readonly Color SuccessBg = Color.FromArgb(22, 101, 52);
        private static readonly Color SuccessText = Color.FromArgb(134, 239, 172);
        private static readonly Color WarnBg = Color.FromArgb(124, 45, 18);
        private static readonly Color WarnText = Color.FromArgb(254, 215, 170);

        public MainForm()
        {
            _nic = FirmwareHelper.GetPrimaryEthernetNic();
            _rmmSecret = FirmwareHelper.ReadExistingRmmHostSecret();

            Text = Lang.T("C'RMM WindowsStager – 1-Klick PXE-Boot (BootNext)", "C'RMM WindowsStager – 1-click PXE boot (BootNext)");
            ClientSize = new Size(640, 445);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = BgBase;
            ForeColor = TextMain;
            Font = new Font("Segoe UI", 9.5f, FontStyle.Regular);

            try
            {
                Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            }
            catch { }

            // --- Header Panel ---
            var header = new Panel
            {
                Location = new Point(16, 14),
                Size = new Size(608, 66),
                BackColor = BgSurface,
            };
            header.Paint += PaintBorder;

            var lblTitle = new Label
            {
                Text = Lang.T("🛡️ C'RMM WindowsStager – PXE-Netzwerkboot", "🛡️ C'RMM WindowsStager – PXE network boot"),
                Font = new Font("Segoe UI", 12.5f, FontStyle.Bold),
                ForeColor = Accent,
                Location = new Point(14, 10),
                AutoSize = true,
            };
            var lblSub = new Label
            {
                Text = Lang.T("Setzt UEFI BootNext einmalig auf PXE IPv4 (BIOS-Bootreihenfolge bleibt dauerhaft unverändert).", "Sets UEFI BootNext to PXE IPv4 once (the BIOS boot order stays unchanged)."),
                Font = new Font("Segoe UI", 8.5f, FontStyle.Regular),
                ForeColor = TextMuted,
                Location = new Point(15, 38),
                AutoSize = true,
            };
            header.Controls.Add(lblTitle);
            header.Controls.Add(lblSub);
            Controls.Add(header);

            // --- Device Info Card ---
            var infoCard = new Panel
            {
                Location = new Point(16, 92),
                Size = new Size(608, 128),
                BackColor = BgSurface,
            };
            infoCard.Paint += PaintBorder;

            string hostName = Environment.MachineName;
            string macText = _nic != null ? (_nic.MacFormatted + "  (" + _nic.Ipv4 + ")") : Lang.T("Keine aktive LAN-Karte erkannt", "No active LAN card detected");
            string nicDesc = _nic != null ? _nic.Name : "--";
            bool hasSecret = !string.IsNullOrEmpty(_rmmSecret);

            infoCard.Controls.Add(MakeLabel(Lang.T("GERÄTE-IDENTITÄT (FÜR DIE FREIGABE IM WINDOWSSTAGER)", "DEVICE IDENTITY (FOR THE APPROVAL IN WINDOWSSTAGER)"), 14, 10, 8f, FontStyle.Bold, Accent));
            infoCard.Controls.Add(MakeLabel(Lang.T("Aktueller Hostname:", "Current host name:"), 14, 34, 9f, FontStyle.Regular, TextMuted));
            infoCard.Controls.Add(MakeLabel(hostName, 155, 33, 9.5f, FontStyle.Bold, TextMain));

            infoCard.Controls.Add(MakeLabel(Lang.T("Aktive LAN-MAC / IP:", "Active LAN MAC / IP:"), 14, 58, 9f, FontStyle.Regular, TextMuted));
            infoCard.Controls.Add(MakeLabel(macText, 155, 57, 9.5f, FontStyle.Bold, TextMain, true));

            infoCard.Controls.Add(MakeLabel(Lang.T("Netzwerkadapter:", "Network adapter:"), 14, 81, 8.5f, FontStyle.Regular, TextMuted));
            var lblNic = MakeLabel(nicDesc, 155, 81, 8.5f, FontStyle.Regular, TextMuted);
            lblNic.AutoSize = false;
            lblNic.Size = new Size(310, 18);
            lblNic.AutoEllipsis = true;
            infoCard.Controls.Add(lblNic);

            string rmmStatus = hasSecret
                ? Lang.T("✓ Im RMM registriert (X-Host-Secret vorhanden)", "✓ Registered in the RMM (X-Host-Secret present)")
                : Lang.T("Kein lokales CRMM-Secret gefunden (Neugerät / Fremdsystem)", "No local CRMM secret found (new device / foreign system)");
            infoCard.Controls.Add(MakeLabel(Lang.T("CRMM-Status:", "CRMM state:"), 14, 102, 8.5f, FontStyle.Regular, TextMuted));
            infoCard.Controls.Add(MakeLabel(rmmStatus, 155, 102, 8.5f, FontStyle.Bold, hasSecret ? SuccessText : TextMuted));

            var btnCopyMac = MakeFlatButton(Lang.T("📋 MAC kopieren", "📋 Copy MAC"), 472, 28, 122, 28, BgInput, TextMain);
            btnCopyMac.Click += (s, e) =>
            {
                string copyVal = _nic != null ? _nic.MacFormatted : hostName;
                Clipboard.SetText(copyVal);
                MessageBox.Show(Lang.T("MAC-Adresse in Zwischenablage kopiert:\n", "MAC address copied to the clipboard:\n") + copyVal, Lang.T("Kopiert", "Copied"), MessageBoxButtons.OK, MessageBoxIcon.Information);
            };
            infoCard.Controls.Add(btnCopyMac);

            if (hasSecret)
            {
                var btnCopySecret = MakeFlatButton(Lang.T("🔑 RMM-Secret", "🔑 RMM secret"), 472, 62, 122, 28, BgInput, WarnText);
                btnCopySecret.Click += (s, e) =>
                {
                    Clipboard.SetText(_rmmSecret);
                    MessageBox.Show(
                        Lang.T("Bestehendes X-Host-Secret für '", "Existing X-Host-Secret for '") + hostName + Lang.T("' in die Zwischenablage kopiert!\n\n", "' copied to the clipboard!\n\n") +
                        Lang.T("Tipp: Beim Re-Staging unter gleichem Hostnamen im WindowsStager ins Feld 'Vorhandenes X-Host-Secret beibehalten' einfügen (verhindert 401-Konflikt).", "Tip: when re-staging with the same host name, paste it into the field 'keep the existing X-Host-Secret' in WindowsStager (avoids the 401 conflict)."),
                        Lang.T("X-Host-Secret kopiert", "X-Host-Secret copied"),
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Information);
                };
                infoCard.Controls.Add(btnCopySecret);
            }

            Controls.Add(infoCard);

            // --- Firmware Boot Target Card ---
            var bootCard = new Panel
            {
                Location = new Point(16, 232),
                Size = new Size(608, 132),
                BackColor = BgSurface,
            };
            bootCard.Paint += PaintBorder;

            bootCard.Controls.Add(MakeLabel(Lang.T("UEFI FIRMWARE BOOT-ZIEL (EINMALIGER BOOTNEXT-EINTRAG)", "UEFI FIRMWARE BOOT TARGET (ONE-TIME BOOTNEXT ENTRY)"), 14, 11, 8f, FontStyle.Bold, Accent));

            _lblStatusBadge = new Label
            {
                Location = new Point(390, 9),
                Size = new Size(204, 22),
                TextAlign = ContentAlignment.MiddleCenter,
                Font = new Font("Segoe UI", 8f, FontStyle.Bold),
            };
            bootCard.Controls.Add(_lblStatusBadge);

            _cboBootEntries = new ComboBox
            {
                Location = new Point(14, 38),
                Size = new Size(580, 28),
                DropDownStyle = ComboBoxStyle.DropDownList,
                BackColor = BgInput,
                ForeColor = TextMain,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Consolas", 9f, FontStyle.Regular),
            };
            bootCard.Controls.Add(_cboBootEntries);

            _lblExplain = new Label
            {
                Location = new Point(14, 72),
                Size = new Size(580, 50),
                Font = new Font("Segoe UI", 8.5f, FontStyle.Regular),
                ForeColor = TextMuted,
            };
            bootCard.Controls.Add(_lblExplain);

            Controls.Add(bootCard);

            // --- Bottom Action Buttons ---
            _btnBiosFallback = MakeFlatButton(Lang.T("⚙️ Ins UEFI / BIOS-Menü starten", "⚙️ Start into UEFI / BIOS menu"), 16, 380, 225, 46, BgSurface, WarnText);
            _btnBiosFallback.Click += OnBiosFallbackClick;
            Controls.Add(_btnBiosFallback);

            var btnRefresh = MakeFlatButton(Lang.T("🔄 Neu prüfen", "🔄 Check again"), 250, 380, 108, 46, BgSurface, TextMain);
            btnRefresh.Click += (s, e) => RefreshFirmwareList();
            Controls.Add(btnRefresh);

            _btnPxeReboot = MakeFlatButton(Lang.T("⚡ Jetzt per PXE neu starten", "⚡ Restart over PXE now"), 368, 380, 256, 46, Color.FromArgb(22, 163, 74), Color.White);
            _btnPxeReboot.Font = new Font("Segoe UI", 10f, FontStyle.Bold);
            _btnPxeReboot.Click += OnPxeRebootClick;
            Controls.Add(_btnPxeReboot);

            RefreshFirmwareList();
        }

        private void RefreshFirmwareList()
        {
            _cboBootEntries.Items.Clear();
            string diag, err;
            string macCompact = _nic != null ? _nic.MacCompact : "";
            _entries = FirmwareHelper.DiscoverFirmwareEntries(macCompact, out diag, out err);

            if (!string.IsNullOrEmpty(err))
            {
                _lblStatusBadge.Text = Lang.T("⚠️ Kein UEFI / Fehler", "⚠️ No UEFI / error");
                _lblStatusBadge.BackColor = WarnBg;
                _lblStatusBadge.ForeColor = WarnText;
                _lblExplain.Text = err;
                _lblExplain.ForeColor = WarnText;
                _btnPxeReboot.Enabled = false;
                return;
            }

            foreach (var e in _entries)
            {
                _cboBootEntries.Items.Add(e);
            }

            var bestIpv4 = _entries.FirstOrDefault(x => x.IsIpv4Pxe);
            if (bestIpv4 != null)
            {
                _cboBootEntries.SelectedItem = bestIpv4;
                _lblStatusBadge.Text = Lang.T("✓ UEFI PXE IPv4 bereit", "✓ UEFI PXE IPv4 ready");
                _lblStatusBadge.BackColor = SuccessBg;
                _lblStatusBadge.ForeColor = SuccessText;
                _lblExplain.Text = Lang.T("Bereit! Mit Klick auf [⚡ Jetzt per PXE neu starten] bootet das Gerät ohne F12 direkt ins WindowsStager-WinPE und erscheint im WindowsStager als '⏳ In WinPE bereit'.", "Ready! Click [⚡ Restart over PXE now] and the device boots directly into the WindowsStager WinPE without F12. It appears in WindowsStager as '⏳ Ready in WinPE'.");
                _lblExplain.ForeColor = TextMuted;
                _btnPxeReboot.Enabled = true;
            }
            else if (_entries.Count > 0)
            {
                _cboBootEntries.SelectedIndex = 0;
                _lblStatusBadge.Text = Lang.T("⚠️ Kein IPv4-PXE im NVRAM", "⚠️ No IPv4 PXE in the NVRAM");
                _lblStatusBadge.BackColor = WarnBg;
                _lblStatusBadge.ForeColor = WarnText;
                _lblExplain.Text = Lang.T("Es wurde kein eindeutiger PXE-IPv4-Eintrag im UEFI-NVRAM gefunden (evtl. PXE Network Stack im BIOS deaktiviert oder USB-LAN-Dongle erst unter Windows angesteckt). Nutze links [⚙️ Ins UEFI / BIOS-Menü starten] oder wähle manuell einen Eintrag.", "No clear PXE IPv4 entry was found in the UEFI NVRAM (the PXE network stack may be off in the BIOS, or the USB LAN adapter was only plugged in under Windows). Use [⚙️ Start into UEFI / BIOS menu] on the left or choose an entry yourself.");
                _lblExplain.ForeColor = WarnText;
                _btnPxeReboot.Enabled = true;
            }
            else
            {
                _lblStatusBadge.Text = Lang.T("⚠️ Keine Boot-Einträge", "⚠️ No boot entries");
                _lblStatusBadge.BackColor = WarnBg;
                _lblStatusBadge.ForeColor = WarnText;
                _lblExplain.Text = Lang.T("Keine UEFI-Boot-Einträge im NVRAM gefunden. Klicke auf [⚙️ Ins UEFI / BIOS-Menü starten], um UEFI Network Stack / PXE im BIOS zu aktivieren.", "No UEFI boot entries found in the NVRAM. Click [⚙️ Start into UEFI / BIOS menu] to enable the UEFI network stack / PXE in the BIOS.");
                _lblExplain.ForeColor = WarnText;
                _btnPxeReboot.Enabled = false;
            }
        }

        private void OnPxeRebootClick(object sender, EventArgs e)
        {
            var selected = _cboBootEntries.SelectedItem as FirmwareEntry;
            if (selected == null) return;

            string warnExtra = selected.IsIpv4Pxe
                ? ""
                : Lang.T("\n\n⚠️ HINWEIS: Der gewählte Eintrag wurde nicht eindeutig als IPv4-PXE erkannt!\n", "\n\n⚠️ NOTE: the selected entry was not clearly recognised as IPv4 PXE!\n");

            var confirm = MessageBox.Show(
                Lang.T("Gerät jetzt sofort neu starten und einmalig per UEFI-PXE booten?\n\n", "Restart the device now and boot over UEFI PXE once?\n\n") +
                Lang.T("• Aktueller Hostname:  ", "• Current host name:   ") + Environment.MachineName + "\n" +
                Lang.T("• LAN-MAC-Adresse:     ", "• LAN MAC address:     ") + (_nic != null ? _nic.MacFormatted : "--") + "\n" +
                Lang.T("• Gewähltes Boot-Ziel: ", "• Selected boot target: ") + selected.Description + "\n" +
                "• UEFI-GUID:           " + selected.Guid +
                warnExtra + "\n\n" +
                Lang.T("Alle offenen Programme werden geschlossen. Die Festplatte wird erst gelöscht, wenn du das Gerät danach aktiv im WindowsStager freigibst.", "All open programs are closed. The disk is only erased after you approve the device in WindowsStager."),
                Lang.T("PXE-Boot bestätigen", "Confirm PXE boot"),
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);

            if (confirm != DialogResult.Yes) return;

            string err;
            if (!FirmwareHelper.SetBootNextAndReboot(selected.Guid, out err))
            {
                MessageBox.Show(err, Lang.T("PXE-Boot Fehler", "PXE boot error"), MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            Close();
        }

        private void OnBiosFallbackClick(object sender, EventArgs e)
        {
            var confirm = MessageBox.Show(
                Lang.T("Gerät jetzt sofort direkt ins UEFI / BIOS-Menü neu starten?\n\n", "Restart the device directly into the UEFI / BIOS menu now?\n\n") +
                Lang.T("(Praktisch, um 'UEFI Network Stack / PXE' zu aktivieren oder einen USB-C-Netzwerkadapter im Boot-Menü auszuwählen – ganz ohne F2/F12-Tastendruck.)", "(Useful to enable 'UEFI Network Stack / PXE' or to choose a USB-C network adapter in the boot menu – without pressing F2/F12.)"),
                Lang.T("Neustart ins UEFI / BIOS", "Restart into UEFI / BIOS"),
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);

            if (confirm != DialogResult.Yes) return;

            string err;
            if (!FirmwareHelper.RebootToUefiSetup(out err))
            {
                MessageBox.Show(err, Lang.T("UEFI-Neustart Fehler", "UEFI restart error"), MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            Close();
        }

        private static void PaintBorder(object sender, PaintEventArgs e)
        {
            var p = (Panel)sender;
            using (var pen = new Pen(BorderCol, 1))
            {
                e.Graphics.DrawRectangle(pen, 0, 0, p.Width - 1, p.Height - 1);
            }
        }

        private static Label MakeLabel(string text, int x, int y, float pt, FontStyle style, Color color, bool mono = false)
        {
            return new Label
            {
                Text = text,
                Location = new Point(x, y),
                AutoSize = true,
                ForeColor = color,
                Font = new Font(mono ? "Consolas" : "Segoe UI", pt, style),
            };
        }

        private static Button MakeFlatButton(string text, int x, int y, int w, int h, Color bg, Color fg)
        {
            var b = new Button
            {
                Text = text,
                Location = new Point(x, y),
                Size = new Size(w, h),
                BackColor = bg,
                ForeColor = fg,
                FlatStyle = FlatStyle.Flat,
                Cursor = Cursors.Hand,
                Font = new Font("Segoe UI", 8.8f, FontStyle.Bold),
            };
            b.FlatAppearance.BorderColor = BorderCol;
            b.FlatAppearance.BorderSize = 1;
            return b;
        }
    }

    internal static class Program
    {
        [DllImport("kernel32.dll")]
        private static extern bool AttachConsole(int dwProcessId);
        private const int ATTACH_PARENT_PROCESS = -1;

        [STAThread]
        private static int Main(string[] args)
        {
            bool dryRun = args.Any(a => a.Equals("--dry-run", StringComparison.OrdinalIgnoreCase) || a.Equals("/dryrun", StringComparison.OrdinalIgnoreCase));
            bool silentNow = args.Any(a => a.Equals("--now", StringComparison.OrdinalIgnoreCase) || a.Equals("/silent", StringComparison.OrdinalIgnoreCase));

            if (dryRun || silentNow)
            {
                if (!Console.IsOutputRedirected)
                {
                    AttachConsole(ATTACH_PARENT_PROCESS);
                }
                var nic = FirmwareHelper.GetPrimaryEthernetNic();
                string diag, err;
                var entries = FirmwareHelper.DiscoverFirmwareEntries(nic != null ? nic.MacCompact : "", out diag, out err);

                Console.WriteLine("=== CrmmPxeBoot CLI ===");
                Console.WriteLine("Hostname : " + Environment.MachineName);
                Console.WriteLine("LAN-MAC  : " + (nic != null ? nic.MacFormatted + " (" + nic.Ipv4 + " - " + nic.Name + ")" : Lang.T("keine", "none")));
                Console.WriteLine("RMM-Key  : " + (!string.IsNullOrEmpty(FirmwareHelper.ReadExistingRmmHostSecret()) ? Lang.T("vorhanden", "present") : Lang.T("nicht vorhanden", "not present")));

                if (!string.IsNullOrEmpty(err))
                {
                    Console.Error.WriteLine(Lang.T("FEHLER   : ", "ERROR    : ") + err);
                    return 2;
                }

                Console.WriteLine(Lang.T("Gefundene UEFI-Eintraege (", "UEFI entries found (") + entries.Count + "):");
                foreach (var e in entries)
                {
                    Console.WriteLine("  [" + e.Score + "] " + e.ToString());
                }

                var best = entries.FirstOrDefault(x => x.IsIpv4Pxe);
                if (dryRun)
                {
                    Console.WriteLine(Lang.T("Dry-Run Wahl: ", "Dry run choice: ") + (best != null ? best.ToString() : Lang.T("KEIN IPv4-PXE GEFUNDEN", "NO IPv4 PXE FOUND")));
                    return 0;
                }

                if (best == null)
                {
                    Console.Error.WriteLine(Lang.T("ABBRUCH: Kein eindeutiger UEFI-PXE-IPv4-Eintrag gefunden.", "ABORTED: no clear UEFI PXE IPv4 entry found."));
                    return 3;
                }

                string bootErr;
                if (!FirmwareHelper.SetBootNextAndReboot(best.Guid, out bootErr))
                {
                    Console.Error.WriteLine(Lang.T("FEHLER: ", "ERROR: ") + bootErr);
                    return 4;
                }
                Console.WriteLine(Lang.T("ERFOLG: BootNext auf ", "SUCCESS: BootNext set to ") + best.Guid + Lang.T(" gesetzt – Neustart laeuft...", " – restarting..."));
                return 0;
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
            return 0;
        }
    }
}
