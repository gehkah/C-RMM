using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Management;
using System.Net;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Timers;
using System.Xml;
using Microsoft.Win32;

namespace Crmm.Agent {
    public class DeploymentJob {
        public string id { get; set; }
        public string host { get; set; }
        public string packageId { get; set; }
        public string version { get; set; }
        public string action { get; set; }
        public string status { get; set; }
    }

    public class CrmmAgent : ServiceBase {
        private System.Timers.Timer _timer;
        private int _isTimerRunning = 0;
        private bool _isProcessing = false;
        private readonly object _lockObj = new object();
        private readonly object _chocoExecLock = new object();
        private readonly object _configLock = new object();
        private readonly object _executedJobsLock = new object();
        private readonly object _supportLock = new object();
        private DateTime _lastSupportUtc = DateTime.MinValue;
        private readonly HashSet<string> _executedJobIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly List<string> _executedJobOrder = new List<string>();
        private readonly SemaphoreSlim _pipeSemaphore = new SemaphoreSlim(4, 4);
        private static readonly object _logLock = new object();
        private static string _fallbackRustDeskPwd = "";
        private static bool _registryAclApplied = false;
        private static bool _dataDirAclApplied = false;
        private CancellationTokenSource _pipeCts;

        private const string DefaultServerEndpoint = "__RMM_BASE_URL__";
        private const string DefaultSourceRepo = "__RMM_BASE_URL__/chocolatey/v3/index.json";
        private const string DefaultRepoId = "Crmm";
        private const string DefaultPipeName = "CrmmKioskPipe";
        private const string RdConfirmFileName = "rdrunonce.txt";

        private const string ChocoConfigPath = @"C:\ProgramData\chocolatey\config\chocolatey.config";
        private const string RegistryKeyPath = @"SOFTWARE\CRMM";
        private const string DataDir = @"C:\ProgramData\CRMM";
        private const int ProcessTimeoutMs = 45 * 60 * 1000; // 45 Minuten Timeout fuer Installer/Updates
        private const int DefaultRustDeskRotateDays = 7;

        private string ServerEndpoint {
            get { return GetRegistryConfigString("ServerEndpoint", DefaultServerEndpoint).TrimEnd('/'); }
        }

        private string SourceRepo {
            get { return GetRegistryConfigString("SourceRepo", DefaultSourceRepo).TrimEnd('/'); }
        }

        private string RepoId {
            get { return GetRegistryConfigString("RepoId", DefaultRepoId); }
        }

        private string PipeName {
            get { return GetRegistryConfigString("PipeName", DefaultPipeName); }
        }

        private static readonly Regex SafePackageListRegex = new Regex(@"^[a-zA-Z0-9\.\-_]+(\s+[a-zA-Z0-9\.\-_]+)*$", RegexOptions.Compiled);
        private static readonly Regex SafeSingleIdRegex = new Regex(@"^[a-zA-Z0-9]+([a-zA-Z0-9\.\-_]*[a-zA-Z0-9]+)?$", RegexOptions.Compiled);
        private static readonly Regex SafeVersionRegex = new Regex(@"^[a-zA-Z0-9]+([a-zA-Z0-9\.\-_]*[a-zA-Z0-9]+)?$", RegexOptions.Compiled);

        private static readonly HashSet<string> ProtectedKioskPackages = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "all",
            "crmm-agent",
            "chocolatey",
            "chocolatey-core.extension",
            "rustdesk",
            "rustdesk-managed"
        };

        public CrmmAgent() {
            this.ServiceName = "CrmmAgent";
            this.CanStop = true;
            this.CanPauseAndContinue = false;
            this.AutoLog = true;

            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | (SecurityProtocolType)3072;
            // Strikte Standard-TLS-Zertifikatspruefung ueber den Windows Trust Store (kompatibel mit Let's Encrypt Auto-Renew)
            ServicePointManager.ServerCertificateValidationCallback = delegate(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors sslPolicyErrors) {
                return sslPolicyErrors == SslPolicyErrors.None;
            };
        }

        private static string GetRegistryConfigString(string valueName, string defaultValue) {
            try {
                using (var key = Registry.LocalMachine.OpenSubKey(RegistryKeyPath, false)) {
                    if (key != null) {
                        var val = key.GetValue(valueName) as string;
                        if (!string.IsNullOrWhiteSpace(val)) {
                            return val.Trim();
                        }
                    }
                }
            } catch {}
            return defaultValue;
        }

        private static void LogError(string context, Exception ex) {
            lock (_logLock) {
                try {
                    if (!EnsureSecureDataDirectory()) return;
                    string logPath = Path.Combine(DataDir, "service_error.log");
                    try {
                        var fi = new FileInfo(logPath);
                        if (fi.Exists && fi.Length > 2 * 1024 * 1024) {
                            string archivePath = Path.Combine(DataDir, "service_error.old.log");
                            if (File.Exists(archivePath)) File.Delete(archivePath);
                            File.Move(logPath, archivePath);
                        }
                    } catch {}
                    string line = string.Format("{0:yyyy-MM-dd HH:mm:ss} [{1}] {2}{3}", DateTime.Now, context, ex != null ? ex.ToString() : "Unknown error", Environment.NewLine);
                    File.AppendAllText(logPath, line, Encoding.UTF8);
                } catch {}
            }
        }

        private static bool EnsureSecureDataDirectory() {
            try {
                if (!Directory.Exists(DataDir)) {
                    Directory.CreateDirectory(DataDir);
                    _dataDirAclApplied = false;
                }
                var dirInfo = new DirectoryInfo(DataDir);
                if ((dirInfo.Attributes & FileAttributes.ReparsePoint) != 0) {
                    return false;
                }
                if (_dataDirAclApplied) {
                    return true;
                }
                var ds = dirInfo.GetAccessControl();
                var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                try {
                    ds.SetOwner(systemSid);
                } catch {}
                ds.SetAccessRuleProtection(true, false);
                foreach (AuthorizationRule rule in ds.GetAccessRules(true, true, typeof(SecurityIdentifier))) {
                    var fsRule = rule as FileSystemAccessRule;
                    if (fsRule != null) {
                        ds.RemoveAccessRuleSpecific(fsRule);
                    }
                }
                ds.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                ds.AddAccessRule(new FileSystemAccessRule(adminSid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                dirInfo.SetAccessControl(ds);
                _dataDirAclApplied = true;
                return true;
            } catch {
                return false;
            }
        }

        private static string EscapeJsonString(string input) {
            if (string.IsNullOrEmpty(input)) return "";
            var sb = new StringBuilder(input.Length + 8);
            foreach (char c in input) {
                switch (c) {
                    case '\\': sb.Append("\\\\"); break;
                    case '\"': sb.Append("\\\""); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < ' ') {
                            sb.AppendFormat("\\u{0:x4}", (int)c);
                        } else {
                            sb.Append(c);
                        }
                        break;
                }
            }
            return sb.ToString();
        }

        private static bool IsSafePackageList(string packages) {
            if (string.IsNullOrWhiteSpace(packages)) return false;
            string trimmed = packages.Trim();
            if (trimmed.Contains("--") || trimmed.Contains("/") || trimmed.Contains("\\") || trimmed.Contains(";")) return false;
            if (!SafePackageListRegex.IsMatch(trimmed)) return false;

            string[] tokens = trimmed.Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length == 0) return false;
            foreach (string token in tokens) {
                if (token.StartsWith("-") || token.StartsWith(".")) return false;
                if (!SafeSingleIdRegex.IsMatch(token)) return false;
            }
            return true;
        }

        private static bool IsSafeKioskPackageList(string packages, string action, out string rejectReason) {
            rejectReason = "";
            if (string.IsNullOrWhiteSpace(packages)) {
                rejectReason = "Keine Paketnamen angegeben.";
                return false;
            }
            string trimmed = packages.Trim();
            if (trimmed.Contains("/") || trimmed.Contains("\\") || trimmed.Contains(";")) {
                rejectReason = "Unzulaessige Sonderzeichen in Paketliste.";
                return false;
            }

            string[] tokens = trimmed.Split(new char[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length == 0) {
                rejectReason = "Leere Paketliste.";
                return false;
            }

            bool isUninstall = string.Equals(action, "uninstall", StringComparison.OrdinalIgnoreCase);

            foreach (string token in tokens) {
                if (token.StartsWith("-") || token.StartsWith("/")) {
                    rejectReason = "Parameter/Flags sind ueber die Kiosk-Pipe nicht erlaubt (" + token + ").";
                    return false;
                }
                if (token.Equals("all", StringComparison.OrdinalIgnoreCase)) {
                    rejectReason = "Massen-Operation 'all' ist ueber den lokalen Kiosk gesperrt.";
                    return false;
                }
                if (isUninstall && IsProtectedKioskUninstallToken(token)) {
                    rejectReason = "Sicherheits- oder Systempaket '" + token + "' darf nicht lokal deinstalliert werden.";
                    return false;
                }
                if (!SafeSingleIdRegex.IsMatch(token)) {
                    rejectReason = "Ungueltiger Paketname: " + token;
                    return false;
                }
            }
            return true;
        }

        private static readonly string[] ProtectedSecurityFragments = new string[] {
            "rustdesk", "zabbix", "defender", "sentinel", "crowdstrike", "falcon",
            "sophos", "eset", "bitdefender", "kaspersky", "malwarebytes", "carbonblack",
            "trellix", "mcafee", "symantec", "wazuh", "sysmon", "veeam", "acronis",
            "wireguard", "tailscale", "openvpn", "forticlient", "duo", "huntress"
        };

        private static bool IsProtectedKioskUninstallToken(string token) {
            if (string.IsNullOrWhiteSpace(token)) return true;
            if (ProtectedKioskPackages.Contains(token)) return true;
            string lower = token.Trim().ToLowerInvariant();
            foreach (string frag in ProtectedSecurityFragments) {
                if (lower.IndexOf(frag, StringComparison.Ordinal) >= 0) {
                    return true;
                }
            }
            return false;
        }

        private static string ComputeSha256Hex(string input) {
            using (var sha = SHA256.Create()) {
                byte[] bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(input ?? ""));
                var sb = new StringBuilder(bytes.Length * 2);
                foreach (byte b in bytes) sb.AppendFormat("{0:x2}", b);
                return sb.ToString();
            }
        }

        private static bool ConstantTimeEqualsAscii(string a, string b) {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) {
                diff |= ((int)char.ToLowerInvariant(a[i])) ^ ((int)char.ToLowerInvariant(b[i]));
            }
            return diff == 0;
        }

        private static bool VerifyKioskAuthHash(string candidateHex, out bool isCustomPasswordConfigured) {
            isCustomPasswordConfigured = false;
            if (string.IsNullOrWhiteSpace(candidateHex) || candidateHex.Trim().Length != 64) return false;
            string candNorm = candidateHex.Trim().ToLowerInvariant();

            string syncedSpec = GetRegistryConfigString("KioskAuthVerifier", "").Trim();
            if (!string.IsNullOrEmpty(syncedSpec)) {
                int colonIdx = syncedSpec.IndexOf(':');
                if (colonIdx >= 16 && (syncedSpec.Length - colonIdx - 1) == 64) {
                    string saltHex = syncedSpec.Substring(0, colonIdx).Trim().ToLowerInvariant();
                    string verHex = syncedSpec.Substring(colonIdx + 1).Trim().ToLowerInvariant();
                    isCustomPasswordConfigured = true;
                    string actualVer = ComputeSha256Hex(saltHex + ":" + candNorm);
                    return ConstantTimeEqualsAscii(actualVer, verHex);
                }
            }

            string customHash = GetRegistryConfigString("KioskPasswordSha256", "").Trim();
            if (customHash.Length == 64) {
                isCustomPasswordConfigured = true;
                return ConstantTimeEqualsAscii(candNorm, customHash);
            }

            // No built-in default password: the kiosk stays locked until one is set in the dashboard.
            return false;
        }

        private void SyncKioskAuthVerifierFromServerResponse(string respJson) {
            if (string.IsNullOrEmpty(respJson)) return;
            try {
                string kioskAuth = (GetJsonValue(respJson, "kioskAuth") ?? "").Trim();
                if (string.IsNullOrEmpty(kioskAuth)) return;

                if (string.Equals(kioskAuth, "DEFAULT", StringComparison.OrdinalIgnoreCase)) {
                    string existing = GetRegistryConfigString("KioskAuthVerifier", "");
                    if (!string.IsNullOrEmpty(existing)) {
                        using (var key = OpenOrCreateLockedRegistryKey()) {
                            if (key != null) {
                                try { key.DeleteValue("KioskAuthVerifier", false); } catch {}
                            }
                        }
                    }
                    return;
                }

                if (Regex.IsMatch(kioskAuth, @"^[0-9a-fA-F]{16,64}:[0-9a-fA-F]{64}$")) {
                    string normalized = kioskAuth.ToLowerInvariant();
                    string current = GetRegistryConfigString("KioskAuthVerifier", "").Trim().ToLowerInvariant();
                    if (!string.Equals(current, normalized, StringComparison.Ordinal)) {
                        using (var key = OpenOrCreateLockedRegistryKey()) {
                            if (key != null) {
                                key.SetValue("KioskAuthVerifier", normalized, RegistryValueKind.String);
                            }
                        }
                    }
                }
            } catch (Exception ex) {
                LogError("SyncKioskAuthVerifierFromServerResponse", ex);
            }
        }

        // Update hold set in the dashboard. The kiosk and weekly-upgrade.ps1 use the last known state while the server is out of reach.
        private static bool IsUpdateHeld() {
            return GetRegistryConfigString("UpdateHold", "").Trim() == "1";
        }

        private void SyncUpdateHoldFromServerResponse(string respJson) {
            if (string.IsNullOrEmpty(respJson)) return;
            try {
                string hold = GetJsonValue(respJson, "updateHold");
                if ((hold != "0" && hold != "1") || (hold == "1") == IsUpdateHeld()) return;
                using (var key = OpenOrCreateLockedRegistryKey()) {
                    if (key != null) key.SetValue("UpdateHold", hold, RegistryValueKind.String);
                }
            } catch (Exception ex) {
                LogError("SyncUpdateHoldFromServerResponse", ex);
            }
        }

        private static void DeleteFilesSkipReparsePoints(string dirPath, int maxDepth) {
            if (maxDepth < 0 || string.IsNullOrWhiteSpace(dirPath)) return;
            try {
                if (!Directory.Exists(dirPath)) return;
                var di = new DirectoryInfo(dirPath);
                if ((di.Attributes & FileAttributes.ReparsePoint) != 0) return;

                foreach (var fi in di.GetFiles()) {
                    try {
                        if ((fi.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        fi.Attributes = FileAttributes.Normal;
                        fi.Delete();
                    } catch {}
                }
                foreach (var sub in di.GetDirectories()) {
                    try {
                        if ((sub.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        DeleteFilesSkipReparsePoints(sub.FullName, maxDepth - 1);
                    } catch {}
                }
            } catch {}
        }

        private static bool IsSafeSingleId(string id) {
            if (string.IsNullOrWhiteSpace(id)) return false;
            string trimmed = id.Trim();
            if (trimmed.StartsWith("-") || trimmed.StartsWith(".")) return false;
            return SafeSingleIdRegex.IsMatch(trimmed);
        }

        private static bool IsSafeVersion(string version) {
            if (string.IsNullOrWhiteSpace(version)) return true;
            string trimmed = version.Trim();
            if (trimmed.StartsWith("-") || trimmed.StartsWith(".")) return false;
            return SafeVersionRegex.IsMatch(trimmed);
        }

        private static void KillProcessTree(int pid) {
            try {
                var psi = new ProcessStartInfo {
                    FileName = Path.Combine(Environment.SystemDirectory, "taskkill.exe"),
                    Arguments = "/F /T /PID " + pid,
                    CreateNoWindow = true,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (var p = Process.Start(psi)) {
                    if (p != null) p.WaitForExit(5000);
                }
            } catch {}
        }

        /// <summary>Text for the users of the device in the language Windows was installed in (the service itself has none).</summary>
        private static string SystemText(string de, string en) {
            return System.Globalization.CultureInfo.InstalledUICulture.TwoLetterISOLanguageName == "de" ? de : en;
        }

        private static bool RunProcessWithTimeout(ProcessStartInfo psi, int timeoutMs, List<string> outputLines, StreamWriter pipeWriter, bool includeStdErr, out int exitCode) {
            exitCode = -1;
            var ioLock = new object();

            psi.RedirectStandardInput = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;

            using (var p = new Process()) {
                p.StartInfo = psi;
                using (var outDone = new ManualResetEvent(false))
                using (var errDone = new ManualResetEvent(false)) {
                    p.OutputDataReceived += delegate(object s, DataReceivedEventArgs e) {
                        if (e.Data == null) {
                            try { outDone.Set(); } catch {}
                        } else if (!string.IsNullOrWhiteSpace(e.Data)) {
                            lock (ioLock) {
                                if (outputLines != null) outputLines.Add(e.Data);
                                if (pipeWriter != null) {
                                    try { pipeWriter.WriteLine(e.Data); } catch {}
                                }
                            }
                        }
                    };
                    p.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e) {
                        if (e.Data == null) {
                            try { errDone.Set(); } catch {}
                        } else if (includeStdErr && !string.IsNullOrWhiteSpace(e.Data)) {
                            string trimmedErr = e.Data.Trim();
                            if (trimmedErr.StartsWith("#< CLIXML", StringComparison.OrdinalIgnoreCase) ||
                                trimmedErr.StartsWith("<Objs ", StringComparison.OrdinalIgnoreCase) ||
                                trimmedErr.StartsWith("</Objs>", StringComparison.OrdinalIgnoreCase) ||
                                trimmedErr.IndexOf("S=\"progress\"", StringComparison.OrdinalIgnoreCase) >= 0) {
                                return;
                            }
                            string errMsg = "[STDERR] " + trimmedErr;
                            lock (ioLock) {
                                if (outputLines != null) outputLines.Add(errMsg);
                                if (pipeWriter != null) {
                                    try { pipeWriter.WriteLine(errMsg); } catch {}
                                }
                            }
                        }
                    };

                    if (!p.Start()) {
                        return false;
                    }
                    try { p.StandardInput.Close(); } catch {}
                    p.BeginOutputReadLine();
                    p.BeginErrorReadLine();

                    if (!p.WaitForExit(timeoutMs)) {
                        try { KillProcessTree(p.Id); } catch {}
                        try { if (!p.HasExited) p.Kill(); } catch {}
                        return false;
                    }

                    outDone.WaitOne(3000);
                    errDone.WaitOne(3000);
                    exitCode = p.ExitCode;
                    return true;
                }
            }
        }

        private RegistryKey OpenOrCreateLockedRegistryKey() {
            try {
                var key = Registry.LocalMachine.OpenSubKey(RegistryKeyPath, true);
                bool newlyCreated = false;
                if (key == null) {
                    key = Registry.LocalMachine.CreateSubKey(RegistryKeyPath);
                    newlyCreated = true;
                }
                if (key != null && (newlyCreated || !_registryAclApplied)) {
                    try {
                        var rs = key.GetAccessControl();
                        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                        var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                        try {
                            rs.SetOwner(systemSid);
                        } catch {}
                        rs.SetAccessRuleProtection(true, false);
                        foreach (AuthorizationRule rule in rs.GetAccessRules(true, true, typeof(SecurityIdentifier))) {
                            var regRule = rule as RegistryAccessRule;
                            if (regRule != null) {
                                rs.RemoveAccessRuleSpecific(regRule);
                            }
                        }
                        rs.AddAccessRule(new RegistryAccessRule(systemSid, RegistryRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                        rs.AddAccessRule(new RegistryAccessRule(adminSid, RegistryRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                        key.SetAccessControl(rs);
                        _registryAclApplied = true;
                    } catch (Exception ex) {
                        LogError("OpenOrCreateLockedRegistryKey.ACL", ex);
                    }
                }
                return key;
            } catch (Exception ex) {
                LogError("OpenOrCreateLockedRegistryKey", ex);
                return null;
            }
        }

        private string GetOrCreateClientSecret() {
            try {
                using (var key = OpenOrCreateLockedRegistryKey()) {
                    if (key != null) {
                        var val = key.GetValue("Secret") as string;
                        if (!string.IsNullOrEmpty(val)) return val;

                        string newSecret = Guid.NewGuid().ToString("N");
                        key.SetValue("Secret", newSecret, RegistryValueKind.String);
                        return newSecret;
                    }
                }
            } catch (Exception ex) {
                LogError("GetOrCreateClientSecret", ex);
            }
            return "";
        }

        private static int NextCryptoInt(RNGCryptoServiceProvider rng, int maxExclusive) {
            if (maxExclusive <= 1) return 0;
            byte[] buf = new byte[4];
            uint limit = uint.MaxValue - (uint.MaxValue % (uint)maxExclusive);
            while (true) {
                rng.GetBytes(buf);
                uint val = BitConverter.ToUInt32(buf, 0);
                if (val < limit) {
                    return (int)(val % (uint)maxExclusive);
                }
            }
        }

        private static bool HasUnsafePasswordChars(string pwd) {
            if (string.IsNullOrEmpty(pwd)) return true;
            if (pwd.StartsWith("-", StringComparison.Ordinal)) return true;
            for (int i = 0; i < pwd.Length; i++) {
                char c = pwd[i];
                bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
                if (!ok) return true;
            }
            return false;
        }

        // Erzeugt 100% URL-, CLI-, Shell- und App-kompatible Zufallspasswoerter ohne problematische Metazeichen (& # % ! * " ' $)
        private static string GenerateRandomPassword(int length) {
            if (length < 12) length = 16;
            const string upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
            const string lower = "abcdefghijkmnopqrstuvwxyz";
            const string digits = "23456789";
            const string letters = upper + lower;
            const string allSafe = upper + lower + digits;

            char[] result = new char[length];
            using (var rng = new RNGCryptoServiceProvider()) {
                result[0] = letters[NextCryptoInt(rng, letters.Length)];
                result[1] = upper[NextCryptoInt(rng, upper.Length)];
                result[2] = lower[NextCryptoInt(rng, lower.Length)];
                result[3] = digits[NextCryptoInt(rng, digits.Length)];
                result[4] = '_';
                result[5] = digits[NextCryptoInt(rng, digits.Length)];

                for (int i = 6; i < length; i++) {
                    result[i] = allSafe[NextCryptoInt(rng, allSafe.Length)];
                }

                for (int i = length - 1; i > 1; i--) {
                    int swapIdx = 1 + NextCryptoInt(rng, i);
                    char tmp = result[i];
                    result[i] = result[swapIdx];
                    result[swapIdx] = tmp;
                }
            }
            return new string(result);
        }

        private static bool IsRustDeskSessionActive() {
            try {
                using (var searcher = new ManagementObjectSearcher("SELECT CommandLine FROM Win32_Process WHERE Name = 'RustDesk.exe'"))
                using (var results = searcher.Get()) {
                    foreach (ManagementBaseObject obj in results) {
                        using (obj) {
                            string cmd = Convert.ToString(obj["CommandLine"] ?? "");
                            if (cmd.IndexOf("--cm", StringComparison.OrdinalIgnoreCase) >= 0) {
                                return true;
                            }
                        }
                    }
                }
            } catch {}
            return false;
        }

        private void LoadExecutedJobs() {
            lock (_executedJobsLock) {
                try {
                    EnsureSecureDataDirectory();
                    string path = Path.Combine(DataDir, "executed_jobs.txt");
                    if (!File.Exists(path)) return;
                    foreach (string line in File.ReadAllLines(path, Encoding.UTF8)) {
                        string id = line.Trim();
                        if (!string.IsNullOrEmpty(id) && _executedJobIds.Add(id)) {
                            _executedJobOrder.Add(id);
                        }
                    }
                } catch (Exception ex) {
                    LogError("LoadExecutedJobs", ex);
                }
            }
        }

        private bool IsJobAlreadyExecuted(string jobId) {
            if (string.IsNullOrWhiteSpace(jobId)) return false;
            lock (_executedJobsLock) {
                return _executedJobIds.Contains(jobId.Trim());
            }
        }

        private void MarkJobExecuted(string jobId) {
            if (string.IsNullOrWhiteSpace(jobId)) return;
            string cleanId = jobId.Trim();
            lock (_executedJobsLock) {
                if (_executedJobIds.Add(cleanId)) {
                    _executedJobOrder.Add(cleanId);
                }
                while (_executedJobOrder.Count > 200) {
                    string oldest = _executedJobOrder[0];
                    _executedJobOrder.RemoveAt(0);
                    _executedJobIds.Remove(oldest);
                }
                try {
                    EnsureSecureDataDirectory();
                    string path = Path.Combine(DataDir, "executed_jobs.txt");
                    File.WriteAllLines(path, _executedJobOrder.ToArray(), Encoding.UTF8);
                } catch (Exception ex) {
                    LogError("MarkJobExecuted", ex);
                }
            }
        }

        private static string _cachedMetricsJson = "";
        private static string _cachedBaseMetricsPrefix = "";
        private static DateTime _lastMetricsCheck = DateTime.MinValue;
        private static readonly object _metricsLock = new object();
        private static readonly object _pendingUpdatesLock = new object();
        private const string PostRebootWuVerifyMarkerFile = "post_reboot_wu_verify.flag";
        private const string PostRebootHvAutostartMarkerFile = "hv_maint_autostart.flag";

        [DllImport("kernel32.dll")]
        private static extern ulong GetTickCount64();

        private static long GetCurrentBootTimeUtcSeconds() {
            try {
                long nowSec = (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
                long upSec = (long)(GetTickCount64() / 1000UL);
                return nowSec - upSec;
            } catch {
                return 0L;
            }
        }

        private static bool IsWindowsRebootPending() {
            // WICHTIG: Niemals File.Exists(@"C:\Windows\WinSxS\pending.xml") als alleinigen Indikator verwenden!
            // TiWorker.exe laesst abgearbeitete pending.xml-Dateien nach einem Neustart oft noch stunden-/tagelang bis zur
            // naechsten StartComponentCleanup-Wartung auf Disk liegen, obwohl CBS\RebootPending & WU\RebootRequired bereits geloescht sind.
            try {
                using (var hklm64 = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64)) {
                    using (var cbsKey = hklm64.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending")) {
                        if (cbsKey != null) return true;
                    }
                    using (var wuKey = hklm64.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")) {
                        if (wuKey != null) return true;
                    }
                    using (var updKey = hklm64.OpenSubKey(@"SOFTWARE\Microsoft\Updates")) {
                        if (updKey != null) {
                            object volVal = updKey.GetValue("UpdateExeVolatile");
                            if (volVal != null) {
                                int volInt = 0;
                                if (int.TryParse(volVal.ToString(), out volInt) && volInt != 0) return true;
                            }
                        }
                    }
                }
            } catch {}
            return false;
        }

        private string RefreshAndReadPendingUpdatesJson() {
            lock (_pendingUpdatesLock) {
                string rebootReq = IsWindowsRebootPending() ? "Ja" : "Nein";
                try {
                    EnsureSecureDataDirectory();
                    string filePath = Path.Combine(DataDir, "pending_updates.json");
                    string existingJson = File.Exists(filePath) ? File.ReadAllText(filePath, Encoding.UTF8).Trim() : "";
                    string updatedJson;

                    if (string.IsNullOrWhiteSpace(existingJson)) {
                        updatedJson = "{\"rebootRequired\":\"" + rebootReq + "\",\"pendingUpdates\":[]}";
                    } else if (existingJson.Contains("rebootRequired")) {
                        updatedJson = Regex.Replace(existingJson, @"""rebootRequired""\s*:\s*""[^""]*""", "\"rebootRequired\":\"" + rebootReq + "\"");
                    } else if (existingJson.StartsWith("[")) {
                        updatedJson = "{\"rebootRequired\":\"" + rebootReq + "\",\"pendingUpdates\":" + existingJson + "}";
                    } else {
                        updatedJson = "{\"rebootRequired\":\"" + rebootReq + "\",\"pendingUpdates\":[]}";
                    }

                    if (!string.Equals(existingJson, updatedJson, StringComparison.Ordinal)) {
                        string tmpPath = filePath + ".tmp";
                        File.WriteAllText(tmpPath, updatedJson, new UTF8Encoding(false));
                        if (File.Exists(filePath)) {
                            try {
                                File.Replace(tmpPath, filePath, null);
                            } catch {
                                File.Copy(tmpPath, filePath, true);
                                try { File.Delete(tmpPath); } catch {}
                            }
                        } else {
                            File.Move(tmpPath, filePath);
                        }
                    }
                    return updatedJson;
                } catch (Exception ex) {
                    LogError("RefreshAndReadPendingUpdatesJson", ex);
                    return "{\"rebootRequired\":\"" + rebootReq + "\",\"pendingUpdates\":[]}";
                }
            }
        }

        private void MarkPostRebootWindowsUpdateVerifyNeeded() {
            try {
                EnsureSecureDataDirectory();
                string markerPath = Path.Combine(DataDir, PostRebootWuVerifyMarkerFile);
                long bootSec = GetCurrentBootTimeUtcSeconds();
                File.WriteAllText(markerPath, bootSec.ToString(), new UTF8Encoding(false));
            } catch (Exception ex) {
                LogError("MarkPostRebootWindowsUpdateVerifyNeeded", ex);
            }
        }

        private static void SyncLocalServiceConfigToSystemProfile() {
            const string localServiceConfigDir = @"C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config";
            const string systemProfileConfigDir = @"C:\Windows\System32\config\systemprofile\AppData\Roaming\RustDesk\config";
            const string sysWow64ConfigDir = @"C:\Windows\SysWOW64\config\systemprofile\AppData\Roaming\RustDesk\config";

            try {
                // SICHERHEIT: Ausschliesslich aus dem geschuetzten LocalService-Profil lesen (niemals aus C:\Users\*)
                string sourceToml = Path.Combine(localServiceConfigDir, "RustDesk.toml");
                if (!File.Exists(sourceToml)) return;

                string srcContent = File.ReadAllText(sourceToml, Encoding.UTF8);
                var mSrcId = Regex.Match(srcContent, @"(?m)^id\s*=\s*['""](\d+)['""]");
                string srcId = mSrcId.Success ? mSrcId.Groups[1].Value : "";
                var mSrcEnc = Regex.Match(srcContent, @"(?m)^enc_id\s*=\s*['""]([^'""]+)['""]");
                string srcEncId = mSrcEnc.Success ? mSrcEnc.Groups[1].Value : "";
                string sourceDir = Path.GetDirectoryName(sourceToml);

                foreach (string targetDir in new string[] { systemProfileConfigDir, sysWow64ConfigDir }) {
                    try {
                        string parentConfigDir = Path.GetDirectoryName(Path.GetDirectoryName(targetDir));
                        if (!Directory.Exists(parentConfigDir)) continue;
                        if (!Directory.Exists(targetDir)) {
                            Directory.CreateDirectory(targetDir);
                        }
                        string targetToml = Path.Combine(targetDir, "RustDesk.toml");
                        bool needCopy = !File.Exists(targetToml);
                        if (!needCopy) {
                            string dstContent = File.ReadAllText(targetToml, Encoding.UTF8);
                            if (!string.IsNullOrEmpty(srcId)) {
                                var mDstId = Regex.Match(dstContent, @"(?m)^id\s*=\s*['""](\d+)['""]");
                                string dstId = mDstId.Success ? mDstId.Groups[1].Value : "";
                                if (!string.Equals(srcId, dstId, StringComparison.Ordinal)) {
                                    needCopy = true;
                                }
                            }
                            if (!needCopy && !string.IsNullOrEmpty(srcEncId)) {
                                var mDstEnc = Regex.Match(dstContent, @"(?m)^enc_id\s*=\s*['""]([^'""]+)['""]");
                                string dstEncId = mDstEnc.Success ? mDstEnc.Groups[1].Value : "";
                                if (!string.Equals(srcEncId, dstEncId, StringComparison.Ordinal)) {
                                    needCopy = true;
                                }
                            }
                        }
                        if (needCopy) {
                            File.Copy(sourceToml, targetToml, true);
                        }

                        string sourceToml2 = Path.Combine(sourceDir, "RustDesk2.toml");
                        string targetToml2 = Path.Combine(targetDir, "RustDesk2.toml");
                        if (File.Exists(sourceToml2) && !File.Exists(targetToml2)) {
                            File.Copy(sourceToml2, targetToml2, true);
                        }
                    } catch {}
                }
            } catch (Exception ex) {
                LogError("SyncLocalServiceConfigToSystemProfile", ex);
            }
        }

        private static string ReadServiceTomlRustDeskId() {
            try {
                foreach (var path in GetAllRustDeskTomlPaths()) {
                    if (File.Exists(path)) {
                        string content = File.ReadAllText(path, Encoding.UTF8);
                        var matchId = Regex.Match(content, @"(?m)^id\s*=\s*['""](\d{6,15})['""]");
                        if (matchId.Success) {
                            return matchId.Groups[1].Value.Trim();
                        }
                    }
                }
            } catch {}
            return "";
        }

        private static string GetLocalRustDeskId() {
            try {
                SyncLocalServiceConfigToSystemProfile();

                if (File.Exists(@"C:\Program Files\RustDesk\RustDesk.exe")) {
                    var psiRd = new ProcessStartInfo {
                        FileName = @"C:\Program Files\RustDesk\RustDesk.exe",
                        Arguments = "--get-id",
                        WorkingDirectory = @"C:\Program Files\RustDesk\"
                    };
                    var rdLines = new List<string>();
                    int rdExit;
                    if (RunProcessWithTimeout(psiRd, 12000, rdLines, null, false, out rdExit) && rdLines.Count > 0) {
                        foreach (string line in rdLines) {
                            string candidate = line.Trim();
                            if (Regex.IsMatch(candidate, @"^\d{6,15}$")) {
                                return candidate;
                            }
                        }
                    }
                }

                // WICHTIG: Niemals aus C:\Tools\BgInfo\config.bgi oder altem Registry-Cache lesen!
                // Wenn RustDesk nach einer Neuinstallation noch keine ID in RustDesk.toml geschrieben hat,
                // muss "" geliefert werden, damit der naechste Heartbeat die echte neue ID sauber synchronisiert.
                string tomlId = ReadServiceTomlRustDeskId();
                if (!string.IsNullOrEmpty(tomlId)) {
                    return tomlId;
                }
            } catch (Exception ex) {
                LogError("GetLocalRustDeskId", ex);
            }
            return "";
        }

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSEnumerateSessions(
            IntPtr hServer,
            int Reserved,
            int Version,
            out IntPtr ppSessionInfo,
            out int pCount);

        [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool WTSQuerySessionInformation(
            IntPtr hServer,
            int sessionId,
            int wtsInfoClass,
            out IntPtr ppBuffer,
            out int pBytesReturned);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr pMemory);

        [DllImport("kernel32.dll")]
        private static extern uint WTSGetActiveConsoleSessionId();

        [StructLayout(LayoutKind.Sequential)]
        private struct WTS_SESSION_INFO {
            public int SessionID;
            public IntPtr pWinStationName;
            public int State;
        }

        private string QueryWtsSessionUser(int sessionId) {
            if (sessionId <= 0) return "";
            IntPtr buffer = IntPtr.Zero;
            int bytesReturned = 0;
            try {
                // WTSUserName = 5
                if (WTSQuerySessionInformation(IntPtr.Zero, sessionId, 5, out buffer, out bytesReturned) && buffer != IntPtr.Zero && bytesReturned > 2) {
                    string user = Marshal.PtrToStringUni(buffer);
                    if (!string.IsNullOrWhiteSpace(user)) {
                        user = user.Trim();
                        int slashIdx = user.LastIndexOf('\\');
                        if (slashIdx >= 0 && slashIdx < user.Length - 1) {
                            user = user.Substring(slashIdx + 1).Trim();
                        }
                        if (!string.IsNullOrEmpty(user) &&
                            !user.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase) &&
                            !user.Equals("LOCAL SERVICE", StringComparison.OrdinalIgnoreCase) &&
                            !user.Equals("NETWORK SERVICE", StringComparison.OrdinalIgnoreCase) &&
                            !user.StartsWith("DWM-", StringComparison.OrdinalIgnoreCase) &&
                            !user.StartsWith("UMFD-", StringComparison.OrdinalIgnoreCase) &&
                            !user.EndsWith("$", StringComparison.OrdinalIgnoreCase)) {
                            return user;
                        }
                    }
                }
            } catch {
            } finally {
                if (buffer != IntPtr.Zero) WTSFreeMemory(buffer);
            }
            return "";
        }

        private string GetLoggedInUsersString() {
            var users = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            try {
                IntPtr ppSessionInfo = IntPtr.Zero;
                int count = 0;
                if (WTSEnumerateSessions(IntPtr.Zero, 0, 1, out ppSessionInfo, out count) && ppSessionInfo != IntPtr.Zero) {
                    try {
                        int dataSize = Marshal.SizeOf(typeof(WTS_SESSION_INFO));
                        long current = ppSessionInfo.ToInt64();
                        for (int i = 0; i < count; i++) {
                            var si = (WTS_SESSION_INFO)Marshal.PtrToStructure(new IntPtr(current), typeof(WTS_SESSION_INFO));
                            current += dataSize;
                            // WTSActive = 0, WTSConnected = 1
                            if (si.State == 0 || si.State == 1) {
                                string u = QueryWtsSessionUser(si.SessionID);
                                if (!string.IsNullOrEmpty(u) && seen.Add(u)) {
                                    users.Add(u);
                                }
                            }
                        }
                    } finally {
                        WTSFreeMemory(ppSessionInfo);
                    }
                }
            } catch { }

            // Fallback für gesperrte Konsolen-Sitzungen (Lockscreen), falls WTSState dort nicht Active ist
            if (users.Count == 0) {
                try {
                    uint consoleSessionId = WTSGetActiveConsoleSessionId();
                    if (consoleSessionId != 0xFFFFFFFF && consoleSessionId > 0) {
                        string u = QueryWtsSessionUser((int)consoleSessionId);
                        if (!string.IsNullOrEmpty(u) && seen.Add(u)) {
                            users.Add(u);
                        }
                    }
                } catch { }
            }

            if (users.Count == 0) {
                try {
                    Process[] explorers = Process.GetProcessesByName("explorer");
                    foreach (Process p in explorers) {
                        try {
                            string u = QueryWtsSessionUser(p.SessionId);
                            if (!string.IsNullOrEmpty(u) && seen.Add(u)) {
                                users.Add(u);
                            }
                        } catch {
                        } finally {
                            p.Dispose();
                        }
                    }
                } catch { }
            }

            return users.Count > 0 ? string.Join(", ", users) : "";
        }

        private static readonly object _hwSpecsLock = new object();
        private static bool _hwSpecsLoaded = false;
        private static string _cachedHwJsonFragment = "";

        private static bool IsGenericOemPlaceholder(string val) {
            if (string.IsNullOrWhiteSpace(val)) return true;
            string s = val.Trim();
            if (s.Length < 2 || s == "-" || s == "0") return true;
            string u = s.ToUpperInvariant();
            return u == "NONE" ||
                   u == "N/A" ||
                   u == "UNKNOWN" ||
                   u == "INVALID" ||
                   u == "DEFAULT STRING" ||
                   u == "TO BE FILLED BY O.E.M." ||
                   u == "SYSTEM SERIAL NUMBER" ||
                   u == "SYSTEM PRODUCT NAME" ||
                   u == "SYSTEM MANUFACTURER" ||
                   u == "NOT SPECIFIED" ||
                   u == "CHASSIS SERIAL NUMBER" ||
                   u == "BASE BOARD SERIAL NUMBER" ||
                   u == "123456789" ||
                   u == "0123456789" ||
                   u == "00000000";
        }

        private static string NormalizeHardwareVendor(string rawMfg, string cspVendor, string bbMfg, string rawModel, bool isVirtual, string hypervisor) {
            if (isVirtual && !string.IsNullOrEmpty(hypervisor)) return hypervisor;
            string combined = ((rawMfg ?? "") + " | " + (cspVendor ?? "")).Trim();
            string u = combined.ToUpperInvariant();
            string m = (rawModel ?? "").ToUpperInvariant();
            string b = (bbMfg ?? "").ToUpperInvariant();

            if (u.Contains("LENOVO")) return "Lenovo";
            if (u.Contains("HEWLETT PACKARD ENTERPRISE") || u.Contains("HPE") || (u.Contains("HP") && m.Contains("PROLIANT"))) return "HPE";
            if (u.Contains("HEWLETT-PACKARD") || u.Contains("HP INC") || Regex.IsMatch(u, @"\bHP\b")) return "HP";
            if (u.Contains("DELL")) return "Dell";
            if (u.Contains("WORTMANN") || u.Contains("TERRA") || m.Contains("TERRA")) return "Wortmann TERRA";
            if (u.Contains("SUPERMICRO") || b.Contains("SUPERMICRO")) return "Supermicro";
            if ((u.Contains("INTEL") || u.Contains("ASUS") || b.Contains("INTEL") || b.Contains("ASUS")) && m.Contains("NUC")) return "Intel / ASUS NUC";
            if (u.Contains("MICROSOFT")) return "Microsoft";
            if (u.Contains("ASUSTEK") || u.Contains("ASUS")) return "ASUS";
            if (u.Contains("INTEL")) return "Intel";
            if (u.Contains("ACER")) return "Acer";
            if (u.Contains("FUJITSU")) return "Fujitsu";
            if (u.Contains("APPLE")) return "Apple";

            if (!IsGenericOemPlaceholder(rawMfg)) return rawMfg.Trim();
            if (!IsGenericOemPlaceholder(bbMfg)) return bbMfg.Trim();
            return "Unbekannt";
        }

        private static string EstimateHardwareReleaseYear(string cpuName, string modelStr, string bbProduct, int biosYear) {
            string c = (cpuName ?? "").Trim();
            string m = ((modelStr ?? "") + " " + (bbProduct ?? "")).ToUpperInvariant();

            var mUltra = Regex.Match(c, @"Core\s*(?:\(TM\)\s*)?Ultra\s+\d\s+(\d)(\d{2})", RegexOptions.IgnoreCase);
            if (mUltra.Success) {
                int series = 0;
                int.TryParse(mUltra.Groups[1].Value, out series);
                if (series == 1) return "2024";
                if (series >= 2) return "2025";
            }

            var mCore = Regex.Match(c, @"i[3579]-(\d{4,5})", RegexOptions.IgnoreCase);
            if (mCore.Success) {
                string digits = mCore.Groups[1].Value;
                int gen = 0;
                if (digits.Length == 5) {
                    int.TryParse(digits.Substring(0, 2), out gen);
                } else if (digits.Length == 4) {
                    int.TryParse(digits.Substring(0, 1), out gen);
                }
                switch (gen) {
                    case 14: return "2024";
                    case 13: return "2023";
                    case 12: return "2022";
                    case 11: return "2021";
                    case 10: return "2020";
                    case 9:  return "2019";
                    case 8:  return "2018";
                    case 7:  return "2017";
                    case 6:  return "2016";
                    case 5:  return "2015";
                    case 4:  return "2014";
                }
            }

            var mXeonE = Regex.Match(c, @"Xeon.*?\bE-(\d)(\d{3})", RegexOptions.IgnoreCase);
            if (mXeonE.Success) {
                string fam = mXeonE.Groups[1].Value + mXeonE.Groups[2].Value.Substring(0, 1);
                if (fam == "24") return "2023";
                if (fam == "23") return "2021";
                if (fam == "22") return "2019";
                if (fam == "21") return "2018";
            }

            var mXeonScalable = Regex.Match(c, @"Xeon.*?(?:Bronze|Silver|Gold|Platinum)\s+\d(\d)\d{2}", RegexOptions.IgnoreCase);
            if (mXeonScalable.Success) {
                int sGen = 0;
                int.TryParse(mXeonScalable.Groups[1].Value, out sGen);
                switch (sGen) {
                    case 5: return "2024";
                    case 4: return "2023";
                    case 3: return "2021";
                    case 2: return "2019";
                    case 1: return "2017";
                }
            }

            var mRyzen = Regex.Match(c, @"Ryzen.*?\b(\d)\d{3}", RegexOptions.IgnoreCase);
            if (mRyzen.Success) {
                int rGen = 0;
                int.TryParse(mRyzen.Groups[1].Value, out rGen);
                switch (rGen) {
                    case 9: return "2024";
                    case 8: return "2024";
                    case 7: return "2023";
                    case 6: return "2022";
                    case 5: return "2021";
                    case 4: return "2020";
                    case 3: return "2019";
                    case 2: return "2018";
                }
            }

            if (m.Contains("GEN11")) return "2023";
            if (m.Contains("GEN10 PLUS")) return "2021";
            if (m.Contains("GEN10")) return "2018";
            if (m.Contains("GEN9")) return "2015";
            if (Regex.IsMatch(m, @"\bX13[A-Z0-9\-]")) return "2023";
            if (Regex.IsMatch(m, @"\bX12[A-Z0-9\-]")) return "2021";
            if (Regex.IsMatch(m, @"\bX11[A-Z0-9\-]")) return "2018";

            if (biosYear >= 2010 && biosYear <= DateTime.Now.Year + 1) {
                return biosYear.ToString();
            }
            return "";
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
        private class MemoryStatusExHw {
            public uint dwLength;
            public uint dwMemoryLoad;
            public ulong ullTotalPhys;
            public ulong ullAvailPhys;
            public ulong ullTotalPageFile;
            public ulong ullAvailPageFile;
            public ulong ullTotalVirtual;
            public ulong ullAvailVirtual;
            public ulong ullAvailExtendedVirtual;
            public MemoryStatusExHw() { this.dwLength = (uint)Marshal.SizeOf(typeof(MemoryStatusExHw)); }
        }

        private static double NormalizeInstalledRamGb(double rawGb) {
            if (rawGb <= 0) return 0;
            int[] standardTiers = new int[] { 2, 4, 6, 8, 12, 16, 20, 24, 32, 40, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024 };
            for (int i = 0; i < standardTiers.Length; i++) {
                int tier = standardTiers[i];
                double tolerance = tier <= 8 ? 0.9 : (tier <= 32 ? 1.6 : (tier * 0.05));
                if (rawGb >= (tier - tolerance) && rawGb <= (tier + 0.4)) {
                    return tier;
                }
            }
            return Math.Round(rawGb);
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GlobalMemoryStatusEx([In, Out] MemoryStatusExHw lpBuffer);

        private string GetStaticHardwareJsonFragment() {
            if (_hwSpecsLoaded && !string.IsNullOrEmpty(_cachedHwJsonFragment)) {
                return _cachedHwJsonFragment;
            }
            lock (_hwSpecsLock) {
                if (_hwSpecsLoaded && !string.IsNullOrEmpty(_cachedHwJsonFragment)) {
                    return _cachedHwJsonFragment;
                }

                string csMfg = "";
                string csModel = "";
                string csSku = "";
                double totalRamGb = 0;

                string cspVendor = "";
                string cspName = "";
                string cspVersion = "";
                string cspIdent = "";

                string biosMfg = "";
                string biosSerial = "";
                string biosVer = "";
                string biosDateStr = "";
                int biosYear = 0;

                string bbMfg = "";
                string bbProduct = "";
                string bbSerial = "";

                string encSerial = "";
                string formFactor = "";

                string cpuSummary = "-";
                string rawCpuName = "";
                string diskSummary = "-";

                try {
                    using (var s = new ManagementObjectSearcher("SELECT Manufacturer, Model, SystemSKUNumber, TotalPhysicalMemory FROM Win32_ComputerSystem"))
                    using (var res = s.Get()) {
                        foreach (ManagementBaseObject o in res) {
                            using (o) {
                                try { csMfg = Convert.ToString(o["Manufacturer"] ?? "").Trim(); } catch {}
                                try { csModel = Convert.ToString(o["Model"] ?? "").Trim(); } catch {}
                                try { csSku = Convert.ToString(o["SystemSKUNumber"] ?? "").Trim(); } catch {}
                                try {
                                    if (o["TotalPhysicalMemory"] != null) {
                                        ulong memBytes = Convert.ToUInt64(o["TotalPhysicalMemory"]);
                                        if (memBytes > 0) {
                                            totalRamGb = NormalizeInstalledRamGb(memBytes / (1024.0 * 1024.0 * 1024.0));
                                        }
                                    }
                                } catch {}
                                break;
                            }
                        }
                    }
                } catch {}

                try {
                    using (var s = new ManagementObjectSearcher("SELECT Vendor, Name, Version, IdentifyingNumber FROM Win32_ComputerSystemProduct"))
                    using (var res = s.Get()) {
                        foreach (ManagementBaseObject o in res) {
                            using (o) {
                                try { cspVendor = Convert.ToString(o["Vendor"] ?? "").Trim(); } catch {}
                                try { cspName = Convert.ToString(o["Name"] ?? "").Trim(); } catch {}
                                try { cspVersion = Convert.ToString(o["Version"] ?? "").Trim(); } catch {}
                                try { cspIdent = Convert.ToString(o["IdentifyingNumber"] ?? "").Trim(); } catch {}
                                break;
                            }
                        }
                    }
                } catch {}

                try {
                    using (var s = new ManagementObjectSearcher("SELECT Manufacturer, SerialNumber, SMBIOSBIOSVersion, ReleaseDate FROM Win32_BIOS"))
                    using (var res = s.Get()) {
                        foreach (ManagementBaseObject o in res) {
                            using (o) {
                                try { biosMfg = Convert.ToString(o["Manufacturer"] ?? "").Trim(); } catch {}
                                try { biosSerial = Convert.ToString(o["SerialNumber"] ?? "").Trim(); } catch {}
                                try { biosVer = Convert.ToString(o["SMBIOSBIOSVersion"] ?? "").Trim(); } catch {}
                                try {
                                    string rawDt = Convert.ToString(o["ReleaseDate"] ?? "").Trim();
                                    if (rawDt.Length >= 8) {
                                        DateTime dt = ManagementDateTimeConverter.ToDateTime(rawDt);
                                        if (dt.Year >= 2005 && dt.Year <= DateTime.Now.Year + 1) {
                                            biosDateStr = dt.ToString("yyyy-MM-dd");
                                            biosYear = dt.Year;
                                        }
                                    }
                                } catch {}
                                break;
                            }
                        }
                    }
                } catch {}

                try {
                    using (var s = new ManagementObjectSearcher("SELECT Manufacturer, Product, SerialNumber FROM Win32_BaseBoard"))
                    using (var res = s.Get()) {
                        foreach (ManagementBaseObject o in res) {
                            using (o) {
                                try { bbMfg = Convert.ToString(o["Manufacturer"] ?? "").Trim(); } catch {}
                                try { bbProduct = Convert.ToString(o["Product"] ?? "").Trim(); } catch {}
                                try { bbSerial = Convert.ToString(o["SerialNumber"] ?? "").Trim(); } catch {}
                                break;
                            }
                        }
                    }
                } catch {}

                try {
                    using (var s = new ManagementObjectSearcher("SELECT SerialNumber, ChassisTypes FROM Win32_SystemEnclosure"))
                    using (var res = s.Get()) {
                        foreach (ManagementBaseObject o in res) {
                            using (o) {
                                try { encSerial = Convert.ToString(o["SerialNumber"] ?? "").Trim(); } catch {}
                                try {
                                    ushort[] cTypes = o["ChassisTypes"] as ushort[];
                                    if (cTypes != null && cTypes.Length > 0) {
                                        int ct = cTypes[0];
                                        if (ct == 8 || ct == 9 || ct == 10 || ct == 14 || ct == 31 || ct == 32) formFactor = "Notebook";
                                        else if (ct == 30) formFactor = "Tablet / Detachable";
                                        else if (ct == 13) formFactor = "All-in-One PC";
                                        else if (ct == 35 || ct == 36) formFactor = "Mini-PC";
                                        else if (ct == 17 || ct == 23 || ct == 28 || ct == 29) formFactor = "Server / Rack";
                                    }
                                } catch {}
                                break;
                            }
                        }
                    }
                } catch {}

                try {
                    using (var s = new ManagementObjectSearcher("SELECT Name, NumberOfCores, NumberOfLogicalProcessors FROM Win32_Processor"))
                    using (var res = s.Get()) {
                        int socketCount = 0;
                        int totalCores = 0;
                        int totalThreads = 0;
                        foreach (ManagementBaseObject o in res) {
                            using (o) {
                                socketCount++;
                                if (string.IsNullOrEmpty(rawCpuName)) {
                                    try { rawCpuName = Regex.Replace(Convert.ToString(o["Name"] ?? "").Trim(), @"\s+", " "); } catch {}
                                }
                                try { totalCores += Convert.ToInt32(o["NumberOfCores"] ?? 0); } catch {}
                                try { totalThreads += Convert.ToInt32(o["NumberOfLogicalProcessors"] ?? 0); } catch {}
                            }
                        }
                        if (!string.IsNullOrEmpty(rawCpuName)) {
                            string cleanCpu = rawCpuName.Replace("(R)", "").Replace("(TM)", "").Replace("CPU ", "").Trim();
                            cleanCpu = Regex.Replace(cleanCpu, @"\s+", " ");
                            string prefix = socketCount > 1 ? (socketCount + "x ") : "";
                            string coresPart = totalCores > 0 ? string.Format(" ({0}C/{1}T)", totalCores, totalThreads > 0 ? totalThreads : totalCores) : "";
                            cpuSummary = prefix + cleanCpu + coresPart;
                        }
                    }
                } catch {}

                try {
                    using (var s = new ManagementObjectSearcher("SELECT Model, Size, MediaType FROM Win32_DiskDrive"))
                    using (var res = s.Get()) {
                        var diskParts = new List<string>();
                        foreach (ManagementBaseObject o in res) {
                            using (o) {
                                string media = Convert.ToString(o["MediaType"] ?? "");
                                if (media.IndexOf("Removable", StringComparison.OrdinalIgnoreCase) >= 0 || media.IndexOf("External", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                                string dModel = Regex.Replace(Convert.ToString(o["Model"] ?? "").Trim(), @"\s+", " ");
                                ulong dBytes = 0;
                                try { if (o["Size"] != null) dBytes = Convert.ToUInt64(o["Size"]); } catch {}
                                if (dBytes == 0 && string.IsNullOrEmpty(dModel)) continue;
                                string sizeLbl = dBytes > 0 ? (Math.Round(dBytes / (1000.0 * 1000.0 * 1000.0)) + " GB") : "";
                                string combinedDisk = (!string.IsNullOrEmpty(dModel) && !string.IsNullOrEmpty(sizeLbl)) ? (dModel + " (" + sizeLbl + ")") : (dModel + sizeLbl);
                                if (!string.IsNullOrEmpty(combinedDisk)) diskParts.Add(combinedDisk);
                            }
                        }
                        if (diskParts.Count > 0) {
                            diskSummary = string.Join(", ", diskParts.ToArray());
                        }
                    }
                } catch {}

                // Robuster Registry- & Win32-Fallback (falls WMI z.B. wegen defektem Repository oder Restriktionen leer bleibt)
                try {
                    using (var biosReg = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS")) {
                        if (biosReg != null) {
                            if (string.IsNullOrEmpty(csMfg)) csMfg = Convert.ToString(biosReg.GetValue("SystemManufacturer") ?? "").Trim();
                            if (string.IsNullOrEmpty(csModel)) csModel = Convert.ToString(biosReg.GetValue("SystemProductName") ?? "").Trim();
                            if (string.IsNullOrEmpty(cspVersion)) cspVersion = Convert.ToString(biosReg.GetValue("SystemVersion") ?? "").Trim();
                            if (string.IsNullOrEmpty(csSku)) csSku = Convert.ToString(biosReg.GetValue("SystemSKU") ?? "").Trim();
                            if (string.IsNullOrEmpty(bbMfg)) bbMfg = Convert.ToString(biosReg.GetValue("BaseBoardManufacturer") ?? "").Trim();
                            if (string.IsNullOrEmpty(bbProduct)) bbProduct = Convert.ToString(biosReg.GetValue("BaseBoardProduct") ?? "").Trim();
                            if (string.IsNullOrEmpty(biosMfg)) biosMfg = Convert.ToString(biosReg.GetValue("BIOSVendor") ?? "").Trim();
                            if (string.IsNullOrEmpty(biosVer)) biosVer = Convert.ToString(biosReg.GetValue("BIOSVersion") ?? "").Trim();
                            if (string.IsNullOrEmpty(biosDateStr)) {
                                string regBiosDt = Convert.ToString(biosReg.GetValue("BIOSReleaseDate") ?? "").Trim();
                                DateTime parsedRegDt;
                                if (!string.IsNullOrEmpty(regBiosDt) && DateTime.TryParse(regBiosDt, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out parsedRegDt)) {
                                    if (parsedRegDt.Year >= 2005 && parsedRegDt.Year <= DateTime.Now.Year + 1) {
                                        biosDateStr = parsedRegDt.ToString("yyyy-MM-dd");
                                        biosYear = parsedRegDt.Year;
                                    }
                                }
                            }
                        }
                    }
                } catch {}

                if (string.IsNullOrEmpty(rawCpuName)) {
                    try {
                        using (var cpuReg = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0")) {
                            if (cpuReg != null) {
                                rawCpuName = Regex.Replace(Convert.ToString(cpuReg.GetValue("ProcessorNameString") ?? "").Trim(), @"\s+", " ");
                                if (!string.IsNullOrEmpty(rawCpuName)) {
                                    string cleanCpu = rawCpuName.Replace("(R)", "").Replace("(TM)", "").Replace("CPU ", "").Trim();
                                    cleanCpu = Regex.Replace(cleanCpu, @"\s+", " ");
                                    int lProcs = Environment.ProcessorCount;
                                    cpuSummary = lProcs > 0 ? string.Format("{0} ({1}T)", cleanCpu, lProcs) : cleanCpu;
                                }
                            }
                        }
                    } catch {}
                }

                if (totalRamGb <= 0) {
                    try {
                        var memEx = new MemoryStatusExHw();
                        if (GlobalMemoryStatusEx(memEx) && memEx.ullTotalPhys > 0) {
                            totalRamGb = NormalizeInstalledRamGb(memEx.ullTotalPhys / (1024.0 * 1024.0 * 1024.0));
                        }
                    } catch {}
                }

                if (diskSummary == "-") {
                    try {
                        var dInfo = new DriveInfo("C");
                        if (dInfo.IsReady && dInfo.TotalSize > 0) {
                            diskSummary = "Systemlaufwerk C: (" + Math.Round(dInfo.TotalSize / (1000.0 * 1000.0 * 1000.0)) + " GB)";
                        }
                    } catch {}
                }

                // Virtuelle Maschine zuverlaessig erkennen (Microsoft Surface NICHT als VM einstufen!)
                bool isVirtual = false;
                string hypervisor = "";
                string vmProbe = (csMfg + " | " + csModel + " | " + biosMfg + " | " + biosVer + " | " + cspName).ToUpperInvariant();
                if (vmProbe.Contains("QEMU") || vmProbe.Contains("PROXMOX") || vmProbe.Contains("KVM") || vmProbe.Contains("BOCHS")) {
                    isVirtual = true;
                    hypervisor = "Proxmox / QEMU-KVM";
                } else if (vmProbe.Contains("VMWARE")) {
                    isVirtual = true;
                    hypervisor = "VMware";
                } else if (vmProbe.Contains("VIRTUALBOX") || vmProbe.Contains("INNOTEK")) {
                    isVirtual = true;
                    hypervisor = "VirtualBox";
                } else if (vmProbe.Contains("XEN") || vmProbe.Contains("HVM DOMU")) {
                    isVirtual = true;
                    hypervisor = "Xen";
                } else if (vmProbe.Contains("PARALLELS")) {
                    isVirtual = true;
                    hypervisor = "Parallels";
                } else if (csMfg.IndexOf("Microsoft", StringComparison.OrdinalIgnoreCase) >= 0 &&
                          (csModel.IndexOf("Virtual", StringComparison.OrdinalIgnoreCase) >= 0 ||
                           biosVer.IndexOf("VRTUAL", StringComparison.OrdinalIgnoreCase) >= 0 ||
                           biosVer.IndexOf("Hyper-V", StringComparison.OrdinalIgnoreCase) >= 0)) {
                    isVirtual = true;
                    hypervisor = "Microsoft Hyper-V";
                }

                if (isVirtual) {
                    formFactor = "Virtuelle Maschine";
                } else if (string.IsNullOrEmpty(formFactor)) {
                    string ffProbe = (csModel + " " + cspVersion + " " + bbProduct).ToUpperInvariant();
                    if (ffProbe.Contains("NOTEBOOK") || ffProbe.Contains("LAPTOP") || ffProbe.Contains("THINKPAD") || ffProbe.Contains("ELITEBOOK") || ffProbe.Contains("PROBOOK") || ffProbe.Contains("ZBOOK") || ffProbe.Contains("LATITUDE") || ffProbe.Contains("SURFACE LAPTOP") || ffProbe.Contains("LIFEBOOK")) {
                        formFactor = "Notebook";
                    } else if (ffProbe.Contains("SURFACE PRO") || ffProbe.Contains("SURFACE GO")) {
                        formFactor = "Tablet / Surface";
                    } else if (ffProbe.Contains("PROLIANT") || ffProbe.Contains("POWEREDGE") || ffProbe.Contains("THINKSYSTEM") || ffProbe.Contains("SUPER SERVER") || Regex.IsMatch(ffProbe, @"\bX1[0-3][A-Z0-9\-]")) {
                        formFactor = "Server / Rack";
                    } else if (ffProbe.Contains("NUC") || ffProbe.Contains("TINY") || ffProbe.Contains("MINI") || ffProbe.Contains("MICRO")) {
                        formFactor = "Mini-PC";
                    } else {
                        formFactor = "Desktop / PC";
                    }
                }

                string normVendor = NormalizeHardwareVendor(csMfg, cspVendor, bbMfg, csModel + " " + bbProduct, isVirtual, hypervisor);

                // Modell & SKU (MTM / Product Number) herstelleroptimiert zusammenstellen
                string displayModel = !IsGenericOemPlaceholder(csModel) ? csModel : "";
                string skuOut = !IsGenericOemPlaceholder(csSku) ? csSku : "";

                if (!isVirtual) {
                    if (normVendor == "Lenovo") {
                        // Bei Lenovo steht der Klartext-Name (z.B. ThinkPad T14 Gen 4) in Win32_ComputerSystemProduct.Version und die MTM (z.B. 21HD004FGE) in Model
                        if (string.IsNullOrEmpty(skuOut) && !string.IsNullOrEmpty(displayModel)) {
                            skuOut = displayModel;
                        }
                        if (!IsGenericOemPlaceholder(cspVersion) && !string.Equals(cspVersion, "ThinkPad", StringComparison.OrdinalIgnoreCase) && !string.Equals(cspVersion, "ThinkCentre", StringComparison.OrdinalIgnoreCase)) {
                            if (!string.IsNullOrEmpty(displayModel) && cspVersion.IndexOf(displayModel, StringComparison.OrdinalIgnoreCase) < 0) {
                                displayModel = cspVersion + " (" + displayModel + ")";
                            } else {
                                displayModel = cspVersion;
                            }
                        }
                    } else if (!IsGenericOemPlaceholder(bbProduct)) {
                        if (string.IsNullOrEmpty(displayModel) ||
                            displayModel.Equals("Super Server", StringComparison.OrdinalIgnoreCase) ||
                            displayModel.Equals("TERRA PC", StringComparison.OrdinalIgnoreCase)) {
                            displayModel = string.IsNullOrEmpty(displayModel) ? bbProduct : (displayModel + " (" + bbProduct + ")");
                        }
                    }
                } else if (string.IsNullOrEmpty(displayModel)) {
                    displayModel = hypervisor;
                }
                if (string.IsNullOrEmpty(displayModel)) displayModel = "-";

                // Seriennummer nur fuer physische Geraete aufloesen
                string cleanSerial = "";
                if (!isVirtual) {
                    string[] candidates = new string[] { biosSerial, cspIdent, encSerial, bbSerial };
                    for (int i = 0; i < candidates.Length; i++) {
                        string cand = (candidates[i] ?? "").Trim();
                        if (!IsGenericOemPlaceholder(cand) && !cand.StartsWith("VMware-", StringComparison.OrdinalIgnoreCase)) {
                            cleanSerial = cand;
                            break;
                        }
                    }
                }

                string releaseYear = isVirtual ? "" : EstimateHardwareReleaseYear(rawCpuName, displayModel, bbProduct, biosYear);
                string ramGbLabel = totalRamGb > 0 ? (totalRamGb + " GB") : "-";

                _cachedHwJsonFragment = string.Format(
                    ",\"hwVendor\":\"{0}\",\"hwModel\":\"{1}\",\"hwSku\":\"{2}\",\"hwSerial\":\"{3}\",\"hwCpu\":\"{4}\",\"hwRamGb\":\"{5}\",\"hwDisk\":\"{6}\",\"hwBiosDate\":\"{7}\",\"hwReleaseYear\":\"{8}\",\"hwFormFactor\":\"{9}\",\"hwVirtual\":{10}",
                    EscapeJsonString(normVendor),
                    EscapeJsonString(displayModel),
                    EscapeJsonString(skuOut),
                    EscapeJsonString(cleanSerial),
                    EscapeJsonString(cpuSummary),
                    EscapeJsonString(ramGbLabel),
                    EscapeJsonString(diskSummary),
                    EscapeJsonString(biosDateStr),
                    EscapeJsonString(releaseYear),
                    EscapeJsonString(formFactor),
                    isVirtual ? "true" : "false"
                );
                _hwSpecsLoaded = true;
                return _cachedHwJsonFragment;
            }
        }

        private string GetSystemMetricsJson() {
            string currentLoggedInUser = GetLoggedInUsersString();
            string cachedPrefix = null;
            lock (_metricsLock) {
                if ((DateTime.Now - _lastMetricsCheck).TotalMinutes < 5 && !string.IsNullOrEmpty(_cachedBaseMetricsPrefix)) {
                    string escapedUser = EscapeJsonString(currentLoggedInUser);
                    if (Regex.IsMatch(_cachedBaseMetricsPrefix, @"""user""\s*:\s*""[^""]*""")) {
                        _cachedBaseMetricsPrefix = Regex.Replace(_cachedBaseMetricsPrefix, @"""user""\s*:\s*""[^""]*""", "\"user\":\"" + escapedUser + "\"");
                    }
                    cachedPrefix = _cachedBaseMetricsPrefix;
                }
            }
            if (!string.IsNullOrEmpty(cachedPrefix)) {
                string liveHvFrag = "";
                try { liveHvFrag = GetHyperVCockpitJsonFragment(); } catch {}
                return cachedPrefix + liveHvFrag + "}";
            }

            string lastUpdate = "Keine Updates";
            string uptime = "-";
            string cpu = "0%";
            string ram = "0%";
            string disk = "0%";
            string osSignet = "Win 10/11";
            string firewallStatus = "Unbekannt";
            string defEngine = "-";
            string defSigs = "-";
            string defLastScan = "-";
            string defThreats = "Keine";
            string defRealtime = "Unbekannt";
            string defDevDrive = "Nicht unterstuetzt";
            string defCloud = "Unbekannt";
            string defSample = "Unbekannt";
            string defTamper = "Unbekannt";
            string defControlledFolder = "Inaktiv";
            string defExclusions = "Keine";

            RefreshAndReadPendingUpdatesJson();

            try {
                using (var uptimeWatcher = new PerformanceCounter("System", "System Up Time")) {
                    uptimeWatcher.NextValue();
                    TimeSpan ts = TimeSpan.FromSeconds(uptimeWatcher.NextValue());
                    uptime = string.Format("{0} Tg. {1} Std.", ts.Days, ts.Hours);
                }
            } catch {}

            try {
                using (var cpuCounter = new PerformanceCounter("Processor", "% Processor Time", "_Total")) {
                    cpuCounter.NextValue();
                    Thread.Sleep(100);
                    cpu = Math.Round(cpuCounter.NextValue(), 0) + "%";
                }
            } catch {}

            // Echte physische RAM-Auslastung via WMI berechnen (Fallback auf PerformanceCounter)
            try {
                bool ramReadOk = false;
                using (var searcher = new ManagementObjectSearcher("SELECT TotalVisibleMemorySize, FreePhysicalMemory FROM Win32_OperatingSystem"))
                using (var results = searcher.Get()) {
                    foreach (ManagementBaseObject osObj in results) {
                        using (osObj) {
                            ulong totalKb = Convert.ToUInt64(osObj["TotalVisibleMemorySize"]);
                            ulong freeKb = Convert.ToUInt64(osObj["FreePhysicalMemory"]);
                            if (totalKb > 0 && freeKb <= totalKb) {
                                double usedPct = (double)(totalKb - freeKb) / totalKb * 100.0;
                                ram = Math.Round(usedPct, 0) + "%";
                                ramReadOk = true;
                            }
                        }
                    }
                }
                if (!ramReadOk) {
                    using (var ramCounter = new PerformanceCounter("Memory", "% Committed Bytes In Use")) {
                        ram = Math.Round(ramCounter.NextValue(), 0) + "%";
                    }
                }
            } catch {}

            try {
                var drive = new DriveInfo("C");
                if (drive.IsReady) {
                    long total = drive.TotalSize;
                    long free = drive.AvailableFreeSpace;
                    disk = Math.Round((double)(total - free) / total * 100, 0) + "%";
                }
            } catch {}

            // Zuverlaessige Windows 10 vs. Windows 11 Erkennung anhand der Build-Nummer (>= 22000 = Windows 11)
            try {
                using (var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion")) {
                    if (key != null) {
                        string productName = key.GetValue("ProductName") as string ?? "";
                        string buildStr = (key.GetValue("CurrentBuildNumber") ?? key.GetValue("CurrentBuild") ?? "").ToString().Trim();
                        int buildNum = 0;
                        int.TryParse(buildStr, out buildNum);

                        if (productName.IndexOf("Server", StringComparison.OrdinalIgnoreCase) >= 0) {
                            if (productName.Contains("2025") || buildNum >= 26100) osSignet = "SRV 2025";
                            else if (productName.Contains("2022") || buildNum >= 20348) osSignet = "SRV 2022";
                            else if (productName.Contains("2019") || buildNum >= 17763) osSignet = "SRV 2019";
                            else osSignet = "Server";
                        } else {
                            if (buildNum >= 22000 || productName.Contains("11")) osSignet = "Win 11";
                            else osSignet = "Win 10";
                        }
                    }
                }
            } catch {
                osSignet = Environment.OSVersion.Version.Major >= 10 ? "Win 10/11" : "Windows";
            }

            try {
                string psScript =
                    "$ConfirmPreference = 'None'; $ProgressPreference = 'SilentlyContinue'; $WarningPreference = 'SilentlyContinue'; " +
                    "$fw = 'Aus';" +
                    "try { $p = Get-NetFirewallProfile -ErrorAction SilentlyContinue; if ($p | Where-Object { $_.Enabled -eq $true }) { $fw = 'An' } } catch { $fw = 'Unbekannt' };" +
                    "$eng = '-'; $sigs = '-'; $rt = 'Inaktiv'; $dd = 'Nicht unterstuetzt'; $cl = 'Inaktiv'; $sm = 'Aus'; $tp = 'Inaktiv'; $cf = 'Inaktiv'; $ex = 'Keine'; $scan = 'Unbekannt'; $threats = 'Keine'; $lastUp = 'Keine Updates';" +
                    "$wuKbs = @{}; " +
                    "try { " +
                    "  $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); " +
                    "  $hTot = $searcher.GetTotalHistoryCount(); " +
                    "  if ($hTot -gt 0) { " +
                    "    $hFetch = [Math]::Min($hTot, 150); " +
                    "    $history = $searcher.QueryHistory(0, $hFetch); " +
                    "    foreach ($h in $history) { " +
                    "      if ($h.Operation -ne 1) { continue; } " +
                    "      $isOk = ($h.ResultCode -eq 2) -or ($h.ResultCode -eq 3 -and $h.HResult -eq 0) -or ($h.HResult -eq 0 -and $h.ResultCode -ne 4 -and $h.ResultCode -ne 5); " +
                    "      if (-not $isOk) { continue; } " +
                    "      $title = (([string]$h.Title -replace '[\\r\\n|=]+', ' ')).Trim(); " +
                    "      if ($title -match '\\b(KB\\d{5,9})\\b') { " +
                    "        $kbKey = $Matches[1].ToLower(); " +
                    "        $dtStr = ''; try { if ($h.Date) { $dtStr = ([datetime]$h.Date).ToLocalTime().ToString('dd.MM.yyyy HH:mm'); } } catch {}; " +
                    "        if (-not $wuKbs.ContainsKey($kbKey)) { " +
                    "          $wuKbs[$kbKey] = $true; " +
                    "          Write-Output ('WUKB=' + $kbKey + '|' + $dtStr + '|' + $title); " +
                    "        } " +
                    "        if ($lastUp -eq 'Keine Updates' -and $title -notmatch 'Defender' -and $title -notmatch 'KB2267602' -and $title -notmatch 'Malicious Software Removal Tool' -and $title -notmatch 'Entfernen b.*sartiger Software' -and $title -notmatch 'KB890830' -and $title -notmatch 'Servicing Stack') { " +
                    "          $lastUp = $title; " +
                    "        } " +
                    "      } " +
                    "    } " +
                    "  } " +
                    "} catch {} " +
                    "if ($lastUp -eq 'Keine Updates') { " +
                    "  try { " +
                    "    $hf = Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $_.HotFixID -match '^KB\\d+$' -and $_.HotFixID -ne 'KB2267602' } | Sort-Object { try { [datetime]$_.InstalledOn } catch { [datetime]::MinValue } } -Descending | Select-Object -First 1; " +
                    "    if ($hf) { " +
                    "      $hfDate = ''; try { if ($hf.InstalledOn) { $hfDate = ' (' + ([datetime]$hf.InstalledOn).ToString('dd.MM.yyyy') + ')' } } catch {}; " +
                    "      $hfDesc = if ($hf.Description) { [string]$hf.Description } else { 'Windows Update' }; " +
                    "      $lastUp = ($hfDesc + ' (' + $hf.HotFixID.ToUpper() + ')' + $hfDate); " +
                    "    } " +
                    "  } catch {} " +
                    "} " +
                    "try { " +
                    "  $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue; " +
                    "  if ($mp) { " +
                    "    if ($mp.AMEngineVersion) { $eng = [string]$mp.AMEngineVersion; } " +
                    "    if ($mp.AntivirusSignatureVersion) { $sigs = [string]$mp.AntivirusSignatureVersion; } " +
                    "    if ($mp.AMServiceEnabled -eq $true -and $mp.RealTimeProtectionEnabled -eq $true) { $rt = 'Aktiv'; } else { $rt = 'Inaktiv'; } " +
                    "    if ($mp.IsTamperProtected -eq $true) { $tp = 'Aktiv'; } else { $tp = 'Inaktiv'; } " +
                    "    if ($null -ne $mp.DevDriveProtectionStatus) { $dd = [string]$mp.DevDriveProtectionStatus; } " +
                    "    $qEnd = $mp.QuickScanEndTime; $fEnd = $mp.FullScanEndTime; " +
                    "    $latestScan = $null; " +
                    "    if ($qEnd -and $qEnd.Year -gt 2000) { $latestScan = $qEnd; } " +
                    "    if ($fEnd -and $fEnd.Year -gt 2000 -and (-not $latestScan -or $fEnd -gt $latestScan)) { $latestScan = $fEnd; } " +
                    "    if ($latestScan) { $scan = $latestScan.ToString('dd.MM.yyyy HH:mm'); } " +
                    "  } " +
                    "} catch {} " +
                    "try { " +
                    "  $pref = Get-MpPreference -ErrorAction SilentlyContinue; " +
                    "  if ($pref) { " +
                    "    if ($pref.MAPSReporting -gt 0) { $cl = 'Aktiv'; } else { $cl = 'Inaktiv'; } " +
                    "    if ($pref.SubmitSamplesConsent -eq 1 -or $pref.SubmitSamplesConsent -eq 3) { $sm = 'Automatisch'; } elseif ($pref.SubmitSamplesConsent -eq 2) { $sm = 'Manuell'; } else { $sm = 'Aus'; } " +
                    "    if ($pref.EnableControlledFolderAccess -eq 1) { $cf = 'Aktiv'; } elseif ($pref.EnableControlledFolderAccess -eq 2) { $cf = 'Audit'; } else { $cf = 'Inaktiv'; } " +
                    "    if ($pref.ExclusionPath -and $pref.ExclusionPath.Count -gt 0) { $ex = (($pref.ExclusionPath -join ', ') -replace '[\\r\\n]+', ' ').Trim(); } " +
                    "  } " +
                    "} catch {} " +
                    "try { " +
                    "  $td = @(Get-MpThreatDetection -ErrorAction SilentlyContinue); " +
                    "  if ($td.Count -gt 0) { $threats = ($td.Count.ToString() + ' erkannt'); } " +
                    "} catch {} " +
                    "Write-Output ('FW=' + $fw); Write-Output ('ENG=' + $eng); Write-Output ('SIGS=' + $sigs); Write-Output ('SCAN=' + $scan); Write-Output ('RT=' + $rt); Write-Output ('DD=' + $dd); Write-Output ('CL=' + $cl); Write-Output ('SM=' + $sm); Write-Output ('TP=' + $tp); Write-Output ('CF=' + $cf); Write-Output ('EX=' + $ex); Write-Output ('LASTUP=' + $lastUp); Write-Output ('THREATS=' + $threats);";

                byte[] bytes = Encoding.Unicode.GetBytes(psScript);
                string encodedCommand = Convert.ToBase64String(bytes);

                var psi = new ProcessStartInfo {
                    FileName = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    Arguments = "-NonInteractive -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + encodedCommand,
                    StandardOutputEncoding = Encoding.UTF8
                };

                var lines = new List<string>();
                var freshWuaKbs = new List<KeyValuePair<string, string>>();
                int psExit;
                if (RunProcessWithTimeout(psi, 30000, lines, null, false, out psExit)) {
                    foreach (string rawLine in lines) {
                        int eqIdx = rawLine.IndexOf('=');
                        if (eqIdx <= 0) continue;
                        string k = rawLine.Substring(0, eqIdx).Trim();
                        string v = rawLine.Substring(eqIdx + 1).Trim();
                        if (string.IsNullOrEmpty(v)) continue;
                        switch (k) {
                            case "FW": firewallStatus = v; break;
                            case "ENG": defEngine = v; break;
                            case "SIGS": defSigs = v; break;
                            case "SCAN": defLastScan = v; break;
                            case "RT": defRealtime = v; break;
                            case "DD": defDevDrive = v; break;
                            case "CL": defCloud = v; break;
                            case "SM": defSample = v; break;
                            case "TP": defTamper = v; break;
                            case "CF": defControlledFolder = v; break;
                            case "EX": defExclusions = v; break;
                            case "LASTUP": lastUpdate = v; break;
                            case "THREATS": defThreats = v; break;
                            case "WUKB": {
                                string[] parts = v.Split(new char[] { '|' }, 3);
                                if (parts.Length >= 2 && !string.IsNullOrWhiteSpace(parts[0])) {
                                    string kbId = parts[0].Trim().ToLowerInvariant();
                                    string dtPart = parts[1].Trim();
                                    string titlePart = parts.Length >= 3 ? parts[2].Trim() : "";
                                    string verLabel = !string.IsNullOrEmpty(dtPart) && !string.IsNullOrEmpty(titlePart)
                                        ? (dtPart + " | " + titlePart)
                                        : (!string.IsNullOrEmpty(dtPart) ? dtPart : (!string.IsNullOrEmpty(titlePart) ? titlePart : "installiert"));
                                    freshWuaKbs.Add(new KeyValuePair<string, string>(kbId, verLabel));
                                }
                                break;
                            }
                        }
                    }
                }
                if (freshWuaKbs.Count > 0) {
                    lock (_updatesLock) {
                        string oldTop = _latestWuaHistoryKbs.Count > 0 ? (_latestWuaHistoryKbs[0].Key + ":" + _latestWuaHistoryKbs[0].Value) : "";
                        string newTop = freshWuaKbs[0].Key + ":" + freshWuaKbs[0].Value;
                        if (_latestWuaHistoryKbs.Count != freshWuaKbs.Count || !string.Equals(oldTop, newTop, StringComparison.Ordinal)) {
                            _lastUpdatesCheck = DateTime.MinValue;
                        }
                        _latestWuaHistoryKbs = freshWuaKbs;
                    }
                }
            } catch (Exception ex) {
                firewallStatus = "Unbekannt";
                LogError("GetSystemMetricsJson.PowerShell", ex);
            }

            // WICHTIG: rustdeskId & rustdeskPwd werden NICHT im 45s-Heartbeat mitgesendet (nur noch via /register.aspx?rustdesk=1).
            // Das verhindert ausserdem, dass eine aeltere register.aspx das Passwort in SQLite mit dem alten Standardwert ueberschreibt!
            string hwFragment = "";
            try { hwFragment = GetStaticHardwareJsonFragment(); } catch {}
            string basePrefix = string.Format(
                "{{\"lastUpdate\":\"{0}\",\"uptime\":\"{1}\",\"cpu\":\"{2}\",\"ram\":\"{3}\",\"disk\":\"{4}\",\"os\":\"{5}\",\"firewall\":\"{6}\",\"defEngine\":\"{7}\",\"defSigs\":\"{8}\",\"defLastScan\":\"{9}\",\"defThreats\":\"{10}\",\"defRealtime\":\"{11}\",\"defDevDrive\":\"{12}\",\"defCloud\":\"{13}\",\"defSample\":\"{14}\",\"defTamper\":\"{15}\",\"defControlledFolder\":\"{16}\",\"defExclusions\":\"{17}\",\"user\":\"{18}\"{19}",
                EscapeJsonString(lastUpdate.Replace("\"", "'")),
                EscapeJsonString(uptime),
                EscapeJsonString(cpu),
                EscapeJsonString(ram),
                EscapeJsonString(disk),
                EscapeJsonString(osSignet),
                EscapeJsonString(firewallStatus),
                EscapeJsonString(defEngine),
                EscapeJsonString(defSigs),
                EscapeJsonString(defLastScan),
                EscapeJsonString(defThreats),
                EscapeJsonString(defRealtime),
                EscapeJsonString(defDevDrive),
                EscapeJsonString(defCloud),
                EscapeJsonString(defSample),
                EscapeJsonString(defTamper),
                EscapeJsonString(defControlledFolder),
                EscapeJsonString(defExclusions),
                EscapeJsonString(currentLoggedInUser),
                hwFragment
            );
            string hvFragment = "";
            try { hvFragment = GetHyperVCockpitJsonFragment(); } catch {}
            string resultJson = basePrefix + hvFragment + "}";

            lock (_metricsLock) {
                _cachedBaseMetricsPrefix = basePrefix;
                _cachedMetricsJson = resultJson;
                _lastMetricsCheck = DateTime.Now;
            }

            return resultJson;
        }

        private static string _cachedPackagesJson = "[]";
        private static DateTime _lastPackageCheck = DateTime.MinValue;
        private static readonly object _cacheLock = new object();

        private string GetInstalledPackagesJson() {
            lock (_cacheLock) {
                if ((DateTime.Now - _lastPackageCheck).TotalSeconds < 10 && !string.IsNullOrEmpty(_cachedPackagesJson) && _cachedPackagesJson != "[]") {
                    return _cachedPackagesJson;
                }
            }

            try {
                string chocoLib = @"C:\ProgramData\chocolatey\lib";
                var list = new List<string>();

                if (Directory.Exists(chocoLib)) {
                    foreach (string dir in Directory.GetDirectories(chocoLib)) {
                        string pkgId = Path.GetFileName(dir).ToLower();
                        if (string.IsNullOrWhiteSpace(pkgId) || pkgId.Equals("chocolatey", StringComparison.OrdinalIgnoreCase)) continue;

                        if (pkgId.StartsWith("kb") || pkgId.EndsWith(".extension") || pkgId.Equals("chocolatey-core.extension")) continue;

                        string version = "1.0.0";
                        var nuspecFiles = Directory.GetFiles(dir, "*.nuspec");
                        if (nuspecFiles.Length > 0) {
                            try {
                                Array.Sort(nuspecFiles);
                                string nuspecContent = File.ReadAllText(nuspecFiles[nuspecFiles.Length - 1]);
                                var match = Regex.Match(nuspecContent, @"<version>([^<]+)</version>", RegexOptions.IgnoreCase);
                                if (match.Success) {
                                    version = match.Groups[1].Value.Trim();
                                }
                            } catch {}
                        }
                        list.Add("{\"id\":\"" + EscapeJsonString(pkgId) + "\",\"version\":\"" + EscapeJsonString(version) + "\"}");
                    }
                }

                string resultJson = "[" + string.Join(",", list.ToArray()) + "]";

                lock (_cacheLock) {
                    _cachedPackagesJson = resultJson;
                    _lastPackageCheck = DateTime.Now;
                }

                return resultJson;
            } catch (Exception ex) {
                LogError("GetInstalledPackagesJson", ex);
                return "[]";
            }
        }

        private static string _cachedUpdatesJson = "[]";
        private static DateTime _lastUpdatesCheck = DateTime.MinValue;
        private static readonly object _updatesLock = new object();
        private static List<KeyValuePair<string, string>> _latestWuaHistoryKbs = new List<KeyValuePair<string, string>>();

        private static void InvalidateUpdatesCache() {
            lock (_updatesLock) {
                _lastUpdatesCheck = DateTime.MinValue;
            }
        }

        private static string NormalizeHotfixDateString(string rawDate) {
            if (string.IsNullOrWhiteSpace(rawDate)) return "installiert";
            string s = rawDate.Trim();
            DateTime dt;
            if (DateTime.TryParseExact(s, new string[] { "dd.MM.yyyy", "M/d/yyyy", "MM/dd/yyyy", "yyyy-MM-dd", "M/d/yyyy h:mm:ss tt", "MM/dd/yyyy HH:mm:ss" }, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out dt) ||
                DateTime.TryParse(s, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out dt) ||
                DateTime.TryParse(s, out dt)) {
                if (dt.Year >= 2000 && dt.Year <= 2100) {
                    return dt.ToString("dd.MM.yyyy", System.Globalization.CultureInfo.InvariantCulture);
                }
            }
            return s;
        }

        private string GetInstalledUpdatesJson() {
            List<KeyValuePair<string, string>> wuaSnapshot;
            lock (_updatesLock) {
                if ((DateTime.Now - _lastUpdatesCheck).TotalMinutes < 10 && !string.IsNullOrEmpty(_cachedUpdatesJson) && _cachedUpdatesJson != "[]") {
                    return _cachedUpdatesJson;
                }
                wuaSnapshot = new List<KeyValuePair<string, string>>(_latestWuaHistoryKbs);
            }

            try {
                var list = new List<string>();
                var seenKbs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                // 1. Primärquelle: WUA Update-Historie (analog Get-WUHistory – enthält sofort alle CUs, .NET-KBs, MSRT & Security-Updates inkl. Zeitstempel & Titel)
                for (int i = 0; i < wuaSnapshot.Count; i++) {
                    string kbId = (wuaSnapshot[i].Key ?? "").Trim().ToLowerInvariant();
                    if (string.IsNullOrEmpty(kbId)) continue;
                    if (!kbId.StartsWith("kb")) kbId = "kb" + kbId;
                    if (seenKbs.Add(kbId)) {
                        list.Add("{\"id\":\"" + EscapeJsonString(kbId) + "\",\"version\":\"" + EscapeJsonString(wuaSnapshot[i].Value ?? "installiert") + "\"}");
                    }
                }

                // 2. Ergänzung: Win32_QuickFixEngineering für ältere historische OS-Hotfixes ausserhalb der letzten 150 WUA-Einträge
                using (var searcher = new ManagementObjectSearcher("SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering"))
                using (var results = searcher.Get()) {
                    foreach (ManagementBaseObject qObj in results) {
                        using (qObj) {
                            if (qObj["HotFixID"] != null) {
                                string kbId = qObj["HotFixID"].ToString().Trim().ToLowerInvariant();
                                if (!kbId.StartsWith("kb")) kbId = "kb" + kbId.Replace("kb", "");
                                if (!Regex.IsMatch(kbId, @"^kb\d+$")) continue;
                                if (!seenKbs.Add(kbId)) continue;
                                string installedDate = qObj["InstalledOn"] != null ? NormalizeHotfixDateString(qObj["InstalledOn"].ToString()) : "installiert";
                                list.Add("{\"id\":\"" + EscapeJsonString(kbId) + "\",\"version\":\"" + EscapeJsonString(installedDate) + "\"}");
                            }
                        }
                    }
                }

                string resultJson = "[" + string.Join(",", list.ToArray()) + "]";
                lock (_updatesLock) {
                    _cachedUpdatesJson = resultJson;
                    _lastUpdatesCheck = DateTime.Now;
                }
                return resultJson;
            } catch (Exception ex) {
                LogError("GetInstalledUpdatesJson", ex);
                return _cachedUpdatesJson ?? "[]";
            }
        }

        protected override void OnStart(string[] args) {
            EnsureSecureDataDirectory();
            LoadExecutedJobs();

            _pipeCts = new CancellationTokenSource();
            Task.Factory.StartNew(delegate { StartNamedPipeServer(_pipeCts.Token); }, TaskCreationOptions.LongRunning);

            _timer = new System.Timers.Timer(45000);
            _timer.Elapsed += OnTimerElapsed;
            _timer.AutoReset = true;
            _timer.Start();

            CancellationToken bootToken = _pipeCts.Token;
            Task.Factory.StartNew(delegate {
                RunHeartbeatCycle("Agent gestartet / Bereit", true);
            });
            Task.Factory.StartNew(delegate {
                RunPostBootWindowsUpdateVerifyIfDue(bootToken);
            }, TaskCreationOptions.LongRunning);
            Task.Factory.StartNew(delegate {
                RunPostBootHyperVAutostartIfDue(bootToken);
            }, TaskCreationOptions.LongRunning);
        }

        private void RunPostBootWindowsUpdateVerifyIfDue(CancellationToken token) {
            try {
                string markerPath = Path.Combine(DataDir, PostRebootWuVerifyMarkerFile);
                if (!File.Exists(markerPath)) return;

                long savedBootSec = 0L;
                try {
                    string raw = (File.ReadAllText(markerPath, Encoding.UTF8) ?? "").Trim();
                    long.TryParse(raw, out savedBootSec);
                } catch {}

                long curBootSec = GetCurrentBootTimeUtcSeconds();
                // Nur nach einem echten OS-Neustart ausloesen (nicht bei reinem Dienst-Neustart waehrend crmm-agent Self-Update!)
                if (savedBootSec > 0L && curBootSec > 0L && curBootSec <= savedBootSec + 45L) {
                    return;
                }

                // Mindestens 90 Sekunden System-Uptime abwarten, damit TiWorker.exe / TrustedInstaller den Post-Boot-Commit abgeschlossen hat
                ulong upMs = GetTickCount64();
                if (upMs < 90000UL) {
                    int waitMs = (int)Math.Min(90000UL - upMs, 90000UL);
                    if (token.WaitHandle.WaitOne(waitMs)) return;
                }
                // Falls TiWorker auf langsamen VMs noch aktiv CBS\RebootPending abraeumt, bis zu 60s laenger geduldig warten
                for (int extra = 0; extra < 4 && IsWindowsRebootPending(); extra++) {
                    if (token.WaitHandle.WaitOne(15000)) return;
                }
                if (token.IsCancellationRequested) return;

                lock (_chocoExecLock) {
                    try { File.Delete(markerPath); } catch {}
                    int wuExit;
                    var wuLines = new List<string>();
                    var psi = new ProcessStartInfo {
                        FileName = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                        Arguments = "-NonInteractive -Sta -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + GetWindowsUpdatePostBootVerifyEncodedCommand()
                    };
                    RunProcessWithTimeout(psi, 10 * 60 * 1000, wuLines, null, true, out wuExit);
                }

                InvalidateUpdatesCache();
                lock (_metricsLock) {
                    _lastMetricsCheck = DateTime.MinValue;
                }
                ReportToDashboard("Quellverwaltung aktiv / Heartbeat");
            } catch (Exception ex) {
                LogError("RunPostBootWindowsUpdateVerifyIfDue", ex);
            }
        }

        protected override void OnStop() {
            if (_timer != null) { _timer.Stop(); _timer.Dispose(); }
            if (_pipeCts != null) {
                try { _pipeCts.Cancel(); } catch {}
            }
        }

        private void OnTimerElapsed(object sender, ElapsedEventArgs e) {
            RunHeartbeatCycle("Quellverwaltung aktiv / Heartbeat", false);
        }

        private void RunHeartbeatCycle(string dashboardMessage, bool isStartup) {
            if (Interlocked.CompareExchange(ref _isTimerRunning, 1, 0) != 0) {
                return;
            }
            try {
                if (isStartup) {
                    CleanupOldLogFiles();
                }
                EnsureRepositoryConfiguration();
                string secret = GetOrCreateClientSecret();
                if (isStartup) {
                    CompletePendingSelfUpdateJobIfAny(secret);
                }
                bool serverOnline = ReportToDashboard(dashboardMessage);
                CheckAndConfigureRustDesk(secret, serverOnline);
                Task.Factory.StartNew(delegate { CheckAndExecuteJobs(); });
            } catch (Exception ex) {
                LogError("RunHeartbeatCycle", ex);
            } finally {
                Interlocked.Exchange(ref _isTimerRunning, 0);
            }
        }

        private void EnsureRepositoryConfiguration() {
            lock (_configLock) {
                try {
                    if (!File.Exists(ChocoConfigPath)) return;

                    var doc = new XmlDocument();
                    doc.Load(ChocoConfigPath);

                    XmlNode sourcesNode = doc.SelectSingleNode("//sources");
                    if (sourcesNode == null) return;

                    bool isModified = false;
                    bool foundOwnRepo = false;
                    string expectedUrl = SourceRepo.TrimEnd('/');
                    string targetRepoId = RepoId;
                    var nodesToRemove = new List<XmlNode>();

                    foreach (XmlNode node in sourcesNode.ChildNodes) {
                        var sourceEl = node as XmlElement;
                        if (sourceEl == null || !sourceEl.Name.Equals("source", StringComparison.OrdinalIgnoreCase)) continue;

                        string val = (sourceEl.GetAttribute("value") ?? "").Trim().TrimEnd('/');
                        string disabledAttr = (sourceEl.GetAttribute("disabled") ?? "").Trim();
                        string idAttr = (sourceEl.GetAttribute("id") ?? "").Trim();

                        if (val.Equals(expectedUrl, StringComparison.OrdinalIgnoreCase)) {
                            if (!foundOwnRepo) {
                                foundOwnRepo = true;
                                if (!idAttr.Equals(targetRepoId, StringComparison.Ordinal)) {
                                    sourceEl.SetAttribute("id", targetRepoId);
                                    isModified = true;
                                }
                                if (!disabledAttr.Equals("false", StringComparison.OrdinalIgnoreCase)) {
                                    sourceEl.SetAttribute("disabled", "false");
                                    isModified = true;
                                }
                                if (sourceEl.GetAttribute("priority") != "1") {
                                    sourceEl.SetAttribute("priority", "1");
                                    isModified = true;
                                }
                            } else {
                                nodesToRemove.Add(sourceEl);
                                isModified = true;
                            }
                        } else {
                            // Alle fremden Quellen (inkl. community.chocolatey.org) restlos entfernen
                            nodesToRemove.Add(sourceEl);
                            isModified = true;
                        }
                    }

                    foreach (XmlNode dup in nodesToRemove) {
                        sourcesNode.RemoveChild(dup);
                    }

                    if (!foundOwnRepo) {
                        XmlElement newSource = doc.CreateElement("source");
                        newSource.SetAttribute("id", targetRepoId);
                        newSource.SetAttribute("value", SourceRepo);
                        newSource.SetAttribute("disabled", "false");
                        newSource.SetAttribute("bypassProxy", "false");
                        newSource.SetAttribute("selfService", "false");
                        newSource.SetAttribute("adminOnly", "false");
                        newSource.SetAttribute("priority", "1");
                        sourcesNode.AppendChild(newSource);
                        isModified = true;
                    }

                    if (isModified) {
                        string tmpPath = ChocoConfigPath + ".tmp";
                        doc.Save(tmpPath);
                        File.Copy(tmpPath, ChocoConfigPath, true);
                        try { File.Delete(tmpPath); } catch {}
                    }
                } catch (Exception ex) {
                    LogError("EnsureRepositoryConfiguration", ex);
                }
            }
            // WICHTIG: ClearChocolateyHttpCache() wird NICHT mehr alle 45 Sekunden im Timer aufgerufen!
            // Das verhindert unnötige Disk-I/O und HTTP 403 Rate-Limits auf dem Chocolatey-Server.
        }

        private void ClearChocolateyHttpCache() {
            string[] cacheDirs = new string[] {
                @"C:\ProgramData\ChocolateyHttpCache",
                @"C:\Windows\System32\config\systemprofile\AppData\Local\NuGet\v3-cache",
                @"C:\Windows\SysWOW64\config\systemprofile\AppData\Local\NuGet\v3-cache",
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"NuGet\v3-cache")
            };

            foreach (string dir in cacheDirs) {
                DeleteFilesSkipReparsePoints(dir, 8);
            }
        }

        private void CleanupOldLogFiles() {
            try {
                if (!Directory.Exists(DataDir)) return;
                var threshold = DateTime.Now.AddDays(-7);
                foreach (var file in Directory.GetFiles(DataDir, "process_debug_*.log")) {
                    try {
                        if (File.GetLastWriteTime(file) < threshold) {
                            File.Delete(file);
                        }
                    } catch {}
                }
            } catch {}
        }

        private void CompletePendingSelfUpdateJobIfAny(string secret) {
            try {
                string pendingSelfJobFile = Path.Combine(DataDir, "pending_self_update_job.txt");
                if (!File.Exists(pendingSelfJobFile)) return;
                string raw = (File.ReadAllText(pendingSelfJobFile, Encoding.UTF8) ?? "").Trim();
                if (string.IsNullOrEmpty(raw)) {
                    try { File.Delete(pendingSelfJobFile); } catch {}
                    return;
                }
                string[] parts = raw.Split('|');
                string jId = parts.Length >= 1 ? parts[0].Trim() : "";
                string jAct = parts.Length >= 2 && !string.IsNullOrEmpty(parts[1]) ? parts[1].Trim() : "upgrade";
                string jPkg = parts.Length >= 3 && !string.IsNullOrEmpty(parts[2]) ? parts[2].Trim() : "crmm-agent";
                if (!string.IsNullOrEmpty(jId)) {
                    MarkJobExecuted(jId);
                    var lines = new List<string> { "crmm-agent self-update completed and verified on service startup." };
                    if (ReportJobCompleteToServer(jId, jPkg, jAct, true, lines, secret)) {
                        try { File.Delete(pendingSelfJobFile); } catch {}
                    }
                } else {
                    try { File.Delete(pendingSelfJobFile); } catch {}
                }
            } catch (Exception ex) {
                LogError("CompletePendingSelfUpdateJobIfAny", ex);
            }
        }

        private void StartNamedPipeServer(CancellationToken token) {
            var ps = new PipeSecurity();
            var networkSid = new SecurityIdentifier(WellKnownSidType.NetworkSid, null);
            var interactiveSid = new SecurityIdentifier(WellKnownSidType.InteractiveSid, null);
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

            // ReadWrite statt nur ReadData/WriteData: ohne die Attribut-Rechte bekommen Benutzer ohne Adminrechte "Zugriff verweigert".
            // CreateNewInstance fehlt absichtlich, sonst koennte ein Benutzer sich als Agent ausgeben.
            // Zugriff ueber das Netzwerk (SMB) explizit verweigern und nur interaktive lokale Sitzungen + SYSTEM/Admins zulassen
            ps.AddAccessRule(new PipeAccessRule(networkSid, PipeAccessRights.FullControl, AccessControlType.Deny));
            ps.AddAccessRule(new PipeAccessRule(interactiveSid, PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize, AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(systemSid, PipeAccessRights.FullControl, AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(adminSid, PipeAccessRights.FullControl, AccessControlType.Allow));

            while (!token.IsCancellationRequested) {
                NamedPipeServerStream pipe = null;
                try {
                    pipe = new NamedPipeServerStream(PipeName, PipeDirection.InOut, 5, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096, ps);
                    var asyncResult = pipe.BeginWaitForConnection(null, null);
                    int signaled = WaitHandle.WaitAny(new WaitHandle[] { asyncResult.AsyncWaitHandle, token.WaitHandle });
                    if (signaled == 1 || token.IsCancellationRequested) {
                        pipe.Dispose();
                        break;
                    }
                    pipe.EndWaitForConnection(asyncResult);

                    NamedPipeServerStream connectedPipe = pipe;
                    pipe = null; // Ownership an Task uebergeben
                    Task.Factory.StartNew(delegate { HandlePipeClient(connectedPipe); });
                } catch (Exception ex) {
                    if (pipe != null) {
                        try { pipe.Dispose(); } catch {}
                    }
                    LogError("StartNamedPipeServer", ex);
                    if (!token.IsCancellationRequested) {
                        Thread.Sleep(500);
                    }
                }
            }
        }

        private static string ReadBoundedLine(StreamReader reader, int maxChars) {
            var sb = new StringBuilder();
            int ch;
            while ((ch = reader.Read()) != -1) {
                if (ch == '\n') break;
                if (ch == '\r') continue;
                if (sb.Length >= maxChars) {
                    throw new InvalidOperationException("Pipe-Anfrage ueberschreitet die maximale Laenge von " + maxChars + " Zeichen.");
                }
                sb.Append((char)ch);
            }
            return sb.ToString();
        }

        // Help button on the desktop (package crmm-desktop-help). Users cannot read the secret of the device, so the service talks to the server.
        //   SUPPORT_REQUEST|<comment, UTF-8 as Base64>   SUPPORT_RESOLVE   SUPPORT_STATUS
        private string HandleSupportCommand(string request, string callerUser) {
            string command = request, comment = "";
            int sep = request.IndexOf('|');
            if (sep > 0) {
                command = request.Substring(0, sep);
                try { comment = Encoding.UTF8.GetString(Convert.FromBase64String(request.Substring(sep + 1))); } catch { return "[FEHLER] Ungueltiger Kommentar."; }
                // One line, and no square brackets: they mark the sender and the type of an entry in the history
                comment = Regex.Replace(comment.Replace('[', '(').Replace(']', ')'), @"[\p{C}\s]+", " ").Trim();
                if (comment.Length > 240) comment = comment.Substring(0, 240);
            }

            string rustDeskId = "";
            try {
                using (var key = OpenOrCreateLockedRegistryKey()) {
                    if (key != null) rustDeskId = Regex.Replace(key.GetValue("RustDeskSyncedId") as string ?? "", @"[^0-9]", "");
                }
            } catch {}

            if (command == "SUPPORT_REQUEST" || command == "SUPPORT_RESOLVE") {
                lock (_supportLock) {
                    if ((DateTime.UtcNow - _lastSupportUtc).TotalSeconds < 5) return "[FEHLER] Bitte kurz warten.";
                    _lastSupportUtc = DateTime.UtcNow;
                }
                string msg = command == "SUPPORT_RESOLVE"
                    ? "[HILFE-ERLEDIGT] " + callerUser + " hat die Anfrage geschlossen"
                    : "[HILFE-ANFRAGE] " + callerUser + (rustDeskId.Length > 0 ? " (RustDesk: " + rustDeskId + ")" : "") + (comment.Length > 0 ? " - Kommentar: " + comment : "");
                return ReportToDashboard(msg)
                    ? "[SUPPORT] active=" + (command == "SUPPORT_REQUEST" ? "1" : "0") + ";connected=0;rustdesk=" + rustDeskId
                    : "[FEHLER] Server nicht erreichbar.";
            }

            if (command == "SUPPORT_STATUS") {
                try {
                    var req = (HttpWebRequest)WebRequest.Create(ServerEndpoint + "/register.aspx?support_status=1&host=" + Uri.EscapeDataString(Environment.MachineName));
                    req.Timeout = 15000;
                    req.Headers.Add("X-Host-Secret", GetOrCreateClientSecret());
                    using (var resp = req.GetResponse())
                    using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) {
                        string json = sr.ReadToEnd();
                        return "[SUPPORT] active=" + (json.Contains("\"active\":true") ? "1" : "0") + ";connected=" + (json.Contains("\"connected\":true") ? "1" : "0") + ";rustdesk=" + rustDeskId;
                    }
                } catch (Exception ex) {
                    LogError("HandleSupportCommand", ex);
                    return "[FEHLER] Server nicht erreichbar.";
                }
            }
            return "[FEHLER] Unbekannter Befehl.";
        }

        private void HandlePipeClient(NamedPipeServerStream pipe) {
            bool acquired = false;
            try {
                acquired = _pipeSemaphore.Wait(5000);
                var utf8NoBom = new UTF8Encoding(false);
                using (pipe)
                using (var reader = new StreamReader(pipe, utf8NoBom))
                using (var writer = new StreamWriter(pipe, utf8NoBom) { AutoFlush = true }) {
                    if (!acquired) {
                        try { writer.WriteLine("[FEHLER] Server ausgelastet. Bitte kurz warten."); } catch {}
                        return;
                    }

                    var readTask = Task.Factory.StartNew(delegate { return ReadBoundedLine(reader, 1024); });
                    if (!readTask.Wait(10000)) {
                        try { writer.WriteLine("[FEHLER] Zeitueberschreitung beim Lesen der Anfrage."); } catch {}
                        return;
                    }

                    string request = readTask.Result;
                    if (string.IsNullOrWhiteSpace(request)) return;

                    string callerUser = "Lokal";
                    bool callerIsAdmin = false;
                    try {
                        pipe.RunAsClient(delegate {
                            var ident = WindowsIdentity.GetCurrent();
                            if (ident != null) {
                                if (!string.IsNullOrWhiteSpace(ident.Name)) callerUser = ident.Name;
                                var princ = new WindowsPrincipal(ident);
                                callerIsAdmin = ident.IsSystem || princ.IsInRole(WindowsBuiltInRole.Administrator);
                            }
                        });
                    } catch {
                        try { callerUser = pipe.GetImpersonationUserName(); } catch {}
                    }

                    string trimmedReq = request.Trim();
                    bool hasValidKioskToken = false;
                    bool hasCustomKioskPwd = false;
                    if (trimmedReq.StartsWith("AUTH:", StringComparison.OrdinalIgnoreCase)) {
                        int sepIdx = trimmedReq.IndexOf('|');
                        if (sepIdx > 5) {
                            string candidateHex = trimmedReq.Substring(5, sepIdx - 5).Trim();
                            trimmedReq = trimmedReq.Substring(sepIdx + 1).Trim();
                            hasValidKioskToken = VerifyKioskAuthHash(candidateHex, out hasCustomKioskPwd);
                        } else {
                            trimmedReq = "";
                        }
                    }

                    if (string.IsNullOrWhiteSpace(trimmedReq)) return;

                    if (trimmedReq.Equals("VERIFY_AUTH", StringComparison.OrdinalIgnoreCase)) {
                        if (hasValidKioskToken) {
                            writer.WriteLine("[AUTH_OK]");
                        } else {
                            Thread.Sleep(400);
                            writer.WriteLine("[AUTH_FAIL]");
                        }
                        return;
                    }

                    if (trimmedReq.StartsWith("SUPPORT_", StringComparison.Ordinal)) {
                        writer.WriteLine(HandleSupportCommand(trimmedReq, callerUser));
                        return;
                    }

                    if (trimmedReq.Equals("FORCE_CHECK_JOBS", StringComparison.OrdinalIgnoreCase)) {
                        ReportToDashboard("Manueller Abruf via Tray (" + callerUser + ")");
                        Task.Factory.StartNew(delegate { CheckAndExecuteJobs(); });
                        writer.WriteLine("[OK] Job-Check gestartet.");
                        writer.WriteLine("[DONE] Vorgang abgeschlossen.");
                    } else {
                        ExecuteLocalKioskRequest(trimmedReq, callerUser, callerIsAdmin, hasValidKioskToken, hasCustomKioskPwd, writer);
                    }
                }
            } catch (Exception ex) {
                LogError("HandlePipeClient", ex);
            } finally {
                if (acquired) {
                    try { _pipeSemaphore.Release(); } catch {}
                }
            }
        }

        private void ProcessAndReportChocoResult(string action, string packageId, List<string> outputLines, int exitCode, string jobId, string secret) {
            bool isKbJob = action != null && action.Equals("kbinstall", StringComparison.OrdinalIgnoreCase);
            bool isSuccess = (exitCode == 0 || exitCode == 3010);
            if (isSuccess && !isKbJob && outputLines != null && outputLines.Exists(l =>
                l.Contains("was not found") ||
                l.Contains("was NOT successful") ||
                l.Contains("Unable to connect") ||
                l.Contains("Fehler beim Senden der Anforderung"))) {
                isSuccess = false;
            }

            if (isSuccess && action != null && action.Equals("upgrade", StringComparison.OrdinalIgnoreCase) && outputLines != null) {
                bool upgradedZero = outputLines.Exists(l => l.IndexOf("Chocolatey upgraded 0/", StringComparison.OrdinalIgnoreCase) >= 0);
                bool anyExplicitSuccess = outputLines.Exists(l =>
                    l.IndexOf("was successful", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    l.IndexOf("is the latest version available", StringComparison.OrdinalIgnoreCase) >= 0);
                if (upgradedZero && !anyExplicitSuccess) {
                    isSuccess = false;
                }
            }

            lock (_cacheLock) {
                _lastPackageCheck = DateTime.MinValue;
            }
            if (action != null && action.Equals("kbinstall", StringComparison.OrdinalIgnoreCase)) {
                InvalidateUpdatesCache();
                lock (_metricsLock) {
                    _lastMetricsCheck = DateTime.MinValue;
                }
                string pLow = (packageId ?? "").Trim().ToLowerInvariant();
                if (isSuccess && pLow != "winupdate_search" && pLow != "winupdate_install_module" && pLow != "winupdate_reboot") {
                    MarkPostRebootWindowsUpdateVerifyNeeded();
                }
            }

            var packageResults = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            bool isMultiPackageJob = packageId.Equals("all", StringComparison.OrdinalIgnoreCase) || packageId.Contains(" ");

            if (outputLines != null) {
                foreach (var line in outputLines) {
                    if (isMultiPackageJob) {
                        var matchChocoV2Ok = Regex.Match(line, @"^\s*The\s+(?:upgrade|install|uninstall)\s+of\s+([a-zA-Z0-9\-\._]+)\s+was\s+successful", RegexOptions.IgnoreCase);
                        if (matchChocoV2Ok.Success) {
                            string pkgName = matchChocoV2Ok.Groups[1].Value.ToLower();
                            packageResults[pkgName] = true;
                            continue;
                        }

                        var matchChocoV2Fail = Regex.Match(line, @"^\s*The\s+(?:upgrade|install|uninstall)\s+of\s+([a-zA-Z0-9\-\._]+)\s+was\s+NOT\s+successful", RegexOptions.IgnoreCase);
                        if (matchChocoV2Fail.Success) {
                            string pkgName = matchChocoV2Fail.Groups[1].Value.ToLower();
                            packageResults[pkgName] = false;
                            continue;
                        }

                        var matchPkg = Regex.Match(line, @"^([a-zA-Z0-9\-\._]+)\s+v?[0-9\.]+.*(successfully upgraded|installed|vpreinstalled)", RegexOptions.IgnoreCase);
                        if (matchPkg.Success) {
                            string pkgName = matchPkg.Groups[1].Value.ToLower();
                            if (!packageResults.ContainsKey(pkgName)) {
                                packageResults[pkgName] = true;
                            }
                        }
                        var matchErr = Regex.Match(line, @"ERROR:\s+([a-zA-Z0-9\-\._]+)", RegexOptions.IgnoreCase);
                        if (matchErr.Success) {
                            string pkgName = matchErr.Groups[1].Value.ToLower();
                            packageResults[pkgName] = false;
                        }
                    }
                }
            }

            if (!packageResults.ContainsKey(packageId.ToLower()) && !isMultiPackageJob) {
                packageResults[packageId.ToLower()] = isSuccess;
            }

            if (!string.IsNullOrEmpty(jobId)) {
                ReportJobCompleteToServer(jobId, packageId, action, isSuccess, outputLines, secret);
            }

            if (isMultiPackageJob && packageResults.Count > 0) {
                foreach (var kvp in packageResults) {
                    string pkgName = kvp.Key;
                    bool pkgSuccess = kvp.Value;
                    ReportToDashboard(FormatPackageResultMessage(action, pkgName, pkgSuccess));
                }
            } else {
                ReportToDashboard(FormatPackageResultMessage(action, packageId, isSuccess));
            }
        }

        private bool ReportJobCompleteToServer(string jobId, string packageId, string action, bool isSuccess, List<string> outputLines, string secret) {
            if (string.IsNullOrEmpty(jobId)) return false;
            try {
                using (var client = new WebClient()) {
                    client.Encoding = Encoding.UTF8;
                    if (!string.IsNullOrEmpty(secret)) client.Headers.Add("X-Host-Secret", secret);
                    string fullLog = outputLines != null ? string.Join("\n", outputLines.ToArray()) : "";
                    int maxLogChars = (packageId != null && packageId.StartsWith("hv_", StringComparison.OrdinalIgnoreCase)) ? 4000 : 500;
                    string processedLog = fullLog.Length > maxLogChars ? fullLog.Substring(fullLog.Length - maxLogChars) : fullLog;

                    var reqValues = new System.Collections.Specialized.NameValueCollection();
                    reqValues["jobId"] = jobId;
                    reqValues["host"] = Environment.MachineName;
                    reqValues["status"] = isSuccess ? "completed" : "failed";
                    reqValues["packageId"] = packageId;
                    reqValues["action"] = action;
                    reqValues["log"] = processedLog;
                    if (action != null && action.Equals("kbinstall", StringComparison.OrdinalIgnoreCase)) {
                        reqValues["rebootRequired"] = IsWindowsRebootPending() ? "Ja" : "Nein";
                    }
                    client.UploadValues(ServerEndpoint + "/jobs.aspx?complete=1", "POST", reqValues);
                }
                return true;
            } catch (Exception ex) {
                LogError("ReportJobCompleteToServer(" + jobId + ")", ex);
                return false;
            }
        }

        private static string FormatPackageResultMessage(string action, string packageId, bool isSuccess) {
            string pkg = (packageId ?? "").Trim();
            string act = (action ?? "install").Trim().ToLowerInvariant();
            string pkgLower = pkg.ToLowerInvariant();

            if (act == "cvescan" || pkgLower == "cve_scan") {
                return isSuccess ? "\uD83D\uDEE1\uFE0F CVE-Schwachstellen-Scan erfolgreich abgeschlossen" : "\u274C CVE-Schwachstellen-Scan ist fehlgeschlagen";
            }
            if (pkgLower.StartsWith("hv_", StringComparison.Ordinal)) {
                return FormatHyperVJobCompletionMessage(pkgLower, isSuccess);
            }
            if (pkgLower == "winupdate_search") {
                return isSuccess ? "\uD83D\uDD0E Suche nach Windows-Updates erfolgreich abgeschlossen" : "\u274C Suche nach Windows-Updates ist fehlgeschlagen";
            }
            if (pkgLower == "winupdate_install") {
                return isSuccess ? "\uD83D\uDEE1\uFE0F Windows-Updates wurden erfolgreich installiert" : "\u274C Installation der Windows-Updates ist fehlgeschlagen";
            }
            if (pkgLower == "winupdate_reboot") {
                return isSuccess ? "\uD83D\uDD04 System-Neustart wurde erfolgreich eingeleitet" : "\u274C System-Neustart ist fehlgeschlagen";
            }
            if (pkgLower == "winupdate_install_module") {
                return isSuccess ? "\u2699\uFE0F Windows-Update-Modul wurde erfolgreich eingerichtet" : "\u274C Einrichtung des Windows-Update-Moduls ist fehlgeschlagen";
            }
            if (pkgLower == "all") {
                return isSuccess ? "\u2705 Alle Pakete wurden erfolgreich aktualisiert" : "\u274C Update aller Pakete ist fehlgeschlagen";
            }

            if (act == "upgrade") {
                return isSuccess ? "\uD83D\uDD04 Paket '" + pkg + "' wurde erfolgreich aktualisiert" : "\u274C Update von Paket '" + pkg + "' ist fehlgeschlagen";
            }
            if (act == "uninstall") {
                return isSuccess ? "\uD83D\uDDD1\uFE0F Paket '" + pkg + "' wurde erfolgreich deinstalliert" : "\u274C Deinstallation von Paket '" + pkg + "' ist fehlgeschlagen";
            }
            return isSuccess ? "\uD83D\uDCE6 Paket '" + pkg + "' wurde erfolgreich installiert" : "\u274C Installation von Paket '" + pkg + "' ist fehlgeschlagen";
        }

        private static string FormatRemoteJobStartMessage(DeploymentJob job) {
            string jid = (job.id ?? "").Trim();
            string act = (job.action ?? "install").Trim().ToLowerInvariant();
            string pkg = (job.packageId ?? "").Trim();
            string pkgLower = pkg.ToLowerInvariant();

            if (act == "cvescan" || pkgLower == "cve_scan") {
                return "\uD83D\uDEE1\uFE0F CVE-Schwachstellen-Scan gestartet (Job #" + jid + ")";
            }
            if (pkgLower.StartsWith("hv_", StringComparison.Ordinal)) {
                return FormatHyperVJobStartMessage(pkgLower, jid);
            }
            if (act == "kbinstall") {
                if (pkgLower == "winupdate_search")         return "\uD83D\uDD0E Suche nach Windows-Updates gestartet (Job #" + jid + ")";
                if (pkgLower == "winupdate_install")        return "\uD83D\uDEE1\uFE0F Installation von Windows-Updates gestartet (Job #" + jid + ")";
                if (pkgLower == "winupdate_reboot")         return "\uD83D\uDD04 System-Neustart ausgel\u00F6st (Job #" + jid + ")";
                if (pkgLower == "winupdate_install_module") return "\u2699\uFE0F Einrichtung des Windows-Update-Moduls gestartet (Job #" + jid + ")";
                return "\uD83D\uDEE1\uFE0F Installation von Windows-Update '" + pkg + "' gestartet (Job #" + jid + ")";
            }
            if (act == "upgrade") {
                if (pkgLower == "all") return "\u23F3 Update aller Pakete gestartet (Job #" + jid + ")";
                return "\u23F3 Update von Paket '" + pkg + "' gestartet (Job #" + jid + ")";
            }
            if (act == "uninstall") {
                return "\u23F3 Deinstallation von Paket '" + pkg + "' gestartet (Job #" + jid + ")";
            }
            return "\u23F3 Installation von Paket '" + pkg + "' gestartet (Job #" + jid + ")";
        }

        private static string ToBase64EncodedCommand(string psScript) {
            byte[] bytes = Encoding.Unicode.GetBytes(psScript);
            return Convert.ToBase64String(bytes);
        }

        private static string GetWindowsUpdateBootstrapPsSnippet() {
            return
                "$ConfirmPreference = 'None'; $ProgressPreference = 'SilentlyContinue'; $WarningPreference = 'SilentlyContinue';" +
                "$dir = 'C:\\ProgramData\\CRMM';" +
                "if (!(Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null };" +
                "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12;" +
                "if (!(Get-Module -ListAvailable PSWindowsUpdate)) {" +
                "  if (!(Get-PackageProvider -Name NuGet -ListAvailable -ErrorAction SilentlyContinue)) { Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Confirm:$false -ErrorAction SilentlyContinue | Out-Null };" +
                "  Set-PSRepository -Name PSGallery -InstallationPolicy Trusted -ErrorAction SilentlyContinue;" +
                "  Install-Module PSWindowsUpdate -Force -Confirm:$false -Scope AllUsers -AllowClobber -SkipPublisherCheck -ErrorAction Stop;" +
                "};" +
                "Import-Module PSWindowsUpdate -ErrorAction Stop;";
        }

        private static string GetWindowsUpdateRebootCheckPsExpr() {
            return "(Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') -or " +
                   "(Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired') -or " +
                   "([int]((Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Updates' -Name 'UpdateExeVolatile' -ErrorAction SilentlyContinue).UpdateExeVolatile) -ne 0)";
        }

        private static string GetWindowsUpdateScanAndSavePsSnippet() {
            return
                "$updates = @(Get-WindowsUpdate -AcceptAll -NotCategory Driver -IgnoreReboot -IgnoreRebootRequired -Confirm:$false -ErrorAction Stop);" +
                "$hasReboot = " + GetWindowsUpdateRebootCheckPsExpr() + ";" +
                "$isRebootRequired = if ($hasReboot) { 'Ja' } else { 'Nein' };" +
                "$list = @();" +
                "foreach($u in $updates) {" +
                "  $kbNum = $null;" +
                "  try { if ($u.KBID) { $kbNum = $u.KBID } } catch {}" +
                "  try { if (!$kbNum -and $u.KB) { $kbNum = $u.KB } } catch {}" +
                "  try { if (!$kbNum -and $u.KBArticleID) { $kbNum = $u.KBArticleID } } catch {}" +
                "  try { if (!$kbNum -and $u.KBArticleIDs) { $kbNum = $u.KBArticleIDs[0] } } catch {}" +
                "  $uTitle = '';" +
                "  try {" +
                "    $uTitle = ([string]$u.Title -replace '[\\r\\n]+', ' ').Trim();" +
                "    if (!$kbNum -and $uTitle -match 'KB\\d+') { $kbNum = $Matches[0] }" +
                "    elseif (!$kbNum -and $uTitle -match '\\(KB(\\d+)\\)') { $kbNum = 'KB' + $Matches[1] }" +
                "  } catch {}" +
                "  if ($kbNum) { " +
                "    $kb = 'kb' + ($kbNum -replace '[^\\d]',''); " +
                "  } else {" +
                "    $cleanTitle = ($uTitle -replace '[^\\w\\s]', '') -replace '\\s+', '_';" +
                "    if ($cleanTitle.Length -gt 20) { $cleanTitle = $cleanTitle.Substring(0, 20); }" +
                "    $kb = if ($cleanTitle) { 'kb_' + $cleanTitle.ToLower() } else { 'kb_update_' + (Get-Random -Maximum 9999) };" +
                "  }" +
                "  if ($kb -eq 'kb2267602' -or ($kbNum -match '2267602') -or ($uTitle -like '*Defender*')) { continue; }" +
                "  $ver = 'Update';" +
                "  try {" +
                "    if ($u.Size -and $u.Size -gt 0 -and $u.Size -lt 4000MB -and $u.Size -ne 2147483648) {" +
                "      $ver = ([math]::Round($u.Size/1MB,1).ToString() + 'MB');" +
                "    } elseif ($u.MaxMandatoryDownloadSize -and $u.MaxMandatoryDownloadSize -gt 0) {" +
                "      $ver = ([math]::Round($u.MaxMandatoryDownloadSize/1MB,1).ToString() + 'MB');" +
                "    } else { $ver = 'Ca. 50MB'; }" +
                "  } catch {}" +
                "  $list += [PSCustomObject]@{ id = $kb.ToLower(); version = $ver; title = $uTitle };" +
                "};" +
                "$resultObj = [PSCustomObject]@{ rebootRequired = $isRebootRequired; scannedAt = (Get-Date).ToString('o'); pendingUpdates = @($list) };" +
                "ConvertTo-Json -InputObject $resultObj -Depth 5 -Compress | Out-File -FilePath \"C:\\ProgramData\\CRMM\\pending_updates.json\" -Encoding utf8;";
        }

        private static string GetWindowsUpdateSearchEncodedCommand() {
            string psScript =
                "try {" +
                GetWindowsUpdateBootstrapPsSnippet() +
                GetWindowsUpdateScanAndSavePsSnippet() +
                "} catch {" +
                "  $_.Exception.Message | Out-File -FilePath \"C:\\ProgramData\\CRMM\\powershell_error.log\" -Encoding utf8;" +
                "  throw $_;" +
                "}";

            return ToBase64EncodedCommand(psScript);
        }

        private static string GetWindowsUpdatePostBootVerifyEncodedCommand() {
            string psScript =
                "try {" +
                "$ConfirmPreference = 'None'; $ProgressPreference = 'SilentlyContinue'; $WarningPreference = 'SilentlyContinue';" +
                "if (Get-Module -ListAvailable PSWindowsUpdate) {" +
                "  Import-Module PSWindowsUpdate -ErrorAction Stop;" +
                GetWindowsUpdateScanAndSavePsSnippet() +
                "}" +
                "} catch {}";
            return ToBase64EncodedCommand(psScript);
        }

        private static string GetWindowsUpdateInstallEncodedCommand(string specificKbId) {
            string kbFilter = "";
            if (!string.IsNullOrWhiteSpace(specificKbId)) {
                string normalizedKb = specificKbId.Trim().ToUpperInvariant();
                if (!normalizedKb.StartsWith("KB")) normalizedKb = "KB" + normalizedKb;
                if (!Regex.IsMatch(normalizedKb, @"^KB\d{4,10}$")) {
                    throw new ArgumentException("Ungültige KB-Artikelnummer: " + specificKbId);
                }
                kbFilter = "-KBArticleID '" + normalizedKb + "' ";
            }

            string psScript =
                "try {" +
                GetWindowsUpdateBootstrapPsSnippet() +
                "$wuErrs = @();" +
                "$wuOut = Get-WindowsUpdate " + kbFilter + "-AcceptAll -NotCategory Driver -Install -IgnoreReboot -IgnoreRebootRequired -Confirm:$false -Verbose -ErrorAction Continue -ErrorVariable +wuErrs 3>&1 2>&1 | Out-String;" +
                "if ($wuOut) { Write-Output $wuOut };" +
                "$realErrs = @($wuErrs | Where-Object { $_ -and ([string]$_ -notmatch 'WU_S_ALREADY_INSTALLED|0x00240006|2359302') });" +
                "if ($realErrs.Count -gt 0 -and ($wuOut -notmatch '\\bInstalled\\b')) { throw $realErrs[0] };" +
                "try {" +
                GetWindowsUpdateScanAndSavePsSnippet() +
                "} catch {" +
                "  $hasRbFallback = " + GetWindowsUpdateRebootCheckPsExpr() + ";" +
                "  $rbVal = if ($hasRbFallback) { 'Ja' } else { 'Nein' };" +
                "  $fbObj = [PSCustomObject]@{ rebootRequired = $rbVal; scannedAt = (Get-Date).ToString('o'); pendingUpdates = @() };" +
                "  ConvertTo-Json -InputObject $fbObj -Depth 5 -Compress | Out-File -FilePath \"C:\\ProgramData\\CRMM\\pending_updates.json\" -Encoding utf8;" +
                "}" +
                "} catch {" +
                "  $_.Exception.Message | Out-File -FilePath \"C:\\ProgramData\\CRMM\\update_install_error.log\" -Encoding utf8;" +
                "  throw $_;" +
                "}";

            return ToBase64EncodedCommand(psScript);
        }

        private void ExecuteLocalKioskRequest(string req, string callerUser, bool callerIsAdmin, bool hasValidKioskToken, bool hasCustomKioskPwd, StreamWriter writer) {
            string action = "install";
            string packages = req;
            string userBadge = !string.IsNullOrWhiteSpace(callerUser) ? " (" + callerUser + ")" : "";

            lock (_chocoExecLock) {
                if (req.Equals("WINUPDATE_SEARCH", StringComparison.OrdinalIgnoreCase)) {
                    writer.WriteLine("[START] Suche nach Windows Updates...");
                    ReportToDashboard("\uD83D\uDDA5\uFE0F Kiosk" + userBadge + ": Suche nach Windows-Updates gestartet");
                    RunLocalPowerShellEncodedCommand(GetWindowsUpdateSearchEncodedCommand(), writer);
                    try {
                        string wuPath = Path.Combine(DataDir, "pending_updates.json");
                        if (File.Exists(wuPath)) {
                            string wuJson = (File.ReadAllText(wuPath, Encoding.UTF8) ?? "").Replace("\r", "").Replace("\n", " ").Trim();
                            if (!string.IsNullOrEmpty(wuJson)) {
                                writer.WriteLine("[PENDING_JSON]" + wuJson);
                            }
                        }
                    } catch {}
                    ReportToDashboard("\uD83D\uDDA5\uFE0F Kiosk" + userBadge + ": Suche nach Windows-Updates abgeschlossen");
                    writer.WriteLine("[DONE] Vorgang abgeschlossen.");
                    return;
                }

                if (IsUpdateHeld()) {
                    writer.WriteLine("[FEHLER] Installationen und Updates sind fuer dieses Geraet gesperrt. Bitte an die IT wenden.");
                    writer.WriteLine("[DONE] Vorgang abgeschlossen.");
                    return;
                }

                if (req.Equals("WINUPDATE_INSTALL", StringComparison.OrdinalIgnoreCase)) {
                    if (!callerIsAdmin && !hasValidKioskToken) {
                        writer.WriteLine("[FEHLER] Nicht autorisiert: Kiosk-Authentifizierung erforderlich.");
                        writer.WriteLine("[DONE] Vorgang abgeschlossen.");
                        return;
                    }
                    writer.WriteLine("[START] Installiere Windows Updates...");
                    ReportToDashboard("\uD83D\uDDA5\uFE0F Kiosk" + userBadge + ": Installation von Windows-Updates gestartet");
                    RunLocalPowerShellEncodedCommand(GetWindowsUpdateInstallEncodedCommand(null), writer);
                    MarkPostRebootWindowsUpdateVerifyNeeded();
                    InvalidateUpdatesCache();
                    lock (_metricsLock) { _lastMetricsCheck = DateTime.MinValue; }
                    ReportToDashboard("\uD83D\uDDA5\uFE0F Kiosk" + userBadge + ": Installation von Windows-Updates abgeschlossen");
                    writer.WriteLine("[DONE] Vorgang abgeschlossen.");
                    return;
                }

                if (req.StartsWith("INSTALL:", StringComparison.OrdinalIgnoreCase)) {
                    action = "install"; packages = req.Substring(8).Trim();
                } else if (req.StartsWith("UNINSTALL:", StringComparison.OrdinalIgnoreCase)) {
                    action = "uninstall"; packages = req.Substring(10).Trim();
                } else if (req.StartsWith("UPGRADE:", StringComparison.OrdinalIgnoreCase)) {
                    action = "upgrade"; packages = req.Substring(8).Trim();
                } else {
                    writer.WriteLine("[FEHLER] Unbekannter Kiosk-Befehl.");
                    writer.WriteLine("[DONE] Vorgang abgeschlossen.");
                    return;
                }

                if (!callerIsAdmin) {
                    if (action.Equals("uninstall", StringComparison.OrdinalIgnoreCase)) {
                        if (!(hasCustomKioskPwd && hasValidKioskToken)) {
                            writer.WriteLine("[FEHLER] Deinstallationen erfordern lokale Administratorrechte (Kiosk bitte als Administrator starten).");
                            writer.WriteLine("[DONE] Vorgang abgeschlossen.");
                            LogError("ExecuteLocalKioskRequest.NonAdminUninstallBlocked(" + callerUser + ")", new UnauthorizedAccessException(packages));
                            return;
                        }
                    } else if (!hasValidKioskToken) {
                        writer.WriteLine("[FEHLER] Nicht autorisiert: Kiosk-Authentifizierung erforderlich.");
                        writer.WriteLine("[DONE] Vorgang abgeschlossen.");
                        return;
                    }
                }

                string rejectReason;
                if (!IsSafeKioskPackageList(packages, action, out rejectReason)) {
                    writer.WriteLine("[FEHLER] " + rejectReason);
                    writer.WriteLine("[DONE] Vorgang abgeschlossen.");
                    LogError("ExecuteLocalKioskRequest.Rejected(" + callerUser + ")", new ArgumentException(req + " -> " + rejectReason));
                    return;
                }

                EnsureRepositoryConfiguration();
                writer.WriteLine("[START] " + action.ToUpper() + " fuer: " + packages);
                string kioskVerb = action.Equals("uninstall", StringComparison.OrdinalIgnoreCase) ? "Deinstallation" : (action.Equals("upgrade", StringComparison.OrdinalIgnoreCase) ? "Update" : "Installation");
                ReportToDashboard("\uD83D\uDDA5\uFE0F Kiosk" + userBadge + ": " + kioskVerb + " von '" + packages + "' gestartet");

                // Kein --remove-dependencies bei lokalen Kiosk-Deinstallationen (verhindert das Mit-Deinstallieren wichtiger Laufzeit-Abhaengigkeiten)
                string chocoArgs = action.Equals("uninstall", StringComparison.OrdinalIgnoreCase)
                    ? "uninstall " + packages + " -y"
                    : (action.Equals("upgrade", StringComparison.OrdinalIgnoreCase)
                        ? "upgrade " + packages + " -y --source=" + SourceRepo + " --no-progress"
                        : "install " + packages + " -y --source=" + SourceRepo + " --no-progress");

                var psi = new ProcessStartInfo {
                    FileName = @"C:\ProgramData\chocolatey\bin\choco.exe",
                    Arguments = chocoArgs
                };

                int exitCode = -1;
                var outputLines = new List<string>();

                try {
                    if (!RunProcessWithTimeout(psi, ProcessTimeoutMs, outputLines, writer, true, out exitCode)) {
                        string timeoutMsg = "[FEHLER] Zeitueberschreitung beim Ausfuehren des Vorgangs.";
                        outputLines.Add(timeoutMsg);
                        try { writer.WriteLine(timeoutMsg); } catch {}
                    }
                } catch (Exception ex) {
                    string errMsg = "[FEHLER] " + ex.Message;
                    outputLines.Add(errMsg);
                    try { writer.WriteLine(errMsg); } catch {}
                }

                exitCode = RetryVendorSigned(outputLines, exitCode, (path, l) => RunVendorSigned(path, l, writer));

                try { writer.WriteLine("[DONE] Vorgang abgeschlossen."); } catch {}

                if (action.Equals("uninstall", StringComparison.OrdinalIgnoreCase)) {
                    bool notInst = outputLines.Exists(l => l.IndexOf("is not installed", StringComparison.OrdinalIgnoreCase) >= 0);
                    if (exitCode == 0 || exitCode == 3010 || notInst) {
                        if (CleanupUninstalledPackageRemnants(packages, outputLines)) {
                            exitCode = 0;
                        }
                    }
                }

                string secret = GetOrCreateClientSecret();
                string jobId = "local_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                ProcessAndReportChocoResult(action, packages, outputLines, exitCode, jobId, secret);
            }
        }

        private bool CleanupUninstalledPackageRemnants(string packageList, List<string> outputLines) {
            bool cleanedAny = false;
            try {
                if (string.IsNullOrWhiteSpace(packageList)) return false;
                string chocoLib = @"C:\ProgramData\chocolatey\lib";
                string chocoHidden = @"C:\ProgramData\chocolatey\.chocolatey";
                string[] pkgs = packageList.Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                foreach (string rawPkg in pkgs) {
                    string pkg = rawPkg.Trim();
                    if (string.IsNullOrEmpty(pkg) || pkg.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || pkg.Contains("..")) continue;

                    string pkgDir = Path.Combine(chocoLib, pkg);
                    if (Directory.Exists(pkgDir)) {
                        var pkgDi = new DirectoryInfo(pkgDir);
                        if ((pkgDi.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        cleanedAny = true;
                        try {
                            DeleteFilesSkipReparsePoints(pkgDir, 8);
                            Directory.Delete(pkgDir, true);
                        } catch {}
                        if (outputLines != null) {
                            outputLines.Add("[CLEANUP] Verwaister Paketordner entfernt: " + pkgDir);
                        }
                    }

                    if (Directory.Exists(chocoHidden)) {
                        try {
                            string pattern = "^" + Regex.Escape(pkg) + @"\.\d";
                            foreach (string hDir in Directory.GetDirectories(chocoHidden, pkg + ".*")) {
                                string dirName = Path.GetFileName(hDir) ?? "";
                                if (Regex.IsMatch(dirName, pattern, RegexOptions.IgnoreCase)) {
                                    try { Directory.Delete(hDir, true); } catch {}
                                }
                            }
                        } catch {}
                    }
                }
            } catch (Exception ex) {
                LogError("CleanupUninstalledPackageRemnants", ex);
            }
            return cleanedAny;
        }

        private void RunLocalPowerShellEncodedCommand(string encodedCommand, StreamWriter writer) {
            var psi = new ProcessStartInfo {
                FileName = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                Arguments = "-NonInteractive -Sta -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + encodedCommand
            };
            RunProcessStreamingToWriter(psi, writer);
        }

        private void RunProcessStreamingToWriter(ProcessStartInfo psi, StreamWriter writer) {
            int exitCode;
            var lines = new List<string>();
            try {
                if (!RunProcessWithTimeout(psi, ProcessTimeoutMs, lines, writer, true, out exitCode)) {
                    try { writer.WriteLine("[FEHLER] Zeitueberschreitung bei Windows Update."); } catch {}
                }
            } catch (Exception ex) {
                try { writer.WriteLine("[FEHLER] " + ex.Message); } catch {}
            }
        }

        private void CheckAndExecuteJobs() {
            lock (_lockObj) {
                if (_isProcessing) return;
                _isProcessing = true;
            }
            try {
                bool hasMoreJobs = true;
                int jobsProcessed = 0;
                const int maxJobsPerCycle = 10;
                string secret = GetOrCreateClientSecret();
                while (hasMoreJobs && jobsProcessed < maxJobsPerCycle) {
                    jobsProcessed++;
                    string url = ServerEndpoint + "/jobs.aspx?host=" + Uri.EscapeDataString(Environment.MachineName);
                    string json = "";
                    using (var client = new WebClient()) {
                        client.Encoding = Encoding.UTF8;
                        if (!string.IsNullOrEmpty(secret)) client.Headers.Add("X-Host-Secret", secret);
                        json = client.DownloadString(url);
                    }
                    if (string.IsNullOrWhiteSpace(json) || json.Contains("\"status\":\"idle\"")) {
                        hasMoreJobs = false;
                        break;
                    }
                    DeploymentJob currentJob = ParseJobJson(json);
                    if (currentJob != null && !string.IsNullOrEmpty(currentJob.id)) {
                        if (IsJobAlreadyExecuted(currentJob.id)) {
                            // Bereits ausgefuehrten Job sofort als completed quittieren (verhindert Endlosschleifen/Reboot-Loops)
                            var dupLines = new List<string> { "[INFO] Job " + currentJob.id + " wurde bereits ausgefuehrt (Duplikat uebersprungen)." };
                            if (!ReportJobCompleteToServer(currentJob.id, currentJob.packageId ?? "", currentJob.action ?? "install", true, dupLines, secret)) {
                                break;
                            }
                            Thread.Sleep(1000);
                            continue;
                        }
                        ExecuteRemoteJob(currentJob, secret);
                        Thread.Sleep(2000);
                    } else {
                        hasMoreJobs = false;
                    }
                }
            } catch (Exception ex) {
                LogError("CheckAndExecuteJobs", ex);
            } finally {
                lock (_lockObj) { _isProcessing = false; }
            }
        }

        private string BuildWindowsCveSbomJson() {
            string osCaption = "Microsoft Windows";
            string displayVer = "";
            string buildStr = "";
            string ubrStr = "";
            string arch = Environment.Is64BitOperatingSystem ? "x64" : "x86";
            string hwModel = "";

            try {
                using (var base64Key = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64)) {
                    using (var cv = base64Key.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", false)) {
                        if (cv != null) {
                            string pn = (cv.GetValue("ProductName") as string ?? "").Trim();
                            if (!string.IsNullOrEmpty(pn)) osCaption = pn;
                            displayVer = (cv.GetValue("DisplayVersion") as string ?? "").Trim();
                            if (string.IsNullOrEmpty(displayVer)) {
                                displayVer = (cv.GetValue("ReleaseId") as string ?? "").Trim();
                            }
                            buildStr = (cv.GetValue("CurrentBuild") as string ?? cv.GetValue("CurrentBuildNumber") as string ?? "").Trim();
                            object ubrObj = cv.GetValue("UBR");
                            if (ubrObj != null) ubrStr = Convert.ToString(ubrObj).Trim();
                        }
                    }
                    using (var envKey = base64Key.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", false)) {
                        if (envKey != null) {
                            string pa = (envKey.GetValue("PROCESSOR_ARCHITECTURE") as string ?? "").Trim().ToUpperInvariant();
                            if (pa.Contains("ARM64")) arch = "arm64";
                            else if (pa.Contains("64")) arch = "x64";
                        }
                    }
                    using (var biosKey = base64Key.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS", false)) {
                        if (biosKey != null) {
                            string mfg = (biosKey.GetValue("SystemManufacturer") as string ?? "").Trim();
                            string prd = (biosKey.GetValue("SystemProductName") as string ?? "").Trim();
                            hwModel = (mfg + " " + prd).Trim();
                        }
                    }
                }
            } catch {}

            int parsedBuild = 0;
            if (int.TryParse(buildStr, out parsedBuild) && parsedBuild >= 22000 && osCaption.IndexOf("Windows 10", StringComparison.OrdinalIgnoreCase) >= 0) {
                osCaption = Regex.Replace(osCaption, @"Windows\s+10", "Windows 11", RegexOptions.IgnoreCase);
            }
            if (!osCaption.StartsWith("Microsoft ", StringComparison.OrdinalIgnoreCase) && osCaption.StartsWith("Windows", StringComparison.OrdinalIgnoreCase)) {
                osCaption = "Microsoft " + osCaption;
            }
            string fullBuild = (!string.IsNullOrEmpty(buildStr) && !string.IsNullOrEmpty(ubrStr)) ? (buildStr + "." + ubrStr) : buildStr;

            var kbItems = new List<string>();
            var seenKbs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try {
                using (var searcher = new ManagementObjectSearcher("SELECT HotFixID FROM Win32_QuickFixEngineering"))
                using (var results = searcher.Get()) {
                    foreach (ManagementBaseObject qObj in results) {
                        using (qObj) {
                            if (qObj["HotFixID"] != null) {
                                string kb = qObj["HotFixID"].ToString().Trim().ToUpperInvariant();
                                if (!kb.StartsWith("KB") && Regex.IsMatch(kb, @"^\d+$")) kb = "KB" + kb;
                                if (Regex.IsMatch(kb, @"^KB\d+$") && seenKbs.Add(kb)) {
                                    kbItems.Add("\"" + EscapeJsonString(kb) + "\"");
                                }
                            }
                        }
                    }
                }
            } catch {}

            var appItems = new List<string>();
            var seenApps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            RegistryView[] views = Environment.Is64BitOperatingSystem
                ? new RegistryView[] { RegistryView.Registry64, RegistryView.Registry32 }
                : new RegistryView[] { RegistryView.Registry32 };

            for (int v = 0; v < views.Length; v++) {
                try {
                    using (var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, views[v]))
                    using (var uninst = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", false)) {
                        if (uninst == null) continue;
                        foreach (string subName in uninst.GetSubKeyNames()) {
                            if (appItems.Count >= 400) break;
                            try {
                                using (var sk = uninst.OpenSubKey(subName, false)) {
                                    if (sk == null) continue;
                                    object sysComp = sk.GetValue("SystemComponent");
                                    if (sysComp != null && Convert.ToInt32(sysComp) == 1) continue;
                                    string parentKey = (sk.GetValue("ParentKeyName") as string ?? "").Trim();
                                    if (!string.IsNullOrEmpty(parentKey)) continue;

                                    string dn = (sk.GetValue("DisplayName") as string ?? "").Trim();
                                    string dv = (sk.GetValue("DisplayVersion") as string ?? "").Trim();
                                    string pub = (sk.GetValue("Publisher") as string ?? "").Trim();
                                    if (string.IsNullOrEmpty(dn) || string.IsNullOrEmpty(dv)) continue;
                                    if (Regex.IsMatch(dn, @"^(?:Security Update|Update for Microsoft|Hotfix for|KB\d{6,})", RegexOptions.IgnoreCase)) continue;

                                    string dedupKey = dn + "|" + dv;
                                    if (!seenApps.Add(dedupKey)) continue;

                                    appItems.Add("{\"name\":\"" + EscapeJsonString(dn) + "\",\"version\":\"" + EscapeJsonString(dv) + "\",\"publisher\":\"" + EscapeJsonString(pub) + "\"}");
                                }
                            } catch {}
                        }
                    }
                } catch {}
            }

            string chocoJson = GetInstalledPackagesJson();
            if (string.IsNullOrWhiteSpace(chocoJson)) chocoJson = "[]";

            var sb = new StringBuilder(16384);
            sb.Append("{");
            sb.Append("\"host\":\"").Append(EscapeJsonString(Environment.MachineName)).Append("\",");
            sb.Append("\"platform\":\"windows\",");
            sb.Append("\"osName\":\"").Append(EscapeJsonString(osCaption)).Append("\",");
            sb.Append("\"osVersion\":\"").Append(EscapeJsonString(fullBuild)).Append("\",");
            sb.Append("\"osDisplayVersion\":\"").Append(EscapeJsonString(displayVer)).Append("\",");
            sb.Append("\"arch\":\"").Append(EscapeJsonString(arch)).Append("\",");
            sb.Append("\"hardwareModel\":\"").Append(EscapeJsonString(hwModel)).Append("\",");
            sb.Append("\"kbs\":[").Append(string.Join(",", kbItems.ToArray())).Append("],");
            sb.Append("\"chocoPackages\":").Append(chocoJson).Append(",");
            sb.Append("\"installedApps\":[").Append(string.Join(",", appItems.ToArray())).Append("]");
            sb.Append("}");
            return sb.ToString();
        }

        // =========================================================================
        // HYPER-V HYPERVISOR & FAILOVER-CLUSTER ENGINE (WMI root\virtualization\v2)
        // =========================================================================
        private sealed class HyperVVmRecord {
            public string GuidRaw = "";
            public string VmIdHex = "";
            public string Name = "";
            public ushort EnabledState = 3;
            public string Status = "stopped";
            public string StateLabel = "Off";
            public int CpuPct = 0;
            public int Vcpus = 1;
            public long RamAssignedMb = 0;
            public long RamConfiguredMb = 0;
            public bool DynamicMemory = false;
            public ulong UptimeMs = 0;
            public int Generation = 2;
            public ushort AutoStartCode = 2; // 2=Nothing, 3=StartIfRunning, 4=AlwaysStart
            public string AutoStart = "none";
            public string AutoStartLabel = "Manuell (Nichts tun)";
            public int StartDelaySec = 0;
            public string Storage = "-";
            public string StorageRootKey = "";
            public int Checkpoints = 0;
            public string Heartbeat = "-";
            public bool Clustered = false;
            public string BusyLock = "";
        }

        private static bool IsWindowsServiceRunningFast(string serviceName) {
            try {
                using (var sc = new ServiceController(serviceName)) {
                    return sc.Status == ServiceControllerStatus.Running;
                }
            } catch {
                return false;
            }
        }

        private static bool IsHyperVRoleActive() {
            return IsWindowsServiceRunningFast("vmms");
        }

        private void InvalidateMetricsCache() {
            lock (_metricsLock) {
                _lastMetricsCheck = DateTime.MinValue;
                _cachedBaseMetricsPrefix = "";
                _cachedMetricsJson = "";
            }
        }

        private static string FormatDurationShortFromMs(ulong ms) {
            if (ms < 60000UL) return ms > 0 ? "<1m" : "-";
            ulong totalSec = ms / 1000UL;
            ulong days = totalSec / 86400UL;
            ulong hours = (totalSec % 86400UL) / 3600UL;
            ulong mins = (totalSec % 3600UL) / 60UL;
            if (days > 0) return days + "d " + hours + "h";
            if (hours > 0) return hours + "h " + mins + "m";
            return Math.Max(1UL, mins) + "m";
        }

        private static int ParseCimIntervalSeconds(object rawVal) {
            if (rawVal == null) return 0;
            string s = rawVal.ToString().Trim();
            if (string.IsNullOrEmpty(s)) return 0;
            try {
                TimeSpan ts = ManagementDateTimeConverter.ToTimeSpan(s);
                if (ts.TotalSeconds >= 0 && ts.TotalSeconds <= 86400) {
                    return (int)Math.Round(ts.TotalSeconds);
                }
            } catch {}
            var m = Regex.Match(s, @"^(\d{8})(\d{2})(\d{2})(\d{2})\.");
            if (m.Success) {
                int d, h, mn, sc;
                int.TryParse(m.Groups[1].Value, out d);
                int.TryParse(m.Groups[2].Value, out h);
                int.TryParse(m.Groups[3].Value, out mn);
                int.TryParse(m.Groups[4].Value, out sc);
                return Math.Min(86400, (d * 86400) + (h * 3600) + (mn * 60) + sc);
            }
            return 0;
        }

        private static string ExtractGuidHexFromInstanceId(string instanceId) {
            if (string.IsNullOrEmpty(instanceId)) return "";
            var m = Regex.Match(instanceId, @"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})");
            return m.Success ? m.Groups[1].Value.Replace("-", "").ToLowerInvariant() : "";
        }

        private static string SummarizeHyperVStoragePath(string rawPath, out string volumeKey) {
            volumeKey = "";
            if (string.IsNullOrWhiteSpace(rawPath)) return "-";
            string p = rawPath.Trim().Trim('"');
            var mCsv = Regex.Match(p, @"^(?i)(C:\\ClusterStorage\\[^\\]+)");
            if (mCsv.Success) {
                volumeKey = mCsv.Groups[1].Value;
                string csvLeaf = Path.GetFileName(volumeKey);
                return "CSV: " + csvLeaf;
            }
            if (p.Length >= 2 && char.IsLetter(p[0]) && p[1] == ':') {
                volumeKey = char.ToUpperInvariant(p[0]) + ":";
                return volumeKey;
            }
            if (p.StartsWith(@"\\", StringComparison.Ordinal)) {
                string[] segs = p.TrimStart('\\').Split('\\');
                if (segs.Length >= 2) {
                    volumeKey = @"\\" + segs[0] + @"\" + segs[1];
                    return "SMB: " + segs[0];
                }
            }
            return p.Length > 28 ? p.Substring(0, 28) : p;
        }

        private static void QueryFailoverClusterHyperVInfo(
            out bool isCluster,
            out string clusterName,
            out int nodesOnline,
            out int nodesTotal,
            out string localNodeState,
            out HashSet<string> clusteredVmNames
        ) {
            isCluster = false;
            clusterName = "";
            nodesOnline = 1;
            nodesTotal = 1;
            localNodeState = "Standalone";
            clusteredVmNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            if (!IsWindowsServiceRunningFast("ClusSvc")) return;
            try {
                var clScope = new ManagementScope(@"\\.\root\MSCluster");
                clScope.Connect();
                using (var sCl = new ManagementObjectSearcher(clScope, new ObjectQuery("SELECT Name FROM MSCluster_Cluster")))
                using (var rCl = sCl.Get()) {
                    foreach (ManagementBaseObject o in rCl) {
                        using (o) {
                            clusterName = (o["Name"] ?? "").ToString().Trim();
                            isCluster = true;
                        }
                    }
                }
                int nTot = 0, nOn = 0;
                string myHost = Environment.MachineName;
                using (var sNd = new ManagementObjectSearcher(clScope, new ObjectQuery("SELECT Name, State FROM MSCluster_Node")))
                using (var rNd = sNd.Get()) {
                    foreach (ManagementBaseObject o in rNd) {
                        using (o) {
                            string nm = (o["Name"] ?? "").ToString().Trim();
                            int st = -1;
                            try { st = Convert.ToInt32(o["State"]); } catch {}
                            nTot++;
                            if (st == 0 || st == 2) nOn++;
                            if (string.Equals(nm, myHost, StringComparison.OrdinalIgnoreCase)) {
                                localNodeState = (st == 0) ? "Up" : ((st == 2) ? "Paused" : "Down");
                            }
                        }
                    }
                }
                if (nTot > 0) {
                    nodesTotal = nTot;
                    nodesOnline = nOn;
                    isCluster = true;
                }
                using (var sRes = new ManagementObjectSearcher(clScope, new ObjectQuery("SELECT Name, Type FROM MSCluster_Resource WHERE Type = 'Virtual Machine'")))
                using (var rRes = sRes.Get()) {
                    foreach (ManagementBaseObject o in rRes) {
                        using (o) {
                            string rName = (o["Name"] ?? "").ToString().Trim();
                            if (!string.IsNullOrEmpty(rName)) {
                                clusteredVmNames.Add(rName);
                                if (rName.StartsWith("Virtual Machine ", StringComparison.OrdinalIgnoreCase)) {
                                    clusteredVmNames.Add(rName.Substring("Virtual Machine ".Length).Trim());
                                }
                            }
                        }
                    }
                }
            } catch {}
        }

        private List<HyperVVmRecord> EnumerateLocalHyperVVms(
            out bool isCluster,
            out string clusterName,
            out int clusterNodesOnline,
            out int clusterNodesTotal,
            out string localClusterNodeState
        ) {
            HashSet<string> clusteredVmNames;
            QueryFailoverClusterHyperVInfo(out isCluster, out clusterName, out clusterNodesOnline, out clusterNodesTotal, out localClusterNodeState, out clusteredVmNames);

            var byHex = new Dictionary<string, HyperVVmRecord>(StringComparer.OrdinalIgnoreCase);
            var scope = new ManagementScope(@"\\.\root\virtualization\v2");
            scope.Connect();

            // 1. Basis-VMs aus Msvm_ComputerSystem
            using (var csSearcher = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT Name, ElementName, EnabledState, OnTimeInMilliseconds, StatusDescriptions FROM Msvm_ComputerSystem")))
            using (var csResults = csSearcher.Get()) {
                foreach (ManagementBaseObject obj in csResults) {
                    using (obj) {
                        string rawGuid = (obj["Name"] ?? "").ToString().Trim();
                        if (!Regex.IsMatch(rawGuid, @"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")) {
                            continue;
                        }
                        string hex = rawGuid.Replace("-", "").ToLowerInvariant();
                        string dispName = (obj["ElementName"] ?? rawGuid).ToString().Trim();
                        ushort enState = 3;
                        try { enState = Convert.ToUInt16(obj["EnabledState"]); } catch {}
                        ulong upMs = 0UL;
                        try { if (obj["OnTimeInMilliseconds"] != null) upMs = Convert.ToUInt64(obj["OnTimeInMilliseconds"]); } catch {}

                        string st = "stopped";
                        string stLbl = "Off";
                        string lockReason = "";
                        switch (enState) {
                            case 2: st = "running"; stLbl = "Running"; break;
                            case 3: st = "stopped"; stLbl = "Off"; break;
                            case 6:
                            case 32769: st = "saved"; stLbl = "Saved"; break;
                            case 9:
                            case 32768: st = "paused"; stLbl = "Paused"; break;
                            case 32770: st = "starting"; stLbl = "Starting"; lockReason = "starting"; break;
                            case 32771: st = "busy"; stLbl = "Snapshotting"; lockReason = "snapshot"; break;
                            case 32773: st = "busy"; stLbl = "Saving"; lockReason = "saving"; break;
                            case 32774: st = "busy"; stLbl = "Stopping"; lockReason = "stopping"; break;
                            case 32776:
                            case 32777: st = "busy"; stLbl = "Transition"; lockReason = "transition"; break;
                            default: st = "stopped"; stLbl = "State " + enState; break;
                        }

                        var descs = obj["StatusDescriptions"] as string[];
                        if (descs != null && descs.Length > 0) {
                            for (int di = 0; di < descs.Length; di++) {
                                string d = (descs[di] ?? "").Trim();
                                if (string.IsNullOrEmpty(d)) continue;
                                if (d.Equals("Operating normally", StringComparison.OrdinalIgnoreCase) || d.Equals("OK", StringComparison.OrdinalIgnoreCase)) continue;
                                if (Regex.IsMatch(d, @"(?i)(backup|backing|sicherung)")) { lockReason = "backup"; break; }
                                if (Regex.IsMatch(d, @"(?i)(migrat|moving)")) { lockReason = "migrate"; break; }
                                if (Regex.IsMatch(d, @"(?i)(snapshot|checkpoint|applying)")) { lockReason = "snapshot"; break; }
                                if (Regex.IsMatch(d, @"(?i)(saving|export|import)")) { lockReason = "saving"; break; }
                            }
                        }

                        var rec = new HyperVVmRecord {
                            GuidRaw = rawGuid.ToUpperInvariant(),
                            VmIdHex = hex,
                            Name = dispName,
                            EnabledState = enState,
                            Status = st,
                            StateLabel = stLbl,
                            UptimeMs = (enState == 2) ? upMs : 0UL,
                            Clustered = clusteredVmNames.Contains(dispName),
                            BusyLock = lockReason
                        };
                        byHex[hex] = rec;
                    }
                }
            }

            if (byHex.Count == 0) {
                return new List<HyperVVmRecord>();
            }

            // 2. Live-CPU, zugewiesener RAM & Heartbeat in einem einzigen GetSummaryInformation-Aufruf
            try {
                using (var vsmsClass = new ManagementClass(scope, new ManagementPath("Msvm_VirtualSystemManagementService"), null))
                using (var vsmsCol = vsmsClass.GetInstances()) {
                    foreach (ManagementObject vsms in vsmsCol) {
                        using (vsms) {
                            using (var inParams = vsms.GetMethodParameters("GetSummaryInformation")) {
                                inParams["SettingData"] = null;
                                inParams["RequestedInformation"] = new uint[] { 1, 2, 4, 100, 101, 103, 104, 105 };
                                using (var outParams = vsms.InvokeMethod("GetSummaryInformation", inParams, null)) {
                                    if (outParams != null && Convert.ToUInt32(outParams["ReturnValue"]) == 0) {
                                        var arr = outParams["SummaryInformation"] as ManagementBaseObject[];
                                        if (arr != null) {
                                            foreach (ManagementBaseObject si in arr) {
                                                if (si == null) continue;
                                                using (si) {
                                                    string g = (si["Name"] ?? "").ToString().Replace("-", "").ToLowerInvariant();
                                                    HyperVVmRecord rec;
                                                    if (!byHex.TryGetValue(g, out rec)) continue;
                                                    try { if (si["NumberOfProcessors"] != null) rec.Vcpus = Math.Max(1, Convert.ToInt32(si["NumberOfProcessors"])); } catch {}
                                                    try { if (si["ProcessorLoad"] != null) rec.CpuPct = Math.Max(0, Convert.ToInt32(si["ProcessorLoad"])); } catch {}
                                                    try { if (si["MemoryUsage"] != null) rec.RamAssignedMb = Math.Max(0L, Convert.ToInt64(si["MemoryUsage"])); } catch {}
                                                    try {
                                                        if (si["UpTime"] != null && rec.EnabledState == 2) {
                                                            ulong uMs = Convert.ToUInt64(si["UpTime"]);
                                                            if (uMs > 0) rec.UptimeMs = uMs;
                                                        }
                                                    } catch {}
                                                    try {
                                                        if (si["Heartbeat"] != null && rec.EnabledState == 2) {
                                                            int hb = Convert.ToInt32(si["Heartbeat"]);
                                                            rec.Heartbeat = (hb == 2) ? "OK" : ((hb == 6) ? "Fehler" : ((hb == 12 || hb == 13) ? "Kein Kontakt" : "-"));
                                                        }
                                                    } catch {}
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            break;
                        }
                    }
                }
            } catch {}

            // 3. Generation, AutomaticStartupAction, StartupDelay & Checkpoint-Zaehler aus Msvm_VirtualSystemSettingData
            try {
                using (var vssdSearcher = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT VirtualSystemIdentifier, VirtualSystemType, VirtualSystemSubType, AutomaticStartupAction, AutomaticStartupActionDelay, ConfigurationDataRoot FROM Msvm_VirtualSystemSettingData")))
                using (var vssdResults = vssdSearcher.Get()) {
                    foreach (ManagementBaseObject vssd in vssdResults) {
                        using (vssd) {
                            string vsId = (vssd["VirtualSystemIdentifier"] ?? "").ToString().Replace("-", "").ToLowerInvariant();
                            HyperVVmRecord rec;
                            if (!byHex.TryGetValue(vsId, out rec)) continue;
                            string vsType = (vssd["VirtualSystemType"] ?? "").ToString();
                            if (vsType.IndexOf("Snapshot:Realized", StringComparison.OrdinalIgnoreCase) >= 0) {
                                rec.Checkpoints++;
                            } else if (vsType.IndexOf("System:Realized", StringComparison.OrdinalIgnoreCase) >= 0) {
                                string sub = (vssd["VirtualSystemSubType"] ?? "").ToString();
                                rec.Generation = sub.EndsWith(":1", StringComparison.Ordinal) ? 1 : 2;
                                ushort asa = 2;
                                try { if (vssd["AutomaticStartupAction"] != null) asa = Convert.ToUInt16(vssd["AutomaticStartupAction"]); } catch {}
                                rec.AutoStartCode = asa;
                                if (asa == 4) {
                                    rec.AutoStart = "always";
                                    rec.AutoStartLabel = "Immer starten";
                                } else if (asa == 3) {
                                    rec.AutoStart = "if_running";
                                    rec.AutoStartLabel = "Start wenn aktiv";
                                } else {
                                    rec.AutoStart = "none";
                                    rec.AutoStartLabel = "Manuell (Nichts tun)";
                                }
                                rec.StartDelaySec = ParseCimIntervalSeconds(vssd["AutomaticStartupActionDelay"]);
                                string cfgRoot = (vssd["ConfigurationDataRoot"] ?? "").ToString().Trim();
                                if (!string.IsNullOrEmpty(cfgRoot) && rec.Storage == "-") {
                                    string vk;
                                    rec.Storage = SummarizeHyperVStoragePath(cfgRoot, out vk);
                                    if (!string.IsNullOrEmpty(vk)) rec.StorageRootKey = vk;
                                }
                            }
                        }
                    }
                }
            } catch {}

            // 4. Konfigurierter RAM & DynamicMemory aus Msvm_MemorySettingData (fuer ausgeschaltete VMs)
            try {
                using (var memSearcher = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT InstanceID, VirtualQuantity, DynamicMemoryEnabled FROM Msvm_MemorySettingData")))
                using (var memResults = memSearcher.Get()) {
                    foreach (ManagementBaseObject mo in memResults) {
                        using (mo) {
                            string instId = (mo["InstanceID"] ?? "").ToString();
                            if (instId.IndexOf("Definition", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                            string hex = ExtractGuidHexFromInstanceId(instId);
                            HyperVVmRecord rec;
                            if (string.IsNullOrEmpty(hex) || !byHex.TryGetValue(hex, out rec)) continue;
                            // Nur aktive VM-Config (keine Snapshot-Kopien ueberschreiben, falls bereits gesetzt)
                            if (rec.RamConfiguredMb <= 0) {
                                try { if (mo["VirtualQuantity"] != null) rec.RamConfiguredMb = Convert.ToInt64(mo["VirtualQuantity"]); } catch {}
                                try { if (mo["DynamicMemoryEnabled"] != null) rec.DynamicMemory = Convert.ToBoolean(mo["DynamicMemoryEnabled"]); } catch {}
                            }
                        }
                    }
                }
            } catch {}

            // 5. Primärer VHDX-Speicherort aus Msvm_StorageAllocationSettingData
            try {
                using (var stSearcher = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT InstanceID, HostResource FROM Msvm_StorageAllocationSettingData")))
                using (var stResults = stSearcher.Get()) {
                    foreach (ManagementBaseObject so in stResults) {
                        using (so) {
                            string instId = (so["InstanceID"] ?? "").ToString();
                            if (instId.IndexOf("Definition", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                            string hex = ExtractGuidHexFromInstanceId(instId);
                            HyperVVmRecord rec;
                            if (string.IsNullOrEmpty(hex) || !byHex.TryGetValue(hex, out rec)) continue;
                            var hrs = so["HostResource"] as string[];
                            if (hrs == null || hrs.Length == 0) continue;
                            string firstPath = (hrs[0] ?? "").Trim();
                            if (!Regex.IsMatch(firstPath, @"(?i)\.(vhdx|vhd|avhdx)$")) continue;
                            string vk;
                            string lbl = SummarizeHyperVStoragePath(firstPath, out vk);
                            if (!string.IsNullOrEmpty(vk)) {
                                rec.Storage = lbl;
                                rec.StorageRootKey = vk;
                            }
                        }
                    }
                }
            } catch {}

            var list = new List<HyperVVmRecord>(byHex.Values);
            list.Sort(delegate(HyperVVmRecord a, HyperVVmRecord b) {
                int ar = (a.EnabledState == 2) ? 0 : 1;
                int br = (b.EnabledState == 2) ? 0 : 1;
                if (ar != br) return ar.CompareTo(br);
                int cDelay = a.StartDelaySec.CompareTo(b.StartDelaySec);
                if (cDelay != 0) return cDelay;
                return string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase);
            });
            return list;
        }

        private string GetHyperVCockpitJsonFragment() {
            if (!IsHyperVRoleActive()) return "";
            var inv = System.Globalization.CultureInfo.InvariantCulture;
            bool isCluster;
            string clusterName;
            int clOnline, clTotal;
            string clNodeState;
            List<HyperVVmRecord> vms = EnumerateLocalHyperVVms(out isCluster, out clusterName, out clOnline, out clTotal, out clNodeState);

            int runCnt = 0;
            int clVmCnt = 0;
            var volumeKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var v in vms) {
                if (v.EnabledState == 2) runCnt++;
                if (v.Clustered) clVmCnt++;
                if (!string.IsNullOrEmpty(v.StorageRootKey)) volumeKeys.Add(v.StorageRootKey);
            }

            // Alle lokalen Fixed-Drives + erkannte CSV-Mountpoints erfassen
            foreach (var di in DriveInfo.GetDrives()) {
                try {
                    if (di.DriveType == DriveType.Fixed && di.IsReady) {
                        volumeKeys.Add(di.Name.TrimEnd('\\'));
                    }
                } catch {}
            }
            if (Directory.Exists(@"C:\ClusterStorage")) {
                try {
                    foreach (string csvDir in Directory.GetDirectories(@"C:\ClusterStorage")) {
                        volumeKeys.Add(csvDir);
                    }
                } catch {}
            }

            bool storageHealthy = true;
            var storageJsons = new List<string>();
            var storageSummaryParts = new List<string>();
            var sortedVols = new List<string>(volumeKeys);
            sortedVols.Sort(StringComparer.OrdinalIgnoreCase);

            foreach (string vk in sortedVols) {
                if (vk.StartsWith(@"\\", StringComparison.Ordinal)) continue;
                ulong freeBytes = 0, totalBytes = 0;
                string fsType = vk.StartsWith(@"C:\ClusterStorage\", StringComparison.OrdinalIgnoreCase) ? "CSV" : "NTFS";
                string dispVol = vk.StartsWith(@"C:\ClusterStorage\", StringComparison.OrdinalIgnoreCase)
                    ? ("CSV: " + Path.GetFileName(vk))
                    : vk;
                try {
                    if (vk.Length == 2 && vk[1] == ':') {
                        var di = new DriveInfo(vk.Substring(0, 1));
                        if (di.IsReady) {
                            totalBytes = (ulong)di.TotalSize;
                            freeBytes = (ulong)di.AvailableFreeSpace;
                            fsType = di.DriveFormat ?? "NTFS";
                        }
                    } else if (Directory.Exists(vk)) {
                        ulong avail, tot, totFree;
                        if (GetDiskFreeSpaceEx(vk, out avail, out tot, out totFree)) {
                            totalBytes = tot;
                            freeBytes = avail;
                        }
                    }
                } catch {}
                if (totalBytes == 0) continue;
                double totGb = Math.Round(totalBytes / (1024.0 * 1024.0 * 1024.0), 1);
                double freeGb = Math.Round(freeBytes / (1024.0 * 1024.0 * 1024.0), 1);
                double usedGb = Math.Round(Math.Max(0.0, totGb - freeGb), 1);
                double usedPct = totGb > 0 ? Math.Round((usedGb / totGb) * 100.0, 1) : 0.0;
                if (usedPct >= 92.0) storageHealthy = false;
                if (storageSummaryParts.Count < 2) {
                    storageSummaryParts.Add(string.Format(inv, "{0} {1}% ({2} GB frei)", dispVol, Math.Round(usedPct, 0), freeGb));
                }
                storageJsons.Add(string.Format(
                    inv,
                    "{{\"name\":\"{0}\",\"type\":\"{1}\",\"totalGb\":{2},\"usedGb\":{3},\"freeGb\":{4},\"usedPct\":{5}}}",
                    EscapeJsonString(dispVol),
                    EscapeJsonString(fsType),
                    totGb, usedGb, freeGb, usedPct
                ));
            }

            string stSummary = storageSummaryParts.Count > 0 ? string.Join(" • ", storageSummaryParts.ToArray()) : "Volumes OK";
            string guestsSummary = runCnt + "/" + vms.Count + " VMs aktiv";

            var vmJsons = new List<string>();
            int maxVmExport = Math.Min(vms.Count, 140);
            for (int i = 0; i < maxVmExport; i++) {
                var v = vms[i];
                long effMb = v.RamAssignedMb > 0 ? v.RamAssignedMb : v.RamConfiguredMb;
                double ramGb = Math.Round(effMb / 1024.0, 2);
                vmJsons.Add(string.Format(
                    inv,
                    "{{\"vmId\":\"{0}\",\"name\":\"{1}\",\"status\":\"{2}\",\"stateLabel\":\"{3}\",\"cpuPct\":{4},\"vcpus\":{5},\"ramMb\":{6},\"ramGb\":{7},\"dynamicMemory\":{8},\"uptime\":\"{9}\",\"generation\":{10},\"autoStart\":\"{11}\",\"autoStartLabel\":\"{12}\",\"startDelaySec\":{13},\"storage\":\"{14}\",\"checkpoints\":{15},\"heartbeat\":\"{16}\",\"clustered\":{17},\"lock\":\"{18}\"}}",
                    EscapeJsonString(v.VmIdHex),
                    EscapeJsonString(v.Name),
                    EscapeJsonString(v.Status),
                    EscapeJsonString(v.StateLabel),
                    v.CpuPct,
                    v.Vcpus,
                    effMb,
                    ramGb,
                    v.DynamicMemory ? "true" : "false",
                    EscapeJsonString(v.EnabledState == 2 ? FormatDurationShortFromMs(v.UptimeMs) : "-"),
                    v.Generation,
                    EscapeJsonString(v.AutoStart),
                    EscapeJsonString(v.AutoStartLabel),
                    v.StartDelaySec,
                    EscapeJsonString(v.Storage),
                    v.Checkpoints,
                    EscapeJsonString(v.Heartbeat),
                    v.Clustered ? "true" : "false",
                    EscapeJsonString(v.BusyLock)
                ));
            }

            string clJson = string.Format(
                inv,
                "{{\"isCluster\":{0},\"clusterName\":\"{1}\",\"nodesOnline\":{2},\"nodesTotal\":{3},\"localNodeState\":\"{4}\",\"clusteredVmCount\":{5}}}",
                isCluster ? "true" : "false",
                EscapeJsonString(isCluster ? (string.IsNullOrEmpty(clusterName) ? "Failover-Cluster" : clusterName) : "Standalone"),
                clOnline,
                clTotal,
                EscapeJsonString(clNodeState),
                clVmCnt
            );

            return string.Format(
                inv,
                ",\"isHyperV\":true,\"hvGuests\":\"{0}\",\"hvStorageHealthy\":{1},\"hvStorageSummary\":\"{2}\",\"hvCluster\":{3},\"hvVmsTotal\":{4},\"hvVms\":[{5}],\"hvStorages\":[{6}]",
                EscapeJsonString(guestsSummary),
                storageHealthy ? "true" : "false",
                EscapeJsonString(stSummary),
                clJson,
                vms.Count,
                string.Join(",", vmJsons.ToArray()),
                string.Join(",", storageJsons.ToArray())
            );
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetDiskFreeSpaceEx(
            string lpDirectoryName,
            out ulong lpFreeBytesAvailable,
            out ulong lpTotalNumberOfBytes,
            out ulong lpTotalNumberOfFreeBytes
        );

        private static string FormatHyperVJobStartMessage(string pkgLower, string jid) {
            if (pkgLower == "hv_refresh") return "\uD83D\uDFE6 Hyper-V & VM-Status wird aktualisiert (Job #" + jid + ")";
            if (pkgLower == "hv_all_shutdown") return "\uD83D\uDFE6 Hyper-V: Geordnetes Herunterfahren aller VMs gestartet (Job #" + jid + ")";
            if (pkgLower == "hv_maint_reboot") return "\uD83D\uDFE6 Hyper-V Wartungs-Neustart gestartet (VMs werden sauber gestoppt, Job #" + jid + ")";
            if (pkgLower == "hv_cluster_drain") return "\uD83D\uDFE6 Hyper-V Failover-Cluster: Node-Drain (Live-Migration) gestartet (Job #" + jid + ")";
            if (pkgLower == "hv_cluster_resume") return "\uD83D\uDFE6 Hyper-V Failover-Cluster: Node wird wieder aktiviert (Job #" + jid + ")";
            var m = Regex.Match(pkgLower, @"^hv_guest_(start|shutdown|reboot|save|stop|checkpoint)_([0-9a-f]{32})$");
            if (m.Success) {
                string op = m.Groups[1].Value;
                string shortId = m.Groups[2].Value.Substring(0, 8);
                string verb = op == "start" ? "wird gestartet" : (op == "shutdown" ? "wird heruntergefahren" : (op == "reboot" ? "wird neu gestartet" : (op == "save" ? "Status wird gespeichert" : (op == "stop" ? "wird hart ausgeschaltet" : "Checkpoint wird erstellt"))));
                return "\uD83D\uDFE6 Hyper-V VM (" + shortId + "): " + verb + " (Job #" + jid + ")";
            }
            return "\uD83D\uDFE6 Hyper-V-Auftrag '" + pkgLower + "' gestartet (Job #" + jid + ")";
        }

        private static string FormatHyperVJobCompletionMessage(string pkgLower, bool ok) {
            if (pkgLower == "hv_refresh") return ok ? "\uD83D\uDFE6 Hyper-V & VM-Status aktualisiert" : "\u274C Hyper-V Status-Aktualisierung fehlgeschlagen";
            if (pkgLower == "hv_all_shutdown") return ok ? "\uD83D\uDFE6 Hyper-V: Alle VMs wurden geordnet heruntergefahren" : "\u274C Hyper-V: Herunterfahren aller VMs fehlgeschlagen";
            if (pkgLower == "hv_maint_reboot") return ok ? "\uD83D\uDFE6 Hyper-V Wartungs-Neustart eingeleitet (alle VMs sauber gestoppt)" : "\u274C Hyper-V Wartungs-Neustart abgebrochen (Sicherheits-Stopp)";
            if (pkgLower == "hv_cluster_drain") return ok ? "\uD83D\uDFE6 Hyper-V Cluster-Node erfolgreich geleert (Live-Drain)" : "\u274C Hyper-V Cluster-Node-Drain fehlgeschlagen";
            if (pkgLower == "hv_cluster_resume") return ok ? "\uD83D\uDFE6 Hyper-V Cluster-Node wieder aktiv" : "\u274C Hyper-V Cluster-Node-Aktivierung fehlgeschlagen";
            var m = Regex.Match(pkgLower, @"^hv_guest_(start|shutdown|reboot|save|stop|checkpoint)_([0-9a-f]{32})$");
            if (m.Success) {
                string op = m.Groups[1].Value;
                string shortId = m.Groups[2].Value.Substring(0, 8);
                if (!ok) return "\u274C Hyper-V Aktion (" + op + ") f\u00FCr VM " + shortId + " fehlgeschlagen";
                string verb = op == "start" ? "gestartet" : (op == "shutdown" ? "heruntergefahren" : (op == "reboot" ? "neu gestartet" : (op == "save" ? "gespeichert (Saved)" : (op == "stop" ? "ausgeschaltet" : "gesichert (Checkpoint)"))));
                return "\uD83D\uDFE6 Hyper-V VM (" + shortId + ") erfolgreich " + verb;
            }
            return ok ? "\uD83D\uDFE6 Hyper-V-Auftrag erfolgreich abgeschlossen" : "\u274C Hyper-V-Auftrag fehlgeschlagen";
        }

        private static bool WaitForHyperVWmiJob(ManagementScope scope, ManagementBaseObject outParams, int timeoutSec, out string errMsg) {
            errMsg = "";
            if (outParams == null) {
                errMsg = "Keine WMI-Antwort erhalten.";
                return false;
            }
            uint ret = Convert.ToUInt32(outParams["ReturnValue"]);
            if (ret == 0) return true;
            if (ret != 4096) {
                errMsg = "Hyper-V WMI Fehlercode: " + ret;
                return false;
            }
            string jobPath = (outParams["Job"] ?? "").ToString();
            if (string.IsNullOrEmpty(jobPath)) return true;

            DateTime deadline = DateTime.UtcNow.AddSeconds(timeoutSec);
            while (DateTime.UtcNow < deadline) {
                try {
                    using (var jobObj = new ManagementObject(scope, new ManagementPath(jobPath), null)) {
                        jobObj.Get();
                        ushort jState = Convert.ToUInt16(jobObj["JobState"]);
                        if (jState == 7) return true; // Completed
                        if (jState >= 8) {
                            string ed = (jobObj["ErrorDescription"] ?? "").ToString().Trim();
                            string ec = (jobObj["ErrorCode"] ?? "").ToString().Trim();
                            errMsg = "Hyper-V Task fehlgeschlagen (State=" + jState + ", Code=" + ec + "): " + ed;
                            return false;
                        }
                    }
                } catch (Exception ex) {
                    errMsg = ex.Message;
                    return false;
                }
                Thread.Sleep(1000);
            }
            errMsg = "Zeitueberschreitung (" + timeoutSec + "s) beim Warten auf Hyper-V-Hintergrundtask (Task laeuft in Hyper-V weiter).";
            return false;
        }

        private static ManagementObject FindHyperVVmWmiObjectByHex(ManagementScope scope, string vmIdHex, out string dispName, out ushort enabledState) {
            dispName = vmIdHex;
            enabledState = 0;
            using (var searcher = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT Name, ElementName, EnabledState FROM Msvm_ComputerSystem")))
            using (var res = searcher.Get()) {
                foreach (ManagementObject mo in res) {
                    string rawName = (mo["Name"] ?? "").ToString().Trim();
                    string cleanHex = rawName.Replace("-", "").ToLowerInvariant();
                    if (cleanHex.Length == 32 && string.Equals(cleanHex, vmIdHex, StringComparison.OrdinalIgnoreCase)) {
                        dispName = (mo["ElementName"] ?? rawName).ToString().Trim();
                        try { enabledState = Convert.ToUInt16(mo["EnabledState"]); } catch {}
                        return mo;
                    }
                    mo.Dispose();
                }
            }
            return null;
        }

        private static ushort GetHyperVVmLiveEnabledState(ManagementScope scope, string guidRaw) {
            using (var searcher = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT EnabledState FROM Msvm_ComputerSystem WHERE Name = '" + guidRaw.Replace("'", "") + "'")))
            using (var res = searcher.Get()) {
                foreach (ManagementBaseObject mo in res) {
                    using (mo) {
                        return Convert.ToUInt16(mo["EnabledState"]);
                    }
                }
            }
            return 0;
        }

        private static bool ShutdownSingleHyperVVmGraceful(ManagementScope scope, string guidRaw, string vmName, int timeoutSec, out string logMsg) {
            ushort curState = GetHyperVVmLiveEnabledState(scope, guidRaw);
            if (curState == 3) {
                logMsg = "VM '" + vmName + "' ist bereits ausgeschaltet (Off).";
                return true;
            }
            if (curState == 6 || curState == 32769) {
                logMsg = "VM '" + vmName + "' befindet sich im gespeicherten Zustand (Saved) – kein Shutdown noetig.";
                return true;
            }

            uint initRet = 99999;
            bool foundComp = false;
            using (var scSearcher = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM Msvm_ShutdownComponent WHERE SystemName = '" + guidRaw.Replace("'", "") + "'")))
            using (var scRes = scSearcher.Get()) {
                foreach (ManagementObject scObj in scRes) {
                    using (scObj) {
                        foundComp = true;
                        using (var inP = scObj.GetMethodParameters("InitiateShutdown")) {
                            inP["Force"] = true;
                            inP["Reason"] = "Geplante IT-Wartung (CRMM)";
                            using (var outP = scObj.InvokeMethod("InitiateShutdown", inP, null)) {
                                if (outP != null) initRet = Convert.ToUInt32(outP["ReturnValue"]);
                            }
                        }
                        break;
                    }
                }
            }

            if (!foundComp) {
                logMsg = "FEHLER bei VM '" + vmName + "': Hyper-V Shutdown-Integrationsdienst nicht gefunden.";
                return false;
            }
            if (initRet != 0 && initRet != 4096) {
                logMsg = "FEHLER bei VM '" + vmName + "': Gast-Herunterfahren durch Integrationsdienst abgelehnt (Code " + initRet + " – Gast-Integrationsdienste pruefen!).";
                return false;
            }

            DateTime deadline = DateTime.UtcNow.AddSeconds(timeoutSec);
            while (DateTime.UtcNow < deadline) {
                ushort st = GetHyperVVmLiveEnabledState(scope, guidRaw);
                if (st == 3) {
                    logMsg = "VM '" + vmName + "' sauber ueber Hyper-V Integrationsdienst heruntergefahren (Off).";
                    return true;
                }
                Thread.Sleep(2000);
            }
            logMsg = "TIMEOUT bei VM '" + vmName + "': Gast ist nach " + timeoutSec + "s noch aktiv (State=" + GetHyperVVmLiveEnabledState(scope, guidRaw) + ").";
            return false;
        }

        private static bool RequestHyperVVmStateChange(ManagementScope scope, ManagementObject vmObj, string guidRaw, ushort targetState, int timeoutSec, out string errMsg) {
            errMsg = "";
            using (var inP = vmObj.GetMethodParameters("RequestStateChange")) {
                inP["RequestedState"] = targetState;
                using (var outP = vmObj.InvokeMethod("RequestStateChange", inP, null)) {
                    if (!WaitForHyperVWmiJob(scope, outP, timeoutSec, out errMsg)) {
                        return false;
                    }
                }
            }
            DateTime deadline = DateTime.UtcNow.AddSeconds(30);
            while (DateTime.UtcNow < deadline) {
                ushort live = GetHyperVVmLiveEnabledState(scope, guidRaw);
                if (live == targetState || (targetState == 32769 && live == 6)) return true;
                Thread.Sleep(1000);
            }
            return true;
        }

        private static bool CreateAndPruneHyperVCheckpoint(ManagementScope scope, ManagementObject vmObj, string guidRaw, string vmName, int keepCount, out string logMsg) {
            string snapName = "RMM_PrePatch_" + DateTime.Now.ToString("yyyyMMdd_HHmmss");
            using (var snapSvcClass = new ManagementClass(scope, new ManagementPath("Msvm_VirtualSystemSnapshotService"), null))
            using (var snapSvcCol = snapSvcClass.GetInstances()) {
                foreach (ManagementObject snapSvc in snapSvcCol) {
                    using (snapSvc) {
                        string createdSnapPath = "";
                        using (var inP = snapSvc.GetMethodParameters("CreateSnapshot")) {
                            inP["AffectedSystem"] = vmObj.Path.Path;
                            inP["SnapshotSettings"] = "";
                            inP["SnapshotType"] = (ushort)32768;
                            using (var outP = snapSvc.InvokeMethod("CreateSnapshot", inP, null)) {
                                string wErr;
                                if (!WaitForHyperVWmiJob(scope, outP, 600, out wErr)) {
                                    logMsg = "Checkpoint fuer '" + vmName + "' fehlgeschlagen: " + wErr;
                                    return false;
                                }
                                if (outP["ResultingSnapshot"] != null) {
                                    createdSnapPath = outP["ResultingSnapshot"].ToString();
                                } else if (outP["Job"] != null) {
                                    try {
                                        using (var jObj = new ManagementObject(scope, new ManagementPath(outP["Job"].ToString()), null))
                                        using (var rel = jObj.GetRelated("Msvm_VirtualSystemSettingData")) {
                                            foreach (ManagementObject ro in rel) {
                                                using (ro) { createdSnapPath = ro.Path.Path; break; }
                                            }
                                        }
                                    } catch {}
                                }
                            }
                        }

                        // Checkpoint auf RMM_PrePatch_yyyyMMdd_HHmmss umbenennen
                        if (!string.IsNullOrEmpty(createdSnapPath)) {
                            try {
                                using (var snapSetting = new ManagementObject(scope, new ManagementPath(createdSnapPath), null)) {
                                    snapSetting.Get();
                                    snapSetting["ElementName"] = snapName;
                                    string embeddedCim = snapSetting.GetText(TextFormat.CimDtd20);
                                    using (var vsmsClass = new ManagementClass(scope, new ManagementPath("Msvm_VirtualSystemManagementService"), null))
                                    using (var vsmsCol = vsmsClass.GetInstances()) {
                                        foreach (ManagementObject vsms in vsmsCol) {
                                            using (vsms)
                                            using (var modIn = vsms.GetMethodParameters("ModifySystemSettings")) {
                                                modIn["SystemSettings"] = embeddedCim;
                                                using (var modOut = vsms.InvokeMethod("ModifySystemSettings", modIn, null)) {
                                                    string ign;
                                                    WaitForHyperVWmiJob(scope, modOut, 60, out ign);
                                                }
                                                break;
                                            }
                                        }
                                    }
                                }
                            } catch {}
                        }

                        // Auto-Retention: Aeltere RMM_PrePatch_*-Checkpoints bereinigen (manuelle Checkpoints bleiben unberuehrt!)
                        int prunedCnt = 0;
                        try {
                            var rmmSnaps = new List<KeyValuePair<string, string>>();
                            using (var sSearch = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT ElementName, VirtualSystemType FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemIdentifier = '" + guidRaw.Replace("'", "") + "'")))
                            using (var sRes = sSearch.Get()) {
                                foreach (ManagementObject so in sRes) {
                                    using (so) {
                                        string vst = (so["VirtualSystemType"] ?? "").ToString();
                                        if (vst.IndexOf("Snapshot:Realized", StringComparison.OrdinalIgnoreCase) < 0) continue;
                                        string elName = (so["ElementName"] ?? "").ToString().Trim();
                                        if (Regex.IsMatch(elName, @"^RMM_PrePatch_\d{8}_\d{6}$")) {
                                            rmmSnaps.Add(new KeyValuePair<string, string>(elName, so.Path.Path));
                                        }
                                    }
                                }
                            }
                            rmmSnaps.Sort((a, b) => string.Compare(a.Key, b.Key, StringComparison.Ordinal));
                            if (rmmSnaps.Count > keepCount) {
                                int delCount = rmmSnaps.Count - keepCount;
                                for (int i = 0; i < delCount; i++) {
                                    using (var delIn = snapSvc.GetMethodParameters("DestroySnapshot")) {
                                        delIn["Snapshot"] = rmmSnaps[i].Value;
                                        using (var delOut = snapSvc.InvokeMethod("DestroySnapshot", delIn, null)) {
                                            string ign;
                                            if (WaitForHyperVWmiJob(scope, delOut, 300, out ign)) prunedCnt++;
                                        }
                                    }
                                }
                            }
                        } catch {}

                        logMsg = "Checkpoint '" + snapName + "' fuer VM '" + vmName + "' erstellt." +
                            (prunedCnt > 0 ? (" (Auto-Retention: " + prunedCnt + " aeltere RMM-Checkpoints bereinigt)") : "");
                        return true;
                    }
                }
            }
            logMsg = "Hyper-V SnapshotService nicht verfuegbar.";
            return false;
        }

        private void SavePostBootHyperVStartIfRunningList(List<HyperVVmRecord> runningVms) {
            try {
                EnsureSecureDataDirectory();
                string markerPath = Path.Combine(DataDir, PostRebootHvAutostartMarkerFile);
                var lines = new List<string>();
                lines.Add(GetCurrentBootTimeUtcSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture));
                foreach (var v in runningVms) {
                    // STRIKTE REGEL: Nur lokale (nicht-geclusterte) VMs vormerken, die in Hyper-V explizit auf 'StartIfRunning' (3) oder 'AlwaysStart' (4) konfiguriert sind!
                    // VMs mit AutomaticStartupAction == 2 ('Nothing' / 'Nichts tun') werden NIEMALS automatisch gestartet; geclusterte HA-VMs steuert ClusSvc.
                    if (!v.Clustered && (v.AutoStartCode == 3 || v.AutoStartCode == 4)) {
                        lines.Add(v.VmIdHex + "|" + v.StartDelaySec + "|" + v.Name);
                    }
                }
                if (lines.Count <= 1) {
                    if (File.Exists(markerPath)) File.Delete(markerPath);
                    return;
                }
                File.WriteAllLines(markerPath, lines.ToArray(), new UTF8Encoding(false));
            } catch (Exception ex) {
                LogError("SavePostBootHyperVStartIfRunningList", ex);
            }
        }

        private void ClearPostBootHyperVStartIfRunningList() {
            try {
                string markerPath = Path.Combine(DataDir, PostRebootHvAutostartMarkerFile);
                if (File.Exists(markerPath)) File.Delete(markerPath);
            } catch {}
        }

        private void RunPostBootHyperVAutostartIfDue(CancellationToken token) {
            try {
                string markerPath = Path.Combine(DataDir, PostRebootHvAutostartMarkerFile);
                if (!File.Exists(markerPath)) return;

                string[] lines = File.ReadAllLines(markerPath, Encoding.UTF8);
                if (lines == null || lines.Length <= 1) {
                    ClearPostBootHyperVStartIfRunningList();
                    return;
                }

                long savedBootSec = 0L;
                long.TryParse((lines[0] ?? "").Trim(), out savedBootSec);
                long curBootSec = GetCurrentBootTimeUtcSeconds();
                if (savedBootSec > 0L && curBootSec > 0L && curBootSec <= savedBootSec + 45L) {
                    return; // Kein echter OS-Reboot (nur Dienst-Neustart)
                }

                // Warte bis zu 90s auf Start des Hyper-V vmms-Dienstes + 15s Initialisierungsfenster
                DateTime waitDeadline = DateTime.UtcNow.AddSeconds(90);
                while (DateTime.UtcNow < waitDeadline && !IsHyperVRoleActive()) {
                    if (token.IsCancellationRequested) return;
                    Thread.Sleep(3000);
                }
                if (token.IsCancellationRequested || !IsHyperVRoleActive()) return;
                if (token.WaitHandle.WaitOne(15000)) return;

                var entries = new List<Tuple<string, int, string>>();
                for (int i = 1; i < lines.Length; i++) {
                    string[] pts = (lines[i] ?? "").Split(new char[] { '|' }, 3);
                    if (pts.Length >= 2 && Regex.IsMatch(pts[0].Trim(), @"^[0-9a-f]{32}$")) {
                        int dSec = 0;
                        int.TryParse(pts[1].Trim(), out dSec);
                        entries.Add(Tuple.Create(pts[0].Trim(), Math.Max(0, dSec), pts.Length >= 3 ? pts[2] : pts[0]));
                    }
                }
                // Aufsteigend nach StartupDelay (0s Domain-Controller zuerst, danach SQL/App-Server!)
                entries.Sort((a, b) => a.Item2.CompareTo(b.Item2));

                bool isCl; string clNm; int clOn, clTot; string clSt;
                var liveVms = EnumerateLocalHyperVVms(out isCl, out clNm, out clOn, out clTot, out clSt);
                var liveByHex = new Dictionary<string, HyperVVmRecord>(StringComparer.OrdinalIgnoreCase);
                foreach (var lv in liveVms) liveByHex[lv.VmIdHex] = lv;

                var scope = new ManagementScope(@"\\.\root\virtualization\v2");
                scope.Connect();
                DateTime bootBase = DateTime.UtcNow;
                int startedCount = 0;

                foreach (var item in entries) {
                    if (token.IsCancellationRequested) return;
                    HyperVVmRecord curRec;
                    if (!liveByHex.TryGetValue(item.Item1, out curRec)) continue;
                    // Erneut strikt pruefen: Steht die VM in Hyper-V auf 'Nothing' (2) oder unterliegt ClusSvc, niemals lokal starten!
                    if (curRec.Clustered || (curRec.AutoStartCode != 3 && curRec.AutoStartCode != 4)) continue;

                    int elapsedSec = (int)(DateTime.UtcNow - bootBase).TotalSeconds;
                    if (item.Item2 > elapsedSec) {
                        int waitMs = Math.Min(300000, (item.Item2 - elapsedSec) * 1000);
                        if (waitMs > 0 && token.WaitHandle.WaitOne(waitMs)) return;
                    }

                    string dName;
                    ushort curSt;
                    using (var vmObj = FindHyperVVmWmiObjectByHex(scope, item.Item1, out dName, out curSt)) {
                        if (vmObj != null && curSt != 2 && curSt != 32770) {
                            string err;
                            if (RequestHyperVVmStateChange(scope, vmObj, curRec.GuidRaw, 2, 120, out err)) {
                                startedCount++;
                            }
                        }
                    }
                }

                ClearPostBootHyperVStartIfRunningList();
                InvalidateMetricsCache();
                if (startedCount > 0) {
                    ReportToDashboard("\uD83D\uDFE6 Hyper-V Autostart nach Wartungs-Reboot abgeschlossen (" + startedCount + " hinterlegte VMs gestartet)");
                }
            } catch (Exception ex) {
                LogError("RunPostBootHyperVAutostartIfDue", ex);
            }
        }

        private void PingJobKeepAliveLoop(string secret, CancellationToken token) {
            while (!token.WaitHandle.WaitOne(15000)) {
                try {
                    using (var wc = new WebClient()) {
                        wc.Encoding = Encoding.UTF8;
                        if (!string.IsNullOrEmpty(secret)) wc.Headers.Add("X-Host-Secret", secret);
                        wc.DownloadString(ServerEndpoint + "/jobs.aspx?host=" + Uri.EscapeDataString(Environment.MachineName) + "&term_only=1");
                    }
                } catch {}
            }
        }

        private void ExecuteRemoteHyperVJob(DeploymentJob job, string secret) {
            string pkgRaw = (job.packageId ?? "").Trim();
            string pkgLower = pkgRaw.ToLowerInvariant();
            string act = string.IsNullOrWhiteSpace(job.action) ? "install" : job.action.Trim();
            var logs = new List<string>();
            MarkJobExecuted(job.id);

            if (!IsHyperVRoleActive()) {
                logs.Add("[FEHLER] Der Hyper-V Dienst (vmms) ist auf diesem Windows-System nicht installiert oder nicht aktiv.");
                ReportJobCompleteToServer(job.id, pkgRaw, act, false, logs, secret);
                WriteJobDebugLog(job.id, 1, logs);
                return;
            }

            using (var keepCts = new CancellationTokenSource()) {
                CancellationToken kt = keepCts.Token;
                Task.Factory.StartNew(delegate { PingJobKeepAliveLoop(secret, kt); }, TaskCreationOptions.LongRunning);
                try {
                    if (pkgLower == "hv_refresh") {
                        InvalidateMetricsCache();
                        ReportToDashboard("\uD83D\uDFE6 Hyper-V & VM-Status aktualisiert");
                        logs.Add("Hyper-V Inventar auf '" + Environment.MachineName + "' aktualisiert.");
                        ReportJobCompleteToServer(job.id, pkgRaw, act, true, logs, secret);
                        WriteJobDebugLog(job.id, 0, logs);
                        return;
                    }

                    if (pkgLower == "hv_cluster_drain" || pkgLower == "hv_cluster_resume") {
                        bool isDrain = (pkgLower == "hv_cluster_drain");
                        string psCmd = isDrain
                            ? "Import-Module FailoverClusters -ErrorAction Stop; Suspend-ClusterNode -Drain -Wait -ErrorAction Stop | Out-String"
                            : "Import-Module FailoverClusters -ErrorAction Stop; Resume-ClusterNode -Failback NoFailback -ErrorAction Stop | Out-String";
                        var psiCl = new ProcessStartInfo {
                            FileName = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                            Arguments = "-NonInteractive -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + ToBase64EncodedCommand(psCmd),
                            StandardOutputEncoding = Encoding.UTF8
                        };
                        int clExit;
                        bool ranOk = RunProcessWithTimeout(psiCl, 1800000, logs, null, false, out clExit) && clExit == 0;
                        InvalidateMetricsCache();
                        ReportToDashboard(FormatHyperVJobCompletionMessage(pkgLower, ranOk));
                        ReportJobCompleteToServer(job.id, pkgRaw, act, ranOk, logs, secret);
                        WriteJobDebugLog(job.id, ranOk ? 0 : 1, logs);
                        return;
                    }

                    var mGuest = Regex.Match(pkgLower, @"^hv_guest_(start|shutdown|reboot|save|stop|checkpoint)_([0-9a-f]{32})$");
                    if (mGuest.Success) {
                        string op = mGuest.Groups[1].Value;
                        string vmHex = mGuest.Groups[2].Value;

                        bool isCl; string clNm; int clOn, clTot; string clSt;
                        var curVms = EnumerateLocalHyperVVms(out isCl, out clNm, out clOn, out clTot, out clSt);
                        HyperVVmRecord rec = curVms.Find(v => string.Equals(v.VmIdHex, vmHex, StringComparison.OrdinalIgnoreCase));

                        var scope = new ManagementScope(@"\\.\root\virtualization\v2");
                        scope.Connect();
                        string vmName;
                        ushort curState;
                        using (var vmObj = FindHyperVVmWmiObjectByHex(scope, vmHex, out vmName, out curState)) {
                            if (vmObj == null) {
                                logs.Add("[FEHLER] Hyper-V VM mit ID '" + vmHex + "' wurde auf '" + Environment.MachineName + "' nicht gefunden.");
                                ReportToDashboard(FormatHyperVJobCompletionMessage(pkgLower, false));
                                ReportJobCompleteToServer(job.id, pkgRaw, act, false, logs, secret);
                                WriteJobDebugLog(job.id, 1, logs);
                                return;
                            }

                            string guidRaw = (vmObj["Name"] ?? "").ToString().Trim();
                            string activeLock = rec != null ? rec.BusyLock : "";
                            bool okOp = false;
                            string msgOp = "";

                            if (!string.IsNullOrEmpty(activeLock) && (op == "stop" || op == "shutdown" || op == "reboot" || op == "save")) {
                                okOp = false;
                                msgOp = "[SPERRSCHUTZ] Aktion '" + op + "' fuer VM '" + vmName + "' verweigert: Aktive Hyper-V Operation laeuft (lock=" + activeLock + ").";
                            } else if (op == "start") {
                                if (curState == 2) {
                                    okOp = true;
                                    msgOp = "VM '" + vmName + "' laeuft bereits.";
                                } else {
                                    okOp = RequestHyperVVmStateChange(scope, vmObj, guidRaw, 2, 180, out msgOp);
                                    if (okOp) msgOp = "VM '" + vmName + "' erfolgreich gestartet.";
                                }
                            } else if (op == "shutdown") {
                                okOp = ShutdownSingleHyperVVmGraceful(scope, guidRaw, vmName, 240, out msgOp);
                            } else if (op == "reboot") {
                                string sdMsg;
                                if (!ShutdownSingleHyperVVmGraceful(scope, guidRaw, vmName, 240, out sdMsg)) {
                                    okOp = false;
                                    msgOp = sdMsg;
                                } else {
                                    Thread.Sleep(2000);
                                    string stErr;
                                    okOp = RequestHyperVVmStateChange(scope, vmObj, guidRaw, 2, 180, out stErr);
                                    msgOp = okOp ? (sdMsg + "\nVM '" + vmName + "' anschliessend sauber neu gestartet.") : ("Shutdown OK, aber Start fehlgeschlagen: " + stErr);
                                }
                            } else if (op == "save") {
                                okOp = RequestHyperVVmStateChange(scope, vmObj, guidRaw, 32769, 300, out msgOp);
                                if (okOp) msgOp = "Zustand von VM '" + vmName + "' erfolgreich gespeichert (Saved).";
                            } else if (op == "stop") {
                                okOp = RequestHyperVVmStateChange(scope, vmObj, guidRaw, 3, 90, out msgOp);
                                if (okOp) msgOp = "VM '" + vmName + "' hart ausgeschaltet (Turn Off).";
                            } else if (op == "checkpoint") {
                                okOp = CreateAndPruneHyperVCheckpoint(scope, vmObj, guidRaw, vmName, 3, out msgOp);
                            }

                            logs.Add(msgOp);
                            InvalidateMetricsCache();
                            string verbDe = op == "start" ? "gestartet" : (op == "shutdown" ? "heruntergefahren" : (op == "reboot" ? "neu gestartet" : (op == "save" ? "gespeichert" : (op == "stop" ? "hart gestoppt" : "gesichert (Checkpoint)"))));
                            ReportToDashboard((okOp ? "\uD83D\uDFE6 " : "\u274C ") + "Hyper-V VM '" + vmName + "' " + verbDe + ": " + (okOp ? "erfolgreich" : "fehlgeschlagen"));
                            ReportJobCompleteToServer(job.id, pkgRaw, act, okOp, logs, secret);
                            WriteJobDebugLog(job.id, okOp ? 0 : 1, logs);
                            return;
                        }
                    }

                    if (pkgLower == "hv_all_shutdown" || pkgLower == "hv_maint_reboot") {
                        bool doHostReboot = (pkgLower == "hv_maint_reboot");
                        bool isCl; string clNm; int clOn, clTot; string clSt;
                        var allVms = EnumerateLocalHyperVVms(out isCl, out clNm, out clOn, out clTot, out clSt);

                        // 1. Vorab-Sperrpruefung ueber ALLE VMs (Backup/Migration/Snapshot) BEVOR VM #1 gestoppt wird!
                        var lockedVms = allVms.FindAll(v => !string.IsNullOrEmpty(v.BusyLock));
                        if (lockedVms.Count > 0) {
                            var lkNames = new List<string>();
                            foreach (var lv in lockedVms) lkNames.Add(lv.Name + " (" + lv.BusyLock + ")");
                            logs.Add("[VORAB-SPERRSCHUTZ] Abbruch VOR dem Herunterfahren (0 VMs gestoppt): Aktive Backup-/Migrations-/Snapshot-Operation auf -> " + string.Join(", ", lkNames.ToArray()));
                            InvalidateMetricsCache();
                            ReportToDashboard(FormatHyperVJobCompletionMessage(pkgLower, false));
                            ReportJobCompleteToServer(job.id, pkgRaw, act, false, logs, secret);
                            WriteJobDebugLog(job.id, 1, logs);
                            return;
                        }

                        // 2. Bei Failover-Cluster mit aktiven HA-Rollen & Online-Peers: vor lokalem Stopp auf Live-Drain hinweisen!
                        var runningClustered = allVms.FindAll(v => v.EnabledState == 2 && v.Clustered);
                        if (doHostReboot && isCl && clOn >= 2 && runningClustered.Count > 0) {
                            logs.Add("[FAILOVER-CLUSTER-SCHUTZ] Auf diesem Cluster-Node laufen " + runningClustered.Count + " geclusterte HA-VM(s). Bitte im Hyper-V Cockpit zuerst 'Cluster-Node leeren (Live-Drain)' ausfuehren, damit die HA-VMs ohne Downtime auf Peer-Nodes verschoben werden!");
                            InvalidateMetricsCache();
                            ReportToDashboard("\u274C Hyper-V Wartungs-Neustart abgebrochen (bitte Cluster-Node zuerst per Live-Drain leeren)");
                            ReportJobCompleteToServer(job.id, pkgRaw, act, false, logs, secret);
                            WriteJobDebugLog(job.id, 1, logs);
                            return;
                        }

                        var runningVms = allVms.FindAll(v => v.EnabledState == 2);
                        // Umgekehrte StartupDelay-Reihenfolge: Applikations-/Terminal-/SQL-Server (hoher Delay) zuerst,
                        // Domain-Controller / Basis-Infrastruktur (Delay 0s) ganz ZULETZT!
                        runningVms.Sort((a, b) => {
                            int cmp = b.StartDelaySec.CompareTo(a.StartDelaySec);
                            return cmp != 0 ? cmp : string.Compare(b.Name, a.Name, StringComparison.OrdinalIgnoreCase);
                        });

                        if (doHostReboot) {
                            SavePostBootHyperVStartIfRunningList(runningVms);
                            foreach (var rv in runningVms) {
                                if (rv.AutoStartCode == 2) {
                                    logs.Add("[HINWEIS] VM '" + rv.Name + "' ist in Hyper-V auf 'Nichts tun' konfiguriert und wird nach dem Reboot strikt NICHT automatisch gestartet.");
                                }
                            }
                        }

                        var scope = new ManagementScope(@"\\.\root\virtualization\v2");
                        scope.Connect();
                        var failedNames = new List<string>();

                        if (runningVms.Count == 0) {
                            logs.Add("Keine laufenden Hyper-V VMs auf '" + Environment.MachineName + "' aktiv.");
                        } else {
                            logs.Add("Starte geordnetes Herunterfahren von " + runningVms.Count + " Hyper-V VM(s) in umgekehrter Start-Verzoegerung...");
                            foreach (var rv in runningVms) {
                                logs.Add("-> Fahre VM '" + rv.Name + "' (Start-Delay: " + rv.StartDelaySec + "s, AutoStart: " + rv.AutoStartLabel + ") sauber herunter...");
                                string sdLog;
                                if (!ShutdownSingleHyperVVmGraceful(scope, rv.GuidRaw, rv.Name, 240, out sdLog)) {
                                    failedNames.Add(rv.Name);
                                }
                                logs.Add("   " + sdLog);
                            }
                        }

                        if (failedNames.Count > 0) {
                            if (doHostReboot) ClearPostBootHyperVStartIfRunningList();
                            logs.Add("[SICHERHEITS-STOPP] Folgende VMs konnten nicht sauber heruntergefahren werden: " + string.Join(", ", failedNames.ToArray()));
                            InvalidateMetricsCache();
                            ReportToDashboard(FormatHyperVJobCompletionMessage(pkgLower, false));
                            ReportJobCompleteToServer(job.id, pkgRaw, act, false, logs, secret);
                            WriteJobDebugLog(job.id, 1, logs);
                            return;
                        }

                        if (!doHostReboot) {
                            InvalidateMetricsCache();
                            ReportToDashboard(FormatHyperVJobCompletionMessage(pkgLower, true));
                            ReportJobCompleteToServer(job.id, pkgRaw, act, true, logs, secret);
                            WriteJobDebugLog(job.id, 0, logs);
                            return;
                        }

                        // 3. Live-Nachpruefung auf 0 laufende VMs vor Host-Reboot
                        bool c2; string cn2; int co2, ct2; string cs2;
                        var postVms = EnumerateLocalHyperVVms(out c2, out cn2, out co2, out ct2, out cs2);
                        var stillRun = postVms.FindAll(v => v.EnabledState == 2 || !string.IsNullOrEmpty(v.BusyLock));
                        if (stillRun.Count > 0) {
                            ClearPostBootHyperVStartIfRunningList();
                            var srNames = new List<string>();
                            foreach (var sv in stillRun) srNames.Add(sv.Name + " (" + sv.StateLabel + ")");
                            logs.Add("[LIVE-NACHPRUEFUNG ABBRUCH] Es sind noch VMs aktiv/gesperrt: " + string.Join(", ", srNames.ToArray()));
                            InvalidateMetricsCache();
                            ReportToDashboard("\u274C Hyper-V Wartungs-Neustart abgebrochen (Live-Nachpruefung: VMs noch aktiv)");
                            ReportJobCompleteToServer(job.id, pkgRaw, act, false, logs, secret);
                            WriteJobDebugLog(job.id, 1, logs);
                            return;
                        }

                        MarkPostRebootWindowsUpdateVerifyNeeded();
                        InvalidateMetricsCache();
                        logs.Add("[VERIFIZIERT] 0 laufende VMs auf '" + Environment.MachineName + "' -> plane Hypervisor-Neustart in 30 Sekunden (shutdown.exe /r /t 30).");
                        ReportToDashboard("\uD83D\uDFE6 Hyper-V Wartungs-Neustart eingeleitet (alle VMs sauber gestoppt)");
                        ReportJobCompleteToServer(job.id, pkgRaw, act, true, logs, secret);
                        WriteJobDebugLog(job.id, 0, logs);

                        try {
                            var psiShutdown = new ProcessStartInfo {
                                FileName = Path.Combine(Environment.SystemDirectory, "shutdown.exe"),
                                Arguments = "/r /t 30 /c \"" + SystemText("Geplanter Hyper-V Wartungs-Neustart (CRMM) in 30 Sekunden – alle VMs wurden sauber heruntergefahren.", "Scheduled Hyper-V maintenance restart (CRMM) in 30 seconds – all VMs were shut down cleanly.") + "\"",
                                CreateNoWindow = true,
                                UseShellExecute = false
                            };
                            using (var p = Process.Start(psiShutdown)) {
                                if (p != null) p.WaitForExit(5000);
                            }
                        } catch (Exception ex) {
                            LogError("ExecuteRemoteHyperVJob.Reboot", ex);
                        }
                        return;
                    }

                    logs.Add("[FEHLER] Unbekannter Hyper-V-Befehl: " + pkgRaw);
                    ReportJobCompleteToServer(job.id, pkgRaw, act, false, logs, secret);
                    WriteJobDebugLog(job.id, 1, logs);
                } finally {
                    keepCts.Cancel();
                }
            }
        }

        private bool ExecuteRemoteCveScanJob(DeploymentJob job, string secret, out List<string> outputLines) {
            outputLines = new List<string>();
            try {
                outputLines.Add("[CVE-SCAN] Erfasse lokale Windows-SBOM (OS Build/UBR, Hotfixes, Chocolatey & 32/64-Bit Software)...");
                string sbomJson = BuildWindowsCveSbomJson();
                outputLines.Add("[CVE-SCAN] SBOM erstellt (" + sbomJson.Length + " Bytes). Sende an RMM CVE-Engine...");

                string url = ServerEndpoint + "/register.aspx?cve_report=1";
                var req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = "POST";
                req.ContentType = "application/x-www-form-urlencoded; charset=utf-8";
                if (!string.IsNullOrEmpty(secret)) req.Headers.Add("X-Host-Secret", secret);
                req.Timeout = 240000;
                req.ReadWriteTimeout = 240000;

                string postForm = "host=" + Uri.EscapeDataString(Environment.MachineName) + "&sbom=" + Uri.EscapeDataString(sbomJson);
                byte[] bodyBytes = Encoding.UTF8.GetBytes(postForm);
                req.ContentLength = bodyBytes.Length;
                using (var rs = req.GetRequestStream()) {
                    rs.Write(bodyBytes, 0, bodyBytes.Length);
                }

                string respText = "";
                using (var resp = (HttpWebResponse)req.GetResponse())
                using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) {
                    respText = sr.ReadToEnd();
                }

                var mKev  = Regex.Match(respText, @"""kevCount""\s*:\s*(\d+)");
                var mCrit = Regex.Match(respText, @"""critical""\s*:\s*(\d+)");
                var mHigh = Regex.Match(respText, @"""high""\s*:\s*(\d+)");
                var mTot  = Regex.Match(respText, @"""total""\s*:\s*(\d+)");
                var mComp = Regex.Match(respText, @"""componentsCount""\s*:\s*(\d+)");

                outputLines.Add(string.Format(
                    "[CVE-SCAN OK] Komponenten: {0} | Gesamt-CVEs: {1} | KEV: {2} | Kritisch: {3} | Hoch: {4}",
                    mComp.Success ? mComp.Groups[1].Value : "?",
                    mTot.Success ? mTot.Groups[1].Value : "0",
                    mKev.Success ? mKev.Groups[1].Value : "0",
                    mCrit.Success ? mCrit.Groups[1].Value : "0",
                    mHigh.Success ? mHigh.Groups[1].Value : "0"
                ));
                return true;
            } catch (WebException wex) {
                string errDetail = wex.Message;
                try {
                    if (wex.Response != null) {
                        using (var esr = new StreamReader(wex.Response.GetResponseStream(), Encoding.UTF8)) {
                            string b = esr.ReadToEnd();
                            if (!string.IsNullOrWhiteSpace(b)) errDetail = b;
                        }
                    }
                } catch {}
                outputLines.Add("[CVE-SCAN FEHLER] " + errDetail);
                return false;
            } catch (Exception ex) {
                outputLines.Add("[CVE-SCAN EXCEPTION] " + ex.Message);
                return false;
            }
        }

        private void ExecuteRemoteJob(DeploymentJob job, string secret) {
            lock (_chocoExecLock) {
                EnsureRepositoryConfiguration();
                ReportToDashboard(FormatRemoteJobStartMessage(job));

                bool isCveAction = (job.action != null && job.action.Equals("cvescan", StringComparison.OrdinalIgnoreCase)) ||
                                   (job.packageId != null && job.packageId.Equals("cve_scan", StringComparison.OrdinalIgnoreCase));
                if (isCveAction) {
                    MarkJobExecuted(job.id);
                    List<string> cveOut;
                    bool cveOk = ExecuteRemoteCveScanJob(job, secret, out cveOut);
                    ReportJobCompleteToServer(job.id, job.packageId ?? "cve_scan", job.action ?? "cvescan", cveOk, cveOut, secret);
                    WriteJobDebugLog(job.id, cveOk ? 0 : 1, cveOut);
                    return;
                }

                if (job.packageId != null && job.packageId.Trim().StartsWith("hv_", StringComparison.OrdinalIgnoreCase)) {
                    ExecuteRemoteHyperVJob(job, secret);
                    return;
                }

                bool isKbAction = job.action != null && job.action.Equals("kbinstall", StringComparison.OrdinalIgnoreCase);
                bool isIdValid = isKbAction ? IsSafeSingleId(job.packageId) : IsSafePackageList(job.packageId);
                if (!isIdValid || !IsSafeVersion(job.version)) {
                    var invalidLines = new List<string> { "[FEHLER] Ungueltige Zeichen in packageId oder version: " + job.packageId + " / " + job.version };
                    MarkJobExecuted(job.id);
                    ProcessAndReportChocoResult(job.action ?? "install", job.packageId ?? "unknown", invalidLines, 1, job.id, secret);
                    return;
                }

                // Spezialbehandlung fuer winupdate_reboot: VOR dem Reboot als erledigt speichern und an den Server melden,
                // und mit 60 Sekunden Vorwarnung neu starten (verhindert Endlos-Reboot-Schleife und Datenverlust beim Benutzer).
                if (isKbAction && job.packageId != null && job.packageId.Equals("winupdate_reboot", StringComparison.OrdinalIgnoreCase)) {
                    MarkJobExecuted(job.id);
                    MarkPostRebootWindowsUpdateVerifyNeeded();
                    var rebootLines = new List<string> { "System-Neustart in 60 Sekunden eingeplant (shutdown.exe /r /t 60)." };
                    ProcessAndReportChocoResult(job.action, job.packageId, rebootLines, 0, job.id, secret);
                    WriteJobDebugLog(job.id, 0, rebootLines);

                    try {
                        var psiShutdown = new ProcessStartInfo {
                            FileName = Path.Combine(Environment.SystemDirectory, "shutdown.exe"),
                            Arguments = "/r /t 60 /c \"" + SystemText("Geplanter System-Neustart durch IT-Wartung (CRMM) in 60 Sekunden. Bitte speichern Sie Ihre Arbeit.", "Scheduled restart by IT maintenance (CRMM) in 60 seconds. Please save your work.") + "\"",
                            CreateNoWindow = true,
                            UseShellExecute = false
                        };
                        using (var p = Process.Start(psiShutdown)) {
                            if (p != null) p.WaitForExit(5000);
                        }
                    } catch (Exception ex) {
                        LogError("ExecuteRemoteJob.Reboot", ex);
                    }
                    return;
                }

                // Falls mehrere Pakete in einem Job uebergeben wurden (z.B. "7zip.install notepadplusplus crmm-agent"):
                // Einzeln nacheinander mit kurzer Pause ausfuehren und crmm-agent IMMER ganz ans Ende stellen!
                if (!isKbAction && job.packageId != null && job.packageId.Trim().Contains(" ")) {
                    string[] rawParts = job.packageId.Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                    var normalPkgs = new List<string>();
                    var selfPkgs = new List<string>();
                    foreach (string p in rawParts) {
                        if (p.Equals("crmm-agent", StringComparison.OrdinalIgnoreCase)) {
                            selfPkgs.Add(p);
                        } else {
                            normalPkgs.Add(p);
                        }
                    }
                    var orderedPkgs = new List<string>();
                    orderedPkgs.AddRange(normalPkgs);
                    orderedPkgs.AddRange(selfPkgs);

                    if (selfPkgs.Count > 0) {
                        MarkJobExecuted(job.id);
                    }

                    var combinedLogs = new List<string>();
                    bool allOk = true;

                    for (int i = 0; i < orderedPkgs.Count; i++) {
                        string singlePkg = orderedPkgs[i];
                        if (i > 0) {
                            Thread.Sleep(3000);
                        }

                        var singleJob = new DeploymentJob {
                            id = singlePkg.Equals("crmm-agent", StringComparison.OrdinalIgnoreCase) ? job.id : "",
                            host = job.host,
                            packageId = singlePkg,
                            version = "", // Bei Multi-Paket-Jobs keine Einzel-Version auf alle Pakete erzwingen
                            action = job.action,
                            status = job.status
                        };

                        int singleExit;
                        List<string> singleOut;
                        RunSingleRemotePackageOrKb(singleJob, secret, out singleExit, out singleOut, false);
                        combinedLogs.Add("=== [" + singlePkg + "] (ExitCode " + singleExit + ") ===");
                        combinedLogs.AddRange(singleOut);
                        bool singleFailed = (singleExit != 0 && singleExit != 3010) ||
                            (singleOut != null && singleOut.Exists(l =>
                                l.Contains("was not found") ||
                                l.Contains("was NOT successful") ||
                                l.Contains("Unable to connect") ||
                                l.Contains("Fehler beim Senden der Anforderung")));
                        if (singleFailed) {
                            allOk = false;
                        }
                    }

                    MarkJobExecuted(job.id);
                    ReportJobCompleteToServer(job.id, job.packageId, job.action, allOk, combinedLogs, secret);
                    WriteJobDebugLog(job.id, allOk ? 0 : 1, combinedLogs);
                    return;
                }

                bool isSelfJob = !isKbAction && job.packageId != null &&
                    (job.packageId.Equals("crmm-agent", StringComparison.OrdinalIgnoreCase) || Regex.IsMatch(job.packageId, @"^\d+(\.\d+)*$"));
                if (isSelfJob) {
                    MarkJobExecuted(job.id);
                }

                int exitCode;
                List<string> outputLines;
                RunSingleRemotePackageOrKb(job, secret, out exitCode, out outputLines, true);
                if (!isSelfJob) {
                    MarkJobExecuted(job.id);
                }
                WriteJobDebugLog(job.id, exitCode, outputLines);
            }
        }

        private void WriteJobDebugLog(string jobId, int exitCode, List<string> outputLines) {
            try {
                EnsureSecureDataDirectory();
                string safeJobId = Regex.Replace(jobId ?? "unknown", @"[^a-zA-Z0-9\-\._]", "_");
                string logFileName = "process_debug_" + safeJobId + ".log";
                File.WriteAllText(Path.Combine(DataDir, logFileName), "ExitCode: " + exitCode + "\n\n" + string.Join("\n", outputLines.ToArray()), Encoding.UTF8);
            } catch (Exception ex) {
                LogError("WriteJobDebugLog", ex);
            }
        }

        // Veraltete Pruefsumme im Paket: choco-vendor-signed.ps1 prueft die Signatur des Herstellers und wiederholt nur dann das Update.
        private static int RetryVendorSigned(List<string> lines, int exitCode, Func<string, List<string>, int> run) {
            var files = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string line in lines) {
                var m = Regex.Match(line ?? "", @"Checksum for '([A-Za-z]:\\[^'""]*\\chocolatey\\([A-Za-z0-9._-]+)\\[^'""\\]+\\[^'""\\]+)' did not meet", RegexOptions.IgnoreCase);
                if (m.Success) files[m.Groups[2].Value] = m.Groups[1].Value;
            }
            foreach (var file in files) {
                var retryLines = new List<string>();
                int retryExit = run(file.Value, retryLines);
                bool ok = retryExit == 0 || retryExit == 3010;
                if (ok) {
                    // Den ersten Fehlschlag aus der Auswertung nehmen, im Protokoll bleibt er lesbar
                    for (int i = 0; i < lines.Count; i++) {
                        if (lines[i] == null) continue;
                        if (lines[i].IndexOf("Checksum for '" + file.Value + "'", StringComparison.OrdinalIgnoreCase) >= 0) lines[i] = lines[i].Replace("ERROR: ", "");
                        lines[i] = Regex.Replace(lines[i], @"^\s*The (upgrade|install) of " + Regex.Escape(file.Key) + @" was NOT successful\.?", "Erster Versuch fuer " + file.Key + " an der Pruefsumme gescheitert.", RegexOptions.IgnoreCase);
                    }
                    if (retryExit == 3010) exitCode = 3010;
                }
                lines.AddRange(retryLines);
                if (!ok) continue;
                int summary = lines.FindIndex(l => l != null && Regex.IsMatch(l, @"^\s*Chocolatey (upgraded|installed) \d+/\d+ packages?\. +\d+ packages? failed", RegexOptions.IgnoreCase));
                if (summary < 0) continue;
                int failed = int.Parse(Regex.Match(lines[summary], @"(\d+) packages? failed", RegexOptions.IgnoreCase).Groups[1].Value) - 1;
                if (failed > 0) {
                    lines[summary] = Regex.Replace(lines[summary], @"\d+ packages? failed", failed + " packages failed", RegexOptions.IgnoreCase);
                } else {
                    lines.RemoveAt(summary);
                    if (exitCode != 3010) exitCode = 0;
                }
            }
            return exitCode;
        }

        private static int RunVendorSigned(string installerPath, List<string> lines, StreamWriter pipeWriter) {
            int exit = -1;
            try {
                var psi = new ProcessStartInfo {
                    FileName = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    Arguments = "-NonInteractive -NoProfile -ExecutionPolicy Bypass -File \"" + Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "choco-vendor-signed.ps1") + "\" -InstallerPath \"" + installerPath + "\""
                };
                if (!RunProcessWithTimeout(psi, ProcessTimeoutMs, lines, pipeWriter, true, out exit)) exit = -1;
            } catch (Exception ex) {
                lines.Add("[SIGNATUR] " + ex.Message);
            }
            return exit;
        }

        private void RunSingleRemotePackageOrKb(DeploymentJob job, string secret, out int exitCode, out List<string> outputLines, bool reportJobCompletion) {
            string chocoArgs = "";
            string fileName = @"C:\ProgramData\chocolatey\bin\choco.exe";
            bool isKbAction = job.action != null && job.action.Equals("kbinstall", StringComparison.OrdinalIgnoreCase);

            if (job.action.Equals("upgrade", StringComparison.OrdinalIgnoreCase)) {
                string pkgToUpgrade = Regex.IsMatch(job.packageId, @"^\d+(\.\d+)*$") ? "crmm-agent" : job.packageId;

                if (pkgToUpgrade.Equals("all", StringComparison.OrdinalIgnoreCase)) {
                    chocoArgs = "upgrade all -y --source=" + SourceRepo + " --no-progress";
                } else {
                    chocoArgs = "upgrade " + pkgToUpgrade + " -y --source=" + SourceRepo + " --no-progress";
                    if (!string.IsNullOrEmpty(job.version)) {
                        chocoArgs += " --version=" + job.version;
                    }
                }
            } else if (job.action.Equals("uninstall", StringComparison.OrdinalIgnoreCase)) {
                chocoArgs = "uninstall " + job.packageId + " -y --remove-dependencies";
            } else if (isKbAction) {
                fileName = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
                string targetCmd = "";

                if (job.packageId.Equals("winupdate_install_module", StringComparison.OrdinalIgnoreCase)) {
                    targetCmd = GetWindowsUpdateBootstrapPsSnippet();
                    chocoArgs = "-NonInteractive -Sta -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + ToBase64EncodedCommand(targetCmd);
                } else if (job.packageId.Equals("winupdate_search", StringComparison.OrdinalIgnoreCase)) {
                    chocoArgs = "-NonInteractive -Sta -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + GetWindowsUpdateSearchEncodedCommand();
                } else if (job.packageId.Equals("winupdate_install", StringComparison.OrdinalIgnoreCase)) {
                    chocoArgs = "-NonInteractive -Sta -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + GetWindowsUpdateInstallEncodedCommand(null);
                } else {
                    chocoArgs = "-NonInteractive -Sta -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + GetWindowsUpdateInstallEncodedCommand(job.packageId);
                }
            } else {
                chocoArgs = "install " + job.packageId + " -y --source=" + SourceRepo + " --no-progress";
                if (!string.IsNullOrEmpty(job.version)) chocoArgs += " --version=" + job.version;
                try {
                    string existingLibDir = Path.Combine(@"C:\ProgramData\chocolatey\lib", (job.packageId ?? "").Trim());
                    if (Directory.Exists(existingLibDir)) {
                        chocoArgs += " --force";
                    }
                } catch {}
            }

            string pendingSelfJobFile = Path.Combine(DataDir, "pending_self_update_job.txt");
            bool isSelfPackage = !isKbAction && job.packageId != null &&
                (job.packageId.Equals("crmm-agent", StringComparison.OrdinalIgnoreCase) || Regex.IsMatch(job.packageId, @"^\d+(\.\d+)*$"));
            if (isSelfPackage && !string.IsNullOrEmpty(job.id)) {
                try {
                    EnsureSecureDataDirectory();
                    File.WriteAllText(pendingSelfJobFile, job.id + "|" + (job.action ?? "upgrade") + "|crmm-agent", Encoding.UTF8);
                } catch {}
            }

            exitCode = -1;
            outputLines = new List<string>();
            int maxAttempts = isKbAction ? 1 : 2;
            bool isUpgradeAction = !isKbAction && job.action != null && job.action.Equals("upgrade", StringComparison.OrdinalIgnoreCase);

            for (int attempt = 1; attempt <= maxAttempts; attempt++) {
                if (attempt > 1) {
                    Thread.Sleep(4000);
                    outputLines.Add("[RETRY] Wiederhole Vorgang fuer " + job.packageId + " nach Cache-Reset (Versuch " + attempt + ")...");
                    ClearChocolateyHttpCache();
                } else if (isUpgradeAction) {
                    ClearChocolateyHttpCache();
                }

                var attemptLines = new List<string>();
                int attemptExit = -1;

                var psi = new ProcessStartInfo {
                    FileName = fileName,
                    Arguments = chocoArgs
                };
                try {
                    psi.EnvironmentVariables["NUGET_HTTP_CACHE_TIME"] = "0";
                } catch {}

                try {
                    if (!RunProcessWithTimeout(psi, ProcessTimeoutMs, attemptLines, null, true, out attemptExit)) {
                        attemptLines.Add("[EXCEPTION] Prozess-Timeout nach 45 Minuten erreicht.");
                    }
                } catch (Exception ex) {
                    attemptLines.Add("[EXCEPTION] " + ex.Message);
                }

                if (!isKbAction) attemptExit = RetryVendorSigned(attemptLines, attemptExit, (path, l) => RunVendorSigned(path, l, null));
                exitCode = attemptExit;
                outputLines.AddRange(attemptLines);

                bool alreadyLatestOnUpgrade = isUpgradeAction &&
                    attemptLines.Exists(l => l.IndexOf("is the latest version available", StringComparison.OrdinalIgnoreCase) >= 0);
                bool upgradedZeroOnUpgrade = isUpgradeAction && !alreadyLatestOnUpgrade &&
                    attemptLines.Exists(l => l.IndexOf("Chocolatey upgraded 0/", StringComparison.OrdinalIgnoreCase) >= 0);

                if ((exitCode == 0 || exitCode == 3010) && !upgradedZeroOnUpgrade) {
                    break;
                }

                bool isTransientNetErr = upgradedZeroOnUpgrade || attemptLines.Exists(l =>
                    l.Contains("403") ||
                    l.Contains("Forbidden") ||
                    l.Contains("Unzulässig") ||
                    l.Contains("Remotehost geschlossen") ||
                    l.Contains("Unable to connect"));
                if (!isTransientNetErr) {
                    break;
                }
            }

            if (isSelfPackage) {
                try {
                    if (File.Exists(pendingSelfJobFile)) File.Delete(pendingSelfJobFile);
                } catch {}
            }

            if (!isKbAction && job.action != null && job.action.Equals("uninstall", StringComparison.OrdinalIgnoreCase)) {
                bool notInstalledYetListed = outputLines.Exists(l =>
                    l.IndexOf("is not installed", StringComparison.OrdinalIgnoreCase) >= 0);
                if (exitCode == 0 || exitCode == 3010 || notInstalledYetListed) {
                    if (CleanupUninstalledPackageRemnants(job.packageId, outputLines)) {
                        exitCode = 0;
                    }
                }
            }

            string reportJobId = reportJobCompletion ? job.id : "";
            ProcessAndReportChocoResult(job.action, job.packageId, outputLines, exitCode, reportJobId, secret);
        }

        private static bool _rdFailurePolicyApplied = false;

        private void EnsureRustDeskServiceRunning(string rustdeskExe) {
            try {
                if (!File.Exists(rustdeskExe)) return;

                string expectedBinPath = "\"" + rustdeskExe + "\" --service";
                try {
                    using (var svcKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\RustDesk", true)) {
                        if (svcKey != null) {
                            string curImg = (svcKey.GetValue("ImagePath") as string ?? "").Trim();
                            object startVal = svcKey.GetValue("Start");
                            int startInt = startVal != null ? Convert.ToInt32(startVal) : 2;
                            if (startInt == 4 || startInt == 3) {
                                svcKey.SetValue("Start", 2, RegistryValueKind.DWord);
                            }
                            if (curImg.IndexOf(rustdeskExe, StringComparison.OrdinalIgnoreCase) < 0 ||
                                curImg.IndexOf("--service", StringComparison.OrdinalIgnoreCase) < 0) {
                                svcKey.SetValue("ImagePath", expectedBinPath, RegistryValueKind.ExpandString);
                            }
                        }
                    }
                } catch {}

                bool serviceExists = false;
                bool isRunning = false;
                try {
                    ServiceController[] services = ServiceController.GetServices();
                    foreach (ServiceController sc in services) {
                        using (sc) {
                            if (sc.ServiceName.Equals("RustDesk", StringComparison.OrdinalIgnoreCase)) {
                                serviceExists = true;
                                isRunning = (sc.Status == ServiceControllerStatus.Running || sc.Status == ServiceControllerStatus.StartPending);
                                if (!isRunning) {
                                    try { sc.Start(); sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(10)); isRunning = true; } catch {}
                                }
                            }
                        }
                    }
                } catch {}

                if (!serviceExists) {
                    string svcCmd = "if (-not (Get-Service -Name 'RustDesk' -ErrorAction SilentlyContinue)) { New-Service -Name 'RustDesk' -BinaryPathName '\"" + rustdeskExe + "\" --service' -DisplayName 'RustDesk Service' -StartupType Automatic -ErrorAction SilentlyContinue | Out-Null }; Set-Service -Name 'RustDesk' -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service -Name 'RustDesk' -ErrorAction SilentlyContinue";
                    var psi = new ProcessStartInfo {
                        FileName = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                        Arguments = "-NonInteractive -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + ToBase64EncodedCommand(svcCmd),
                        CreateNoWindow = true,
                        UseShellExecute = false
                    };
                    using (var p = Process.Start(psi)) {
                        if (p != null && !p.WaitForExit(15000)) {
                            KillProcessTree(p.Id);
                        }
                    }
                }

                if (!_rdFailurePolicyApplied) {
                    try {
                        string scExe = Path.Combine(Environment.SystemDirectory, "sc.exe");
                        var scPsi = new ProcessStartInfo {
                            FileName = scExe,
                            Arguments = "failure RustDesk reset= 86400 actions= restart/5000/restart/15000/restart/30000",
                            CreateNoWindow = true,
                            UseShellExecute = false
                        };
                        using (var scProc = Process.Start(scPsi)) {
                            if (scProc != null) scProc.WaitForExit(5000);
                        }
                        _rdFailurePolicyApplied = true;
                    } catch {}
                }
            } catch (Exception ex) {
                LogError("EnsureRustDeskServiceRunning", ex);
            }
        }

        private static List<string> GetAllRustDeskTomlPaths() {
            // SICHERHEIT: Niemals Benutzerprofile unter C:\Users\* oder C:\ProgramData lesen/beschreiben!
            // Nur die durch SYSTEM/LocalService kontrollierten Dienst-Profile verwenden.
            return new List<string> {
                @"C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk.toml",
                @"C:\Windows\System32\config\systemprofile\AppData\Roaming\RustDesk\config\RustDesk.toml",
                @"C:\Windows\SysWOW64\config\systemprofile\AppData\Roaming\RustDesk\config\RustDesk.toml"
            };
        }

        private static bool HasLocalServiceRustDeskPassword() {
            const string localSvcToml = @"C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk.toml";
            try {
                if (!File.Exists(localSvcToml)) return false;
                string c = File.ReadAllText(localSvcToml, Encoding.UTF8);
                return Regex.IsMatch(c, @"(?m)^password\s*=\s*['""]([^'""\s]+)['""]");
            } catch {
                return false;
            }
        }

        private static bool HasAnyRustDeskPasswordConfigured() {
            foreach (string tp in GetAllRustDeskTomlPaths()) {
                try {
                    if (!File.Exists(tp)) continue;
                    string c = File.ReadAllText(tp, Encoding.UTF8);
                    if (Regex.IsMatch(c, @"(?m)^password\s*=\s*['""]([^'""\s]+)['""]")) {
                        return true;
                    }
                } catch {}
            }
            return false;
        }

        private static bool IsRustDeskTomlUpToDate() {
            try {
                string updatedStr = GetRegistryConfigString("RustDeskPwdUpdated", "");
                if (string.IsNullOrEmpty(updatedStr)) return false;
                DateTime pwdUpdatedUtc;
                if (!DateTime.TryParse(updatedStr, null, System.Globalization.DateTimeStyles.RoundtripKind, out pwdUpdatedUtc)) {
                    return false;
                }
                const string localServiceToml = @"C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk.toml";
                if (!File.Exists(localServiceToml)) return false;
                return File.GetLastWriteTimeUtc(localServiceToml) >= pwdUpdatedUtc.AddMinutes(-2);
            } catch {
                return false;
            }
        }

        private static void WritePasswordAndSaltToAllTomls(string newPwdLine, string newSaltLine) {
            if (string.IsNullOrEmpty(newPwdLine)) return;
            var utf8NoBom = new UTF8Encoding(false);
            foreach (string tomlPath in GetAllRustDeskTomlPaths()) {
                try {
                    string dir = Path.GetDirectoryName(tomlPath);
                    if (!Directory.Exists(dir)) {
                        string roamingParent = Path.GetDirectoryName(Path.GetDirectoryName(dir));
                        if (!string.IsNullOrEmpty(roamingParent) && Directory.Exists(roamingParent)) {
                            Directory.CreateDirectory(dir);
                        } else {
                            continue;
                        }
                    }
                    string content = File.Exists(tomlPath) ? File.ReadAllText(tomlPath, Encoding.UTF8) : "";
                    if (Regex.IsMatch(content, @"(?m)^password\s*=\s*['""][^'""]*['""]")) {
                        content = Regex.Replace(content, @"(?m)^password\s*=\s*['""][^'""]*['""]", newPwdLine);
                    } else {
                        content = newPwdLine + "\r\n" + content;
                    }
                    if (!string.IsNullOrEmpty(newSaltLine)) {
                        if (Regex.IsMatch(content, @"(?m)^salt\s*=\s*['""][^'""]*['""]")) {
                            content = Regex.Replace(content, @"(?m)^salt\s*=\s*['""][^'""]*['""]", newSaltLine);
                        } else {
                            content = newSaltLine + "\r\n" + content;
                        }
                    }
                    File.WriteAllText(tomlPath, content, utf8NoBom);
                } catch (Exception ex) {
                    LogError("WritePasswordAndSaltToAllTomls(" + tomlPath + ")", ex);
                }
            }
        }

        private static bool ApplyRustDeskPasswordSafe(string rustdeskDir, string rustdeskExe, string targetPwd) {
            if (string.IsNullOrWhiteSpace(targetPwd)) return false;
            try {
                // WICHTIG: RustDesk-Dienst MUSS laufen, wenn --password aufgerufen wird,
                // da RustDesk.exe --password intern ipc::set_permanent_password() ueber Named Pipe (\\.\pipe\RustDesk\query) nutzt!
                var oldHashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (string tp in GetAllRustDeskTomlPaths()) {
                    try {
                        if (File.Exists(tp)) {
                            string c = File.ReadAllText(tp, Encoding.UTF8);
                            var m = Regex.Match(c, @"(?m)^password\s*=\s*['""]([^'""]*)['""]");
                            oldHashes[tp] = m.Success ? m.Groups[1].Value : "";
                        }
                    } catch {}
                }

                DateTime beforeCmdUtc = DateTime.UtcNow;
                var pwdPsi = new ProcessStartInfo {
                    FileName = rustdeskExe,
                    Arguments = "--password \"" + targetPwd + "\"",
                    WorkingDirectory = rustdeskDir
                };
                var pwdLines = new List<string>();
                int pwdExit;
                if (!RunProcessWithTimeout(pwdPsi, 45000, pwdLines, null, false, out pwdExit) || pwdExit != 0) {
                    LogError("ApplyRustDeskPasswordSafe", new InvalidOperationException("rustdesk --password exited with code " + pwdExit));
                    return false;
                }
                Thread.Sleep(1500);

                string newPwdLine = "";
                string newSaltLine = "";
                DateTime newestWrite = DateTime.MinValue;

                foreach (string tp in GetAllRustDeskTomlPaths()) {
                    try {
                        if (!File.Exists(tp)) continue;
                        DateTime lw = File.GetLastWriteTimeUtc(tp);
                        string c = File.ReadAllText(tp, Encoding.UTF8);
                        var mPwd = Regex.Match(c, @"(?m)^(password\s*=\s*['""]([^'""]+)['""])");
                        var mSalt = Regex.Match(c, @"(?m)^(salt\s*=\s*['""]([^'""]+)['""])");
                        if (mPwd.Success) {
                            string curHash = mPwd.Groups[2].Value;
                            string prevHash = oldHashes.ContainsKey(tp) ? oldHashes[tp] : "";
                            if (!string.IsNullOrWhiteSpace(curHash) &&
                                (!string.Equals(curHash, prevHash, StringComparison.Ordinal) || lw >= beforeCmdUtc)) {
                                if (lw >= newestWrite) {
                                    newestWrite = lw;
                                    newPwdLine = mPwd.Groups[1].Value;
                                    newSaltLine = mSalt.Success ? mSalt.Groups[1].Value : "";
                                }
                            }
                        }
                    } catch {}
                }

                if (!string.IsNullOrEmpty(newPwdLine)) {
                    WritePasswordAndSaltToAllTomls(newPwdLine, newSaltLine);
                    string netExe = Path.Combine(Environment.SystemDirectory, "net.exe");

                    var stopPsi = new ProcessStartInfo {
                        FileName = netExe,
                        Arguments = "stop rustdesk",
                        CreateNoWindow = true,
                        UseShellExecute = false
                    };
                    using (var stopProc = Process.Start(stopPsi)) {
                        if (stopProc != null) stopProc.WaitForExit(15000);
                    }

                    // Nach dem Stoppen erneut schreiben, falls der Dienst beim Beenden seinen alten In-Memory-Stand geschrieben hat
                    WritePasswordAndSaltToAllTomls(newPwdLine, newSaltLine);

                    var startPsi = new ProcessStartInfo {
                        FileName = netExe,
                        Arguments = "start rustdesk",
                        CreateNoWindow = true,
                        UseShellExecute = false
                    };
                    using (var startProc = Process.Start(startPsi)) {
                        if (startProc != null) startProc.WaitForExit(15000);
                    }
                    Thread.Sleep(2500);
                    return true;
                }
            } catch (Exception ex) {
                LogError("ApplyRustDeskPasswordSafe", ex);
            }
            return false;
        }

        private static List<string> GetAllRustDeskToml2Paths() {
            // HINWEIS: RustDesk2.toml enthaelt KEINE Passwoerter/Geheimnisse (nur RustDesk-Server + PublicKey).
            // Durch Synchronisation auch nach C:\Users\*\AppData\Roaming\RustDesk\config\ zeigen sowohl Dienst
            // als auch Desktop-GUI/Tray immer RustDesk-Server an und ueberschreiben den Dienst nicht mit leeren Feldern!
            var list = new List<string> {
                @"C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk2.toml",
                @"C:\Windows\System32\config\systemprofile\AppData\Roaming\RustDesk\config\RustDesk2.toml",
                @"C:\Windows\SysWOW64\config\systemprofile\AppData\Roaming\RustDesk\config\RustDesk2.toml",
                @"C:\Users\Default\AppData\Roaming\RustDesk\config\RustDesk2.toml"
            };
            try {
                HashSet<string> skipDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
                    "Public", "All Users", "Default", "Default User", "DefaultAppPool"
                };
                if (Directory.Exists(@"C:\Users")) {
                    foreach (string uDir in Directory.GetDirectories(@"C:\Users")) {
                        string name = Path.GetFileName(uDir);
                        if (string.IsNullOrEmpty(name) || skipDirs.Contains(name)) continue;
                        string roaming = Path.Combine(uDir, @"AppData\Roaming");
                        if (Directory.Exists(roaming)) {
                            list.Add(Path.Combine(roaming, @"RustDesk\config\RustDesk2.toml"));
                        }
                    }
                }
            } catch {}
            return list;
        }

        private bool EnsureRustDeskServerConfig(string rustdeskExe, string confirmationFile) {
            try {
                string idServer = "__RMM_RUSTDESK_HOST__";
                string publicKey = "__RMM_RUSTDESK_KEY__";
                if (idServer.Length == 0 || publicKey.Length == 0) return false;
                // Y = RustDesk reaches its server over port 443 (wss://<server>/ws/...), no further ports are needed
                bool webSocket = "__RMM_RUSTDESK_WEBSOCKET__" == "Y";
                List<string> allToml2Paths = GetAllRustDeskToml2Paths();

                bool needsRepair = false;
                for (int i = 0; i < allToml2Paths.Count; i++) {
                    string checkPath = allToml2Paths[i];
                    if (!File.Exists(checkPath)) {
                        needsRepair = true;
                        break;
                    }
                    string existing = File.ReadAllText(checkPath, Encoding.UTF8);
                    if (existing.IndexOf(idServer, StringComparison.OrdinalIgnoreCase) < 0 ||
                        existing.IndexOf(publicKey, StringComparison.Ordinal) < 0 ||
                        (existing.IndexOf("allow-websocket = 'Y'", StringComparison.Ordinal) >= 0) != webSocket) {
                        needsRepair = true;
                        break;
                    }
                }

                if (!needsRepair) return false;

                string toml2Content =
                    "rendezvous_server = '" + idServer + ":21116'\r\n\r\n" +
                    "[options]\r\n" +
                    "custom-rendezvous-server = '" + idServer + "'\r\n" +
                    "relay-server = '" + idServer + "'\r\n" +
                    "key = '" + publicKey + "'\r\n" +
                    (webSocket ? "api-server = 'https://" + idServer + "'\r\nallow-websocket = 'Y'\r\n" : "");

                string netExe = Path.Combine(Environment.SystemDirectory, "net.exe");
                try {
                    var stopPsi = new ProcessStartInfo {
                        FileName = netExe,
                        Arguments = "stop rustdesk",
                        CreateNoWindow = true,
                        UseShellExecute = false
                    };
                    using (var stopProc = Process.Start(stopPsi)) {
                        if (stopProc != null) stopProc.WaitForExit(15000);
                    }
                } catch {}

                try {
                    foreach (var p in Process.GetProcessesByName("rustdesk")) {
                        using (p) { try { p.Kill(); } catch {} }
                    }
                } catch {}

                var utf8NoBom = new UTF8Encoding(false);
                foreach (string tp2 in allToml2Paths) {
                    try {
                        string dir2 = Path.GetDirectoryName(tp2);
                        if (!Directory.Exists(dir2)) Directory.CreateDirectory(dir2);
                        File.WriteAllText(tp2, toml2Content, utf8NoBom);
                    } catch {}
                }

                try {
                    var startPsi = new ProcessStartInfo {
                        FileName = netExe,
                        Arguments = "start rustdesk",
                        CreateNoWindow = true,
                        UseShellExecute = false
                    };
                    using (var startProc = Process.Start(startPsi)) {
                        if (startProc != null) startProc.WaitForExit(15000);
                    }
                } catch {}

                Thread.Sleep(2500);

                if (!string.IsNullOrEmpty(confirmationFile) && File.Exists(confirmationFile)) {
                    try { File.Delete(confirmationFile); } catch {}
                }
                return true;
            } catch (Exception ex) {
                LogError("EnsureRustDeskServerConfig", ex);
                return false;
            }
        }

        private void CheckAndConfigureRustDesk(string secret, bool serverOnline) {
            const string rustdeskDir = @"C:\Program Files\RustDesk\";
            const string rustdeskExe = @"C:\Program Files\RustDesk\RustDesk.exe";
            string confirmationFile = Path.Combine(rustdeskDir, RdConfirmFileName);

            try {
                if (!File.Exists(rustdeskExe)) return;

                bool activeSession = IsRustDeskSessionActive();
                bool repairedServerCfg = false;
                if (!activeSession) {
                    repairedServerCfg = EnsureRustDeskServerConfig(rustdeskExe, confirmationFile);
                }
                EnsureRustDeskServiceRunning(rustdeskExe);

                string existingPwd = "";
                string appliedPwd = "";
                string syncedPwd = "";
                string syncedId = "";
                string updatedStr = "";
                int rotateDays = DefaultRustDeskRotateDays;

                try {
                    using (var key = OpenOrCreateLockedRegistryKey()) {
                        if (key != null) {
                            existingPwd = (key.GetValue("RustDeskPwd") as string ?? "").Trim();
                            appliedPwd  = (key.GetValue("RustDeskAppliedPwd") as string ?? "").Trim();
                            syncedPwd   = (key.GetValue("RustDeskSyncedPwd") as string ?? "").Trim();
                            syncedId    = (key.GetValue("RustDeskSyncedId") as string ?? "").Trim();
                            updatedStr  = (key.GetValue("RustDeskPwdUpdated") as string ?? "").Trim();
                            try {
                                object rotObj = key.GetValue("RustDeskRotateDays");
                                if (rotObj != null) {
                                    int parsedRot = Convert.ToInt32(rotObj);
                                    if (parsedRot >= 1 && parsedRot <= 365) rotateDays = parsedRot;
                                }
                            } catch {}
                        }
                    }
                } catch {}

                DateTime lastUpdatedUtc = DateTime.MinValue;
                if (!string.IsNullOrEmpty(updatedStr)) {
                    DateTime.TryParse(updatedStr, null, System.Globalization.DateTimeStyles.RoundtripKind, out lastUpdatedUtc);
                }

                bool localSvcHasPwd = HasLocalServiceRustDeskPassword();
                bool isInitialSetup = !localSvcHasPwd || string.IsNullOrWhiteSpace(existingPwd);
                bool isLegacyOrUnsafe = HasUnsafePasswordChars(existingPwd);
                bool isExpired = (lastUpdatedUtc == DateTime.MinValue) || ((DateTime.UtcNow - lastUpdatedUtc).TotalDays >= rotateDays);
                bool needsRotation = !isInitialSetup && (isLegacyOrUnsafe || isExpired);

                string liveTomlId = ReadServiceTomlRustDeskId();
                bool syncedIdMatchesLiveToml = !string.IsNullOrEmpty(liveTomlId) &&
                                               !string.IsNullOrWhiteSpace(syncedId) &&
                                               string.Equals(syncedId, liveTomlId, StringComparison.Ordinal);

                if (!repairedServerCfg &&
                    !isInitialSetup &&
                    !needsRotation &&
                    IsRustDeskTomlUpToDate() &&
                    (string.Equals(appliedPwd, existingPwd, StringComparison.Ordinal) || string.Equals(syncedPwd, existingPwd, StringComparison.Ordinal)) &&
                    string.Equals(syncedPwd, existingPwd, StringComparison.Ordinal) &&
                    syncedIdMatchesLiveToml &&
                    File.Exists(confirmationFile)) {
                    return;
                }

                if (activeSession && !isInitialSetup) {
                    return;
                }

                string targetPwd = existingPwd;
                bool willRotateNow = false;

                if (isInitialSetup) {
                    if (string.IsNullOrWhiteSpace(existingPwd) || isLegacyOrUnsafe) {
                        targetPwd = !string.IsNullOrEmpty(_fallbackRustDeskPwd) ? _fallbackRustDeskPwd : GenerateRandomPassword(16);
                        _fallbackRustDeskPwd = targetPwd;
                    } else {
                        targetPwd = existingPwd;
                    }
                    willRotateNow = true;
                } else if (needsRotation) {
                    if (serverOnline) {
                        targetPwd = GenerateRandomPassword(16);
                        _fallbackRustDeskPwd = targetPwd;
                        willRotateNow = true;
                    } else {
                        targetPwd = existingPwd;
                        willRotateNow = false;
                    }
                }

                SyncLocalServiceConfigToSystemProfile();

                bool alreadyAppliedLocally = !repairedServerCfg &&
                                             !willRotateNow &&
                                             localSvcHasPwd &&
                                             (string.Equals(appliedPwd, targetPwd, StringComparison.Ordinal) || string.Equals(syncedPwd, targetPwd, StringComparison.Ordinal));

                if (!alreadyAppliedLocally) {
                    bool passwordApplied = ApplyRustDeskPasswordSafe(rustdeskDir, rustdeskExe, targetPwd);
                    if (!passwordApplied && !activeSession) {
                        Thread.Sleep(2000);
                        EnsureRustDeskServiceRunning(rustdeskExe);
                        Thread.Sleep(1500);
                        passwordApplied = ApplyRustDeskPasswordSafe(rustdeskDir, rustdeskExe, targetPwd);
                    }

                    if (!passwordApplied) {
                        return;
                    }

                    try {
                        using (var key = OpenOrCreateLockedRegistryKey()) {
                            if (key != null) {
                                key.SetValue("RustDeskPwd", targetPwd, RegistryValueKind.String);
                                key.SetValue("RustDeskAppliedPwd", targetPwd, RegistryValueKind.String);
                                if (willRotateNow || lastUpdatedUtc == DateTime.MinValue) {
                                    key.SetValue("RustDeskPwdUpdated", DateTime.UtcNow.ToString("o"), RegistryValueKind.String);
                                }
                            }
                        }
                    } catch {}
                }

                string rustdeskId = GetLocalRustDeskId();
                bool hasValidId = !string.IsNullOrWhiteSpace(rustdeskId) && Regex.IsMatch(rustdeskId, @"^\d+$");
                if (!hasValidId) return;

                if (!string.Equals(syncedPwd, targetPwd, StringComparison.Ordinal) ||
                    !string.Equals(syncedId, rustdeskId, StringComparison.Ordinal) ||
                    !File.Exists(confirmationFile)) {
                    using (var client = new WebClient()) {
                        client.Encoding = Encoding.UTF8;
                        if (!string.IsNullOrEmpty(secret)) client.Headers.Add("X-Host-Secret", secret);

                        var reqValues = new System.Collections.Specialized.NameValueCollection();
                        reqValues["host"] = Environment.MachineName;
                        reqValues["rustdeskId"] = rustdeskId;
                        reqValues["rustdeskPwd"] = targetPwd;

                        client.UploadValues(ServerEndpoint + "/register.aspx?rustdesk=1", "POST", reqValues);
                    }

                    using (var key = OpenOrCreateLockedRegistryKey()) {
                        if (key != null) {
                            key.SetValue("RustDeskPwd", targetPwd, RegistryValueKind.String);
                            key.SetValue("RustDeskAppliedPwd", targetPwd, RegistryValueKind.String);
                            key.SetValue("RustDeskSyncedPwd", targetPwd, RegistryValueKind.String);
                            key.SetValue("RustDeskSyncedId", rustdeskId, RegistryValueKind.String);
                            if (lastUpdatedUtc == DateTime.MinValue && !willRotateNow) {
                                key.SetValue("RustDeskPwdUpdated", DateTime.UtcNow.ToString("o"), RegistryValueKind.String);
                            }
                        }
                    }
                    File.WriteAllText(confirmationFile, "Configured on " + DateTime.Now.ToString("o"));
                }
            } catch (Exception ex) {
                LogError("CheckAndConfigureRustDesk", ex);
            }
        }

        private bool ReportToDashboard(string message) {
            try {
                string secret = GetOrCreateClientSecret();
                string pkgsJson = GetInstalledPackagesJson();
                string metricsJson = GetSystemMetricsJson();
                string updatesJson = GetInstalledUpdatesJson();

                using (var client = new WebClient()) {
                    client.Encoding = Encoding.UTF8;
                    if (!string.IsNullOrEmpty(secret)) client.Headers.Add("X-Host-Secret", secret);

                    var reqValues = new System.Collections.Specialized.NameValueCollection();

                    string pendingJson = RefreshAndReadPendingUpdatesJson();
                    reqValues["pendingUpdates"] = pendingJson;
                    reqValues["host"] = Environment.MachineName;
                    reqValues["msg"] = message;
                    reqValues["packages"] = pkgsJson;
                    reqValues["updates"] = updatesJson;
                    reqValues["sysinfo"] = metricsJson;

                    byte[] respBytes = client.UploadValues(ServerEndpoint + "/register.aspx", "POST", reqValues);
                    if (respBytes != null && respBytes.Length > 0) {
                        string respJson = Encoding.UTF8.GetString(respBytes);
                        SyncKioskAuthVerifierFromServerResponse(respJson);
                        SyncUpdateHoldFromServerResponse(respJson);
                    }
                }
                return true;
            } catch (Exception ex) {
                LogError("ReportToDashboard", ex);
                return false;
            }
        }

        private DeploymentJob ParseJobJson(string json) {
            try {
                var job = new DeploymentJob();
                job.id = GetJsonValue(json, "id");
                job.host = GetJsonValue(json, "host");
                job.packageId = GetJsonValue(json, "packageId");
                job.version = GetJsonValue(json, "version");
                job.action = GetJsonValue(json, "action");
                job.status = GetJsonValue(json, "status");
                return job;
            } catch { return null; }
        }

        private string GetJsonValue(string json, string key) {
            var match = Regex.Match(json, "\"" + key + "\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");
            if (!match.Success) return "";
            return match.Groups[1].Value.Replace("\\\"", "\"").Replace("\\\\", "\\");
        }

        public static void Main() {
            ServiceBase.Run(new CrmmAgent());
        }
    }
}
