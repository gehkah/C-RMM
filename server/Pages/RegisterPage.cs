// Request handler for /register.aspx
using System;
using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Globalization;
using System.Security.Cryptography;
using System.Net.Mail;
using System.Net.Sockets;
using System.Net.Security;
using System.Web;
using System.Data.SQLite;
using System.Web.Script.Serialization;
using System.Collections.Generic;
using Crmm;

namespace Crmm.Pages;

public sealed class RegisterPage : PageBase {
    public override void Run() { Page_Load(this, EventArgs.Empty); }

    private static readonly object _regAuthCacheLock = new object();
    private static readonly Dictionary<string, Tuple<string, DateTime, DateTime>> _regAuthCache = new Dictionary<string, Tuple<string, DateTime, DateTime>>(StringComparer.Ordinal);
    private static readonly object _cryptoInitLock = new object();
    private static readonly object _zabbixSchemaLock = new object();
    private static readonly object _locationCacheLock = new object();
    private static readonly object _hwSchemaLock = new object();
    private static readonly object _cveSchemaLock = new object();
    private static readonly object _cveScheduleLock = new object();
    private static byte[] _cachedMasterKey = null;
    private static DateTime _cachedMasterKeyMtimeUtc = DateTime.MinValue;
    private static bool _approvalSchemaInitialized = false;
    private static readonly object _kioskAuthCacheLock = new object();
    private static string _cachedKioskAuthSpec = null;
    private static DateTime _cachedKioskAuthLoadedUtc = DateTime.MinValue;
    private static bool _securityMigrationCompleted = false;
    private static bool _zabbixSchemaInitialized = false;
    private static bool _locationSchemaInitialized = false;
    private static bool _hwSchemaInitialized = false;
    private static bool _cveSchemaInitialized = false;
    private static readonly Dictionary<string, DateTime> _cveLastCheckCacheUtc = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
    private static DateTime _lastAutoScheduledCveUtc = DateTime.MinValue;
    private static readonly System.Threading.Semaphore _cveIngestGate = new System.Threading.Semaphore(4, 4);
    private static readonly Regex _safeRemTargetRx = new Regex(@"^[a-zA-Z0-9][a-zA-Z0-9.+\-_]{0,99}$", RegexOptions.Compiled);
    private static readonly Regex _obsoletePurgeTargetRx = new Regex(@"\A[a-z0-9][a-z0-9._\-]{0,99}(?: [a-z0-9][a-z0-9._\-]{0,99}){0,15}\z", RegexOptions.Compiled);
    private static DateTime _locationCacheLoadedUtc = DateTime.MinValue;
    private static List<LocationRuleEntry> _cachedLocationRules = null;
    private static Dictionary<string, LocationRuleEntry> _cachedLocationByKey = null;
    private static Dictionary<string, string> _cachedHostOverrides = null;
    private static Dictionary<string, string> _cachedHostNotifyEmails = null;
    private static HashSet<string> _cachedBlacklistedHosts = null;
    private static List<LocationPackagePolicyEntry> _cachedLocationPoliciesAll = null;
    private static Dictionary<string, List<LocationPackagePolicyEntry>> _cachedLocationPoliciesBySite = null;
    private static readonly object _policyScheduleLock = new object();
    private static readonly Dictionary<string, DateTime> _policyLastHostCheckUtc = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
    private static readonly Dictionary<string, DateTime> _policyAutoAttemptUtc = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
    private static readonly object _catalogVerCacheLock = new object();
    private static Dictionary<string, string> _cachedCatalogBaseVersions = null;
    private static Dictionary<string, string> _cachedCatalogVersions = null;
    private static Dictionary<string, string> _cachedRepoDeltaVersions = null;
    private static DateTime _cachedCatalogMtimeUtc = DateTime.MinValue;
    private static DateTime _cachedCatalogCheckedUtc = DateTime.MinValue;
    private static readonly Regex _validPolicyPkgRx = new Regex(@"^[a-zA-Z0-9][a-zA-Z0-9\.\+_\-]{0,127}$", RegexOptions.Compiled);
    private static readonly Regex _nupkgNameVerRx = new Regex(@"^(?<id>.+?)\.(?<ver>\d+(?:\.\d+){1,3}(?:-(?!.*\.\d+\.\d+)[0-9A-Za-z\-]+(?:\.[0-9A-Za-z\-]+)*)?)$", RegexOptions.Compiled);
    private static readonly Regex _validExtraHostTokRx = new Regex(@"^[A-Z0-9\*\-_\.]{1,64}$", RegexOptions.Compiled);

    public class LocationPackagePolicyEntry {
        public string SiteKey { get; set; }
        public string PackageId { get; set; }
        public string TargetScope { get; set; }
        public bool KeepUpdated { get; set; }
        public bool Enabled { get; set; }
        public string Note { get; set; }
        public string ExtraHosts { get; set; }
        public string UpdatedAt { get; set; }
        public string UpdatedBy { get; set; }
    }
        private static readonly object _supportThrottleLock = new object();
    private static readonly Dictionary<string, DateTime> _lastSupportReqUtc = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
    private static string TenantBrandName { get { return AppConfig.BrandName; } }
    private static string DefaultSmtpHost { get { return AppConfig.SmtpHost; } }
    private static int DefaultSmtpPort { get { return AppConfig.SmtpPort; } }
    private static string DefaultSmtpFromEmail { get { return AppConfig.SmtpFrom; } }
    private static string DefaultSmtpFromName { get { return AppConfig.SmtpFromName; } }
    private static string DefaultSmtpUser { get { return AppConfig.SmtpUser; } }
    private static volatile bool _rmmQueueJobsSchemaReady = false;

    private static string GetConnectionString() {
        string dbPath = System.Web.HttpContext.Current.Server.MapPath("~/App_Data/rmm.db");
        return "Data Source=" + dbPath + ";Version=3;BusyTimeout=20000;Default Timeout=30;Pooling=False;";
    }

    private static bool SqliteTableExists(SQLiteConnection conn, string tableName) {
        using (var cmd = new SQLiteCommand("SELECT 1 FROM sqlite_master WHERE type='table' AND name=@n COLLATE NOCASE LIMIT 1", conn)) {
            cmd.Parameters.AddWithValue("@n", tableName);
            object res = cmd.ExecuteScalar();
            return res != null && res != DBNull.Value;
        }
    }

    private static bool SqliteColumnExists(SQLiteConnection conn, string tableName, string colName) {
        using (var cmd = new SQLiteCommand("PRAGMA table_info(" + tableName + ")", conn))
        using (var r = cmd.ExecuteReader()) {
            while (r.Read()) {
                string cn = r["name"] as string ?? "";
                if (string.Equals(cn, colName, StringComparison.OrdinalIgnoreCase)) return true;
            }
        }
        return false;
    }

    private static byte[] GetOrCreateMasterKey() {
        string appData = System.Web.HttpContext.Current.Server.MapPath("~/App_Data");
        string keyPath = Path.Combine(appData, "rmm_master.key");
        if (_cachedMasterKey != null && _cachedMasterKey.Length == 32) {
            try {
                if (File.Exists(keyPath) && File.GetLastWriteTimeUtc(keyPath) == _cachedMasterKeyMtimeUtc) {
                    return _cachedMasterKey;
                }
            } catch {
                return _cachedMasterKey;
            }
        }
        lock (_cryptoInitLock) {
            if (!Directory.Exists(appData)) Directory.CreateDirectory(appData);

            if (File.Exists(keyPath)) {
                DateTime mtime = File.GetLastWriteTimeUtc(keyPath);
                if (_cachedMasterKey != null && _cachedMasterKey.Length == 32 && mtime == _cachedMasterKeyMtimeUtc) {
                    return _cachedMasterKey;
                }
                string b64 = File.ReadAllText(keyPath, Encoding.UTF8).Trim();
                byte[] loaded = Convert.FromBase64String(b64);
                if (loaded.Length == 32) {
                    _cachedMasterKey = loaded;
                    _cachedMasterKeyMtimeUtc = mtime;
                    return _cachedMasterKey;
                }
                throw new InvalidOperationException("rmm_master.key ist ungültig (Länge != 32 Bytes) – Überschreiben verweigert.");
            }

            byte[] newKey = new byte[32];
            using (var rng = new RNGCryptoServiceProvider()) {
                rng.GetBytes(newKey);
            }
            File.WriteAllText(keyPath, Convert.ToBase64String(newKey), new UTF8Encoding(false));
            _cachedMasterKey = newKey;
            _cachedMasterKeyMtimeUtc = File.GetLastWriteTimeUtc(keyPath);
            return _cachedMasterKey;
        }
    }

    private static void EnsureClientsApprovalSchema(SQLiteConnection conn) {
        if (_approvalSchemaInitialized) return;
        lock (_cryptoInitLock) {
            if (_approvalSchemaInitialized) return;
            try {
                if (!SqliteTableExists(conn, "Clients")) {
                    using (var createCmd = new SQLiteCommand(@"CREATE TABLE IF NOT EXISTS Clients (
                        Host TEXT PRIMARY KEY COLLATE NOCASE,
                        Secret TEXT,
                        Ip TEXT,
                        Timestamp TEXT,
                        Lat REAL,
                        Lon REAL,
                        Location TEXT,
                        Actions INTEGER DEFAULT 0,
                        ActionHistory TEXT,
                        SysInfo TEXT,
                        PendingUpdates TEXT,
                        RustDeskId TEXT,
                        RustDeskPwd TEXT,
                        CreatedAt TEXT,
                        Approved INTEGER NOT NULL DEFAULT 1
                    )", conn)) {
                        createCmd.ExecuteNonQuery();
                    }
                } else if (!SqliteColumnExists(conn, "Clients", "Approved")) {
                    using (var cmd = new SQLiteCommand("ALTER TABLE Clients ADD COLUMN Approved INTEGER NOT NULL DEFAULT 1", conn)) {
                        cmd.ExecuteNonQuery();
                    }
                }
                _approvalSchemaInitialized = true;
            } catch {}
        }
    }

    private static bool IsClientApprovedInDb(SQLiteConnection conn, string hostName) {
        if (string.IsNullOrWhiteSpace(hostName)) return false;
        try {
            if (!SqliteColumnExists(conn, "Clients", "Approved")) return true;
            using (var cmd = new SQLiteCommand("SELECT Approved FROM Clients WHERE UPPER(Host) = @h LIMIT 1", conn)) {
                cmd.Parameters.AddWithValue("@h", hostName.Trim().ToUpperInvariant());
                object v = cmd.ExecuteScalar();
                if (v == null || v == DBNull.Value) return true;
                return Convert.ToInt32(v) != 0;
            }
        } catch {
            return true;
        }
    }

    private static string ComputeSha256HexString(string input) {
        using (var sha = SHA256.Create()) {
            byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(input ?? ""));
            return BytesToHex(hash);
        }
    }

    private static string BuildSaltedKioskVerifierSpec(string plainPassword) {
        string candHex = ComputeSha256HexString(plainPassword ?? "");
        byte[] saltBytes = new byte[16];
        using (var rng = new RNGCryptoServiceProvider()) {
            rng.GetBytes(saltBytes);
        }
        string saltHex = BytesToHex(saltBytes);
        string verifierHex = ComputeSha256HexString(saltHex + ":" + candHex);
        return saltHex + ":" + verifierHex;
    }

    private static void InvalidateKioskAuthCache() {
        lock (_kioskAuthCacheLock) {
            _cachedKioskAuthSpec = null;
            _cachedKioskAuthLoadedUtc = DateTime.MinValue;
        }
    }

    private static string GetActiveKioskAuthSpec(SQLiteConnection conn) {
        lock (_kioskAuthCacheLock) {
            if (_cachedKioskAuthSpec != null && (DateTime.UtcNow - _cachedKioskAuthLoadedUtc).TotalSeconds < 15.0) {
                return _cachedKioskAuthSpec;
            }
        }
        string val = "";
        try {
            if (SqliteTableExists(conn, "RmmSettings")) {
                using (var cmd = new SQLiteCommand("SELECT SettingValue FROM RmmSettings WHERE SettingKey = 'kiosk_auth_verifier' LIMIT 1", conn)) {
                    object o = cmd.ExecuteScalar();
                    if (o != null && o != DBNull.Value) val = Convert.ToString(o).Trim();
                }
            }
        } catch {}
        lock (_kioskAuthCacheLock) {
            _cachedKioskAuthSpec = val ?? "";
            _cachedKioskAuthLoadedUtc = DateTime.UtcNow;
        }
        return val ?? "";
    }

    // Read-only view of the community package import (daily cycle of Process-RepoPackageQueue.ps1, files in App_Data)
    private static Dictionary<string, object> BuildRepoImportStatusResponse(JavaScriptSerializer js, string connStr) {
        string appData = HttpContext.Current.Server.MapPath("~/App_Data");
        Func<string, Dictionary<string, object>> readJson = name => {
            try {
                string path = Path.Combine(appData, name);
                if (!File.Exists(path)) return null;
                return js.Deserialize<Dictionary<string, object>>(File.ReadAllText(path, Encoding.UTF8));
            } catch { return null; }
        };
        Func<Dictionary<string, object>, string, string> str = (d, k) => {
            object v; return d != null && d.TryGetValue(k, out v) && v != null ? v.ToString() : "";
        };

        var packages = new List<Dictionary<string, object>>();
        var state = readJson("imported-packages.json");
        int offlineCount = 0, ownCount = 0;
        if (state != null) {
            foreach (var kv in state) {
                var e = kv.Value as Dictionary<string, object>;
                bool offline = string.Equals(str(e, "offline"), "true", StringComparison.OrdinalIgnoreCase);
                string mode = str(e, "mode");
                if (offline) offlineCount++;
                if (mode == "own") ownCount++;
                packages.Add(new Dictionary<string, object> {
                    { "id", kv.Key }, { "version", str(e, "version") }, { "upstream", str(e, "upstream") },
                    { "mode", mode }, { "offline", offline }, { "note", str(e, "note") }
                });
            }
        }
        packages.Sort((a, b) => string.CompareOrdinal((string)a["id"], (string)b["id"]));

        var failed = new List<Dictionary<string, object>>();
        var failedJson = readJson("package-failed.json");
        if (failedJson != null) {
            foreach (var kv in failedJson) {
                // Older versions stored only the version number
                var e = kv.Value as Dictionary<string, object>;
                failed.Add(new Dictionary<string, object> {
                    { "id", kv.Key }, { "version", e != null ? str(e, "version") : kv.Value == null ? "" : kv.Value.ToString() }, { "error", e != null ? str(e, "error") : "" }
                });
            }
            failed.Sort((a, b) => string.CompareOrdinal((string)a["id"], (string)b["id"]));
        }

        var missingDeps = new List<Dictionary<string, object>>();
        var depJson = readJson("package-dependencies.json");
        object missingObj;
        if (depJson != null && depJson.TryGetValue("missing", out missingObj) && missingObj is Dictionary<string, object>) {
            foreach (var kv in (Dictionary<string, object>)missingObj) {
                var e = kv.Value as Dictionary<string, object>;
                if (e != null) missingDeps.Add(new Dictionary<string, object> { { "id", kv.Key }, { "neededBy", str(e, "neededBy") }, { "error", str(e, "error") } });
            }
            missingDeps.Sort((a, b) => string.CompareOrdinal((string)a["id"], (string)b["id"]));
        }

        Dictionary<string, object> cycleOut = null;
        var cycle = readJson("package-cycle.json");
        if (cycle != null) {
            int next = 0; int.TryParse(str(cycle, "next"), out next);
            object listObj; int total = -1;
            if (cycle.TryGetValue("list", out listObj) && listObj is System.Collections.ICollection) total = ((System.Collections.ICollection)listObj).Count;
            // settings = "TOP_PACKAGES|refresh on|include list"
            string top = str(cycle, "settings").Split('|')[0];
            cycleOut = new Dictionary<string, object> {
                { "day", str(cycle, "day") }, { "next", next }, { "total", total }, { "done", next < 0 }, { "topPackages", top }
            };
        }

        string pausedUntil = "";
        try {
            string pausePath = Path.Combine(appData, "upstream-pause");
            long until;
            if (File.Exists(pausePath) && long.TryParse(File.ReadAllText(pausePath).Trim(), out until) && DateTimeOffset.UtcNow.ToUnixTimeSeconds() < until) {
                pausedUntil = DateTimeOffset.FromUnixTimeSeconds(until).ToLocalTime().ToString("dd.MM.yyyy HH:mm");
            }
        } catch {}

        // Value set in the dashboard (package-settings.json); otherwise what the last cycle used (TOP_PACKAGES of the worker)
        string topSetting = "";
        var settings = readJson("package-settings.json");
        if (settings != null) topSetting = str(settings, "topPackages");
        if (topSetting == "" && cycleOut != null) topSetting = (string)cycleOut["topPackages"];

        // Requests from the dashboard (single packages), newest first
        var queue = new List<Dictionary<string, object>>();
        try {
            using (var qConn = new SQLiteConnection(connStr)) {
                qConn.Open();
                EnsureCveSchema(qConn);
                using (var qCmd = new SQLiteCommand("SELECT PackageId, RequestedBy, RequestedAt, Status, LastError FROM RepoPackageQueue ORDER BY CASE Status WHEN 'downloading' THEN 0 WHEN 'pending' THEN 1 WHEN 'failed' THEN 2 ELSE 3 END, RowId DESC LIMIT 100", qConn))
                using (var qr = qCmd.ExecuteReader()) {
                    while (qr.Read()) {
                        queue.Add(new Dictionary<string, object> {
                            { "id", qr["PackageId"] as string ?? "" }, { "by", qr["RequestedBy"] as string ?? "" }, { "at", qr["RequestedAt"] as string ?? "" },
                            { "status", qr["Status"] as string ?? "" }, { "error", qr["LastError"] as string ?? "" }
                        });
                    }
                }
            }
        } catch {}

        return new Dictionary<string, object> {
            { "status", "ok" },
            { "packages", packages }, { "count", packages.Count }, { "offlineCount", offlineCount }, { "ownCount", ownCount },
            { "failed", failed }, { "missingDeps", missingDeps }, { "cycle", cycleOut }, { "pausedUntil", pausedUntil },
            { "topPackages", topSetting }, { "restartPending", File.Exists(Path.Combine(appData, "package-cycle.trigger")) },
            { "queue", queue }, { "uploads", ListOwnUploads(js) }
        };
    }

    // Upload of own .nupkg files from the dashboard. The browser sends pieces, so no request exceeds the usual body limit.
    // The worker publishes finished files (Publish-OwnPackage.ps1 -UploadDir): only it knows the key of the feed.
    private const long OwnUploadMaxBytes = 2L * 1024 * 1024 * 1024;
    private static readonly object OwnUploadLock = new object();
    private static string OwnUploadDir() { return Path.GetFullPath(Path.Combine(AppConfig.WebRoot, "..", "tmp", "own-uploads")); }

    private static Dictionary<string, object> OwnUploadError(int code, string message) {
        HttpContext.Current.Response.StatusCode = code;
        return new Dictionary<string, object> { { "status", "error" }, { "message", message } };
    }

    private static Dictionary<string, object> ReceiveOwnPackageChunk(HttpRequest req, JavaScriptSerializer js, string user) {
        string id = req.QueryString["id"] ?? "";
        string name = Regex.Replace(Path.GetFileName((req.QueryString["name"] ?? "").Replace('\\', '/')), @"[\p{C}]", "").Trim();
        long offset, total;
        if (!Regex.IsMatch(id, @"\A[0-9a-f]{32}\z")) return OwnUploadError(400, "invalid upload id");
        if (name.Length > 200 || !name.EndsWith(".nupkg", StringComparison.OrdinalIgnoreCase)) return OwnUploadError(400, "only .nupkg files are accepted");
        if (!long.TryParse(req.QueryString["offset"], NumberStyles.None, CultureInfo.InvariantCulture, out offset) ||
            !long.TryParse(req.QueryString["total"], NumberStyles.None, CultureInfo.InvariantCulture, out total) || total < 1) return OwnUploadError(400, "invalid offset or size");
        if (total > OwnUploadMaxBytes) return OwnUploadError(413, "the file is larger than " + (OwnUploadMaxBytes >> 30) + " GB, use ./rmmctl push on the server");

        string dir = OwnUploadDir();
        string part = Path.Combine(dir, id + ".part"), meta = Path.Combine(dir, id + ".json");
        lock (OwnUploadLock) {
            try {
                Directory.CreateDirectory(dir);
                // The answer to the last piece got lost and the browser asks again
                if (File.Exists(meta)) return new Dictionary<string, object> { { "status", "ok" }, { "received", total }, { "complete", true } };
                long have = File.Exists(part) ? new FileInfo(part).Length : 0;
                if (offset != have) {
                    // The browser continues at "received"
                    var conflict = OwnUploadError(409, "unexpected offset");
                    conflict["received"] = have;
                    return conflict;
                }
                if (offset == 0) {
                    foreach (string old in Directory.GetFiles(dir, "*.part"))
                        if (File.GetLastWriteTimeUtc(old) < DateTime.UtcNow.AddHours(-24)) File.Delete(old);
                    // Room for the upload, the hardened copy and the copy in the feed
                    if (new DriveInfo(dir).AvailableFreeSpace < total * 3 + 512L * 1024 * 1024) return OwnUploadError(507, "not enough free disk space on the server");
                }
                req.InputStream.Position = 0;
                long size = req.InputStream.Length;
                if (size == 0 || have + size > total) return OwnUploadError(400, "invalid size of the piece");
                if (offset == 0 && !(size > 4 && req.InputStream.ReadByte() == 'P' && req.InputStream.ReadByte() == 'K'))
                    return OwnUploadError(400, "this is not a .nupkg file (not a zip archive)");
                req.InputStream.Position = 0;
                using (var fs = new FileStream(part, FileMode.Append, FileAccess.Write, FileShare.None)) req.InputStream.CopyTo(fs);
                have += size;
                if (have < total) return new Dictionary<string, object> { { "status", "ok" }, { "received", have }, { "complete", false } };

                File.WriteAllText(meta, js.Serialize(new Dictionary<string, object> {
                    { "file", name }, { "size", total }, { "harden", req.QueryString["harden"] == "1" }, { "by", user },
                    { "at", DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss") }, { "status", "queued" }, { "message", "" }
                }), new UTF8Encoding(false));
                File.Move(part, Path.Combine(dir, id + ".nupkg"), true);
                return new Dictionary<string, object> { { "status", "ok" }, { "received", have }, { "complete", true } };
            } catch (Exception ex) {
                return OwnUploadError(500, "The file could not be stored: " + ex.Message);
            }
        }
    }

    private static List<Dictionary<string, object>> ListOwnUploads(JavaScriptSerializer js) {
        var list = new List<Dictionary<string, object>>();
        try {
            var files = new DirectoryInfo(OwnUploadDir()).GetFiles("*.json");
            Array.Sort(files, (a, b) => b.LastWriteTimeUtc.CompareTo(a.LastWriteTimeUtc));
            foreach (var f in files) {
                if (list.Count >= 50) break;
                try {
                    var e = js.Deserialize<Dictionary<string, object>>(File.ReadAllText(f.FullName, Encoding.UTF8));
                    if (e != null) { e["id"] = Path.GetFileNameWithoutExtension(f.Name); list.Add(e); }
                } catch {}
            }
        } catch {}
        return list;
    }

    // Number of most downloaded packages for the daily cycle (overrides TOP_PACKAGES) and "start now"
    private static Dictionary<string, object> SaveRepoImportSettings(Dictionary<string, object> payload, JavaScriptSerializer js, string user) {
        string appData = HttpContext.Current.Server.MapPath("~/App_Data");
        int top = -1;
        object topObj;
        if (payload != null && payload.TryGetValue("topPackages", out topObj) && topObj != null) int.TryParse(topObj.ToString(), out top);
        if (top < 0 || top > 10000) {
            HttpContext.Current.Response.StatusCode = 400;
            return new Dictionary<string, object> { { "status", "error" }, { "message", "topPackages must be between 0 and 10000" } };
        }
        object startObj;
        bool start = payload.TryGetValue("start", out startObj) && startObj != null && string.Equals(startObj.ToString(), "true", StringComparison.OrdinalIgnoreCase);
        try {
            string settingsPath = Path.Combine(appData, "package-settings.json");
            string tmp = settingsPath + ".tmp";
            File.WriteAllText(tmp, js.Serialize(new Dictionary<string, object> {
                { "topPackages", top }, { "changedBy", user }, { "changedAt", DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss") }
            }), new UTF8Encoding(false));
            File.Move(tmp, settingsPath, true);
            if (start) File.WriteAllText(Path.Combine(appData, "package-cycle.trigger"), DateTime.UtcNow.ToString("o"), new UTF8Encoding(false));
        } catch (Exception ex) {
            HttpContext.Current.Response.StatusCode = 500;
            return new Dictionary<string, object> { { "status", "error" }, { "message", "Settings could not be saved: " + ex.Message } };
        }
        return new Dictionary<string, object> { { "status", "ok" }, { "topPackages", top }, { "started", start } };
    }

    private static readonly object CommunitySearchLock = new object();
    private static DateTime _lastCommunitySearchUtc = DateTime.MinValue;

    // Search in the Chocolatey community repository for the dashboard. At most one request per second for the whole server,
    // and none while the imports pause after HTTP 403/429, so a search never makes a block of the own address longer.
    private static Dictionary<string, object> SearchCommunityPackages(string rawQuery, out int httpStatus) {
        httpStatus = 200;
        string q = (rawQuery ?? "").Trim();
        if (!Regex.IsMatch(q, @"^[A-Za-z0-9][A-Za-z0-9 ._+\-]{1,59}$")) {
            httpStatus = 400;
            return new Dictionary<string, object> { { "status", "error" }, { "message", "Search term: 2-60 letters, digits, space, . _ + -" } };
        }
        try {
            string pausePath = HttpContext.Current.Server.MapPath("~/App_Data/upstream-pause");
            long until;
            if (File.Exists(pausePath) && long.TryParse(File.ReadAllText(pausePath).Trim(), out until) && DateTimeOffset.UtcNow.ToUnixTimeSeconds() < until) {
                httpStatus = 503;
                return new Dictionary<string, object> { { "status", "error" }, { "message", "Community repository paused until " + DateTimeOffset.FromUnixTimeSeconds(until).ToLocalTime().ToString("HH:mm") + " (HTTP 403/429)" } };
            }
        } catch {}

        lock (CommunitySearchLock) {
            double waitMs = 1000 - (DateTime.UtcNow - _lastCommunitySearchUtc).TotalMilliseconds;
            if (waitMs > 0) System.Threading.Thread.Sleep((int)waitMs);
            _lastCommunitySearchUtc = DateTime.UtcNow;
        }

        var results = new List<Dictionary<string, object>>();
        try {
            string url = "https://community.chocolatey.org/api/v2/Search()?searchTerm=" + Uri.EscapeDataString("'" + q.Replace("'", "''") + "'")
                + "&targetFramework=%27%27&includePrerelease=false&%24filter=IsLatestVersion&%24top=30";
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.Timeout = 20000;
            req.UserAgent = "CRMM-Dashboard";
            string xml;
            using (var resp = (HttpWebResponse)req.GetResponse())
            using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) {
                xml = sr.ReadToEnd();
            }
            var doc = new System.Xml.XmlDocument { XmlResolver = null };
            doc.LoadXml(xml);
            foreach (System.Xml.XmlNode entry in doc.SelectNodes("//*[local-name()='entry']")) {
                Func<string, string> prop = name => {
                    var n = entry.SelectSingleNode(".//*[local-name()='properties']/*[local-name()='" + name + "']");
                    return n == null ? "" : n.InnerText.Trim();
                };
                var idNode = entry.SelectSingleNode("*[local-name()='title']");
                string id = (idNode == null ? "" : idNode.InnerText).Trim().ToLowerInvariant();
                if (!Regex.IsMatch(id, @"^[a-z0-9][a-z0-9._+\-]{0,99}$")) continue;
                long downloads; long.TryParse(prop("DownloadCount"), out downloads);
                string summary = prop("Summary");
                if (summary.Length > 160) summary = summary.Substring(0, 157) + "...";
                results.Add(new Dictionary<string, object> {
                    { "id", id }, { "version", prop("Version") }, { "title", prop("Title") }, { "summary", summary }, { "downloads", downloads }
                });
            }
        } catch (WebException wex) {
            var wr = wex.Response as HttpWebResponse;
            int code = wr == null ? 0 : (int)wr.StatusCode;
            httpStatus = 502;
            return new Dictionary<string, object> { { "status", "error" }, { "message", code == 429 || code == 403
                ? "Community repository is throttling (HTTP " + code + "), please try again in a few minutes"
                : "Community repository not reachable: " + wex.Message } };
        } catch (Exception ex) {
            httpStatus = 502;
            return new Dictionary<string, object> { { "status", "error" }, { "message", "Search failed: " + ex.Message } };
        }
        results.Sort((a, b) => ((long)b["downloads"]).CompareTo((long)a["downloads"]));
        return new Dictionary<string, object> { { "status", "ok" }, { "results", results } };
    }

    private static Dictionary<string, object> BuildSecurityStatusResponse(SQLiteConnection conn, JavaScriptSerializer js) {
        EnsureClientsApprovalSchema(conn);
        var pendingList = new List<Dictionary<string, object>>();
        try {
            if (SqliteTableExists(conn, "Clients") && SqliteColumnExists(conn, "Clients", "Approved")) {
                using (var cmd = new SQLiteCommand("SELECT Host, Ip, Location, Timestamp, CreatedAt, SysInfo FROM Clients WHERE Approved = 0 ORDER BY rowid DESC LIMIT 100", conn))
                using (var r = cmd.ExecuteReader()) {
                    while (r.Read()) {
                        string h = (r["Host"] as string ?? "").Trim();
                        if (string.IsNullOrEmpty(h)) continue;
                        if (IsHostBlacklisted(h, conn)) continue;
                        string osLabel = "";
                        string sysRaw = r["SysInfo"] as string ?? "";
                        if (!string.IsNullOrEmpty(sysRaw)) {
                            try {
                                var sDict = js.Deserialize<Dictionary<string, object>>(sysRaw);
                                if (sDict != null && sDict.ContainsKey("os") && sDict["os"] != null) {
                                    osLabel = Convert.ToString(sDict["os"]).Trim();
                                }
                            } catch {}
                        }
                        pendingList.Add(new Dictionary<string, object> {
                            { "host", h },
                            { "ip", (r["Ip"] as string ?? "").Trim() },
                            { "location", (r["Location"] as string ?? "").Trim() },
                            { "timestamp", (r["Timestamp"] as string ?? "").Trim() },
                            { "createdAt", (r["CreatedAt"] as string ?? "").Trim() },
                            { "os", osLabel }
                        });
                    }
                }
            }
        } catch {}

        bool customKiosk = false;
        string kioskUpdAt = "";
        string kioskUpdBy = "";
        try {
            if (SqliteTableExists(conn, "RmmSettings")) {
                using (var kCmd = new SQLiteCommand("SELECT SettingValue, UpdatedAt, UpdatedBy FROM RmmSettings WHERE SettingKey = 'kiosk_auth_verifier' LIMIT 1", conn))
                using (var kr = kCmd.ExecuteReader()) {
                    if (kr.Read()) {
                        string kv = (kr["SettingValue"] as string ?? "").Trim();
                        customKiosk = !string.IsNullOrEmpty(kv) && !string.Equals(kv, "DEFAULT", StringComparison.OrdinalIgnoreCase);
                        kioskUpdAt = (kr["UpdatedAt"] as string ?? "").Trim();
                        kioskUpdBy = (kr["UpdatedBy"] as string ?? "").Trim();
                    }
                }
            }
        } catch {}

        return new Dictionary<string, object> {
            { "status", "ok" },
            { "bootstrapToken", ComputeAgentBootstrapToken() },
            { "pendingApprovals", pendingList },
            { "kioskAuth", new Dictionary<string, object> {
                { "customConfigured", customKiosk },
                { "updatedAt", kioskUpdAt },
                { "updatedBy", kioskUpdBy }
            } }
        };
    }

    private static string ComputeAgentBootstrapToken() {
        byte[] master = GetOrCreateMasterKey();
        using (var hmac = new HMACSHA256(master)) {
            byte[] mac = hmac.ComputeHash(Encoding.UTF8.GetBytes("RMM-Agent-Bootstrap-v1"));
            byte[] shortMac = new byte[16];
            System.Buffer.BlockCopy(mac, 0, shortMac, 0, 16);
            return BytesToHex(shortMac);
        }
    }

    private static byte[] ComputePikettTokenSubKey() {
        byte[] master = GetOrCreateMasterKey();
        using (var hmac = new HMACSHA256(master)) {
            return hmac.ComputeHash(Encoding.UTF8.GetBytes("RMM-Pikett-ReadOnly-SubKey-v1"));
        }
    }

    private static long GetUnixTimeSecondsNow() {
        return (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
    }

    private static string IssuePikettReadOnlyToken(string username, out long expiresUnixSec) {
        expiresUnixSec = 0L;
        string cleanUser = SanitizeActor(username);
        if (string.IsNullOrEmpty(cleanUser)) return "";
        expiresUnixSec = GetUnixTimeSecondsNow() + (90L * 86400L);
        string payload = "pkt1." + cleanUser + "." + expiresUnixSec.ToString(CultureInfo.InvariantCulture);
        byte[] subKey = ComputePikettTokenSubKey();
        using (var hmac = new HMACSHA256(subKey)) {
            string sigHex = BytesToHex(hmac.ComputeHash(Encoding.UTF8.GetBytes(payload))).ToLowerInvariant();
            return payload + "." + sigHex;
        }
    }

    private static bool ValidatePikettReadOnlyToken(string rawToken, out string username, out long expiresUnixSec) {
        username = "";
        expiresUnixSec = 0L;
        if (string.IsNullOrWhiteSpace(rawToken)) return false;
        string t = rawToken.Trim();
        var m = Regex.Match(t, @"^pkt1\.([a-zA-Z0-9._\-]{1,64})\.(\d{9,12})\.([0-9a-fA-F]{64})$");
        if (!m.Success) return false;
        long expSec;
        if (!long.TryParse(m.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out expSec)) return false;
        if (expSec <= GetUnixTimeSecondsNow()) return false;
        string u = SanitizeActor(m.Groups[1].Value);
        if (string.IsNullOrEmpty(u)) return false;
        string payload = "pkt1." + m.Groups[1].Value + "." + m.Groups[2].Value;
        string givenSig = m.Groups[3].Value.ToLowerInvariant();
        byte[] subKey = ComputePikettTokenSubKey();
        string expectedSig;
        using (var hmac = new HMACSHA256(subKey)) {
            expectedSig = BytesToHex(hmac.ComputeHash(Encoding.UTF8.GetBytes(payload))).ToLowerInvariant();
        }
        if (!ConstantTimeEquals(givenSig, expectedSig)) return false;
        username = u;
        expiresUnixSec = expSec;
        return true;
    }

    private static void ForwardAutheliaSetCookieHeader(HttpWebResponse vResp) {
        if (vResp == null || vResp.Headers == null) return;
        var ctx = HttpContext.Current;
        if (ctx == null || ctx.Response == null || ctx.Items == null) return;
        if (ctx.Items["__authelia_sc_fwd"] != null) return;
        string[] setCookies = null;
        try { setCookies = vResp.Headers.GetValues("Set-Cookie"); } catch {}
        if (setCookies == null || setCookies.Length == 0) return;
        bool forwarded = false;
        for (int i = 0; i < setCookies.Length; i++) {
            string sc = (setCookies[i] ?? "").Trim();
            if (sc.StartsWith("authelia_session=", StringComparison.OrdinalIgnoreCase)) {
                try {
                    ctx.Response.Headers.Add("Set-Cookie", sc);
                    forwarded = true;
                } catch (PlatformNotSupportedException) {
                    try {
                        ctx.Response.AppendHeader("Set-Cookie", sc);
                        forwarded = true;
                    } catch {}
                } catch {}
            }
        }
        if (forwarded) ctx.Items["__authelia_sc_fwd"] = true;
    }

    private static bool HasValidEnrolledClientSecret(HttpRequest req) {
        if (req == null) return false;
        string secret = (req.Headers["X-Host-Secret"] ?? "").Trim();
        if (secret.Length < 16) return false;
        string hintHost = (req.QueryString["host"] ?? "").Trim().ToUpperInvariant();
        try {
            using (var conn = new SQLiteConnection(GetConnectionString())) {
                conn.Open();
                if (!SqliteTableExists(conn, "Clients")) return false;
                bool hasApprCol = SqliteColumnExists(conn, "Clients", "Approved");
                if (!string.IsNullOrEmpty(hintHost)) {
                    string sql1 = hasApprCol
                        ? "SELECT Secret, Approved FROM Clients WHERE UPPER(Host) = @h LIMIT 1"
                        : "SELECT Secret, 1 AS Approved FROM Clients WHERE UPPER(Host) = @h LIMIT 1";
                    using (var cmd = new SQLiteCommand(sql1, conn)) {
                        cmd.Parameters.AddWithValue("@h", hintHost);
                        using (var r = cmd.ExecuteReader()) {
                            if (r.Read()) {
                                if (Convert.ToInt32(r["Approved"] == DBNull.Value ? 1 : r["Approved"]) == 0) return false;
                                string dbSec = (r["Secret"] as string ?? "").Trim();
                                return !string.IsNullOrEmpty(dbSec) && VerifySecret(secret, dbSec);
                            }
                        }
                    }
                }
                string sqlAll = hasApprCol
                    ? "SELECT Secret FROM Clients WHERE Approved != 0 AND Secret IS NOT NULL AND Secret != ''"
                    : "SELECT Secret FROM Clients WHERE Secret IS NOT NULL AND Secret != ''";
                using (var cmdAll = new SQLiteCommand(sqlAll, conn))
                using (var rAll = cmdAll.ExecuteReader()) {
                    while (rAll.Read()) {
                        string dbSec = (rAll["Secret"] as string ?? "").Trim();
                        if (!string.IsNullOrEmpty(dbSec) && VerifySecret(secret, dbSec)) return true;
                    }
                }
            }
        } catch {}
        return false;
    }

    private static bool IsAuthorizedForAgentDownload(HttpRequest req, out string expectedBootstrapToken) {
        expectedBootstrapToken = ComputeAgentBootstrapToken();
        if (req == null) return false;
        string incomingBt = (req.QueryString["bt"] ?? req.Headers["X-Bootstrap-Token"] ?? "").Trim().ToLowerInvariant();
        if (!string.IsNullOrEmpty(incomingBt) && ConstantTimeEquals(incomingBt, expectedBootstrapToken)) {
            return true;
        }
        if (HasValidEnrolledClientSecret(req)) {
            return true;
        }
        if (!string.IsNullOrEmpty(ResolveAutheliaUsername(req))) {
            return true;
        }
        return false;
    }

    private static void GetDerivedKeys(out byte[] encKey, out byte[] macKey) {
        string masterB64 = Convert.ToBase64String(GetOrCreateMasterKey());
        using (var sha = SHA256.Create()) {
            encKey = sha.ComputeHash(Encoding.UTF8.GetBytes("CRMM_AES256_ENC_V1|" + masterB64));
            macKey = sha.ComputeHash(Encoding.UTF8.GetBytes("CRMM_HMAC256_MAC_V1|" + masterB64));
        }
    }

    private static string BytesToHex(byte[] bytes) {
        var sb = new StringBuilder(bytes.Length * 2);
        for (int i = 0; i < bytes.Length; i++) {
            sb.Append(bytes[i].ToString("x2"));
        }
        return sb.ToString();
    }

    private static bool ConstantTimeEquals(string a, string b) {
        if (a == null || b == null || a.Length != b.Length) return false;
        int diff = 0;
        for (int i = 0; i < a.Length; i++) {
            diff |= (a[i] ^ b[i]);
        }
        return diff == 0;
    }

    private static bool ConstantTimeEqualsBytes(byte[] a, byte[] b) {
        if (a == null || b == null || a.Length != b.Length) return false;
        int diff = 0;
        for (int i = 0; i < a.Length; i++) {
            diff |= (a[i] ^ b[i]);
        }
        return diff == 0;
    }

    private static string HashSecret(string plainSecret) {
        if (string.IsNullOrEmpty(plainSecret)) return "";
        if (plainSecret.StartsWith("HASH:v1:", StringComparison.Ordinal)) return plainSecret;

        byte[] salt = new byte[8];
        using (var rng = new RNGCryptoServiceProvider()) {
            rng.GetBytes(salt);
        }
        string saltHex = BytesToHex(salt);
        using (var sha = SHA256.Create()) {
            byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(saltHex + ":" + plainSecret));
            return "HASH:v1:" + saltHex + ":" + BytesToHex(hash);
        }
    }

    private static bool VerifySecret(string incomingPlainSecret, string dbStoredSecret) {
        if (string.IsNullOrEmpty(incomingPlainSecret) || string.IsNullOrEmpty(dbStoredSecret)) return false;
        if (dbStoredSecret.StartsWith("HASH:v1:", StringComparison.Ordinal)) {
            string[] parts = dbStoredSecret.Split(':');
            if (parts.Length != 4) return false;
            string saltHex = parts[2];
            string expectedHashHex = parts[3];
            using (var sha = SHA256.Create()) {
                byte[] actualHash = sha.ComputeHash(Encoding.UTF8.GetBytes(saltHex + ":" + incomingPlainSecret));
                return ConstantTimeEquals(BytesToHex(actualHash), expectedHashHex.ToLowerInvariant());
            }
        }
        return ConstantTimeEquals(incomingPlainSecret, dbStoredSecret);
    }

    private static string EncryptField(string plainText) {
        if (string.IsNullOrEmpty(plainText)) return "";
        if (plainText.StartsWith("ENC:v1:", StringComparison.Ordinal)) return plainText;

        byte[] encKey, macKey;
        GetDerivedKeys(out encKey, out macKey);

        using (var aes = Aes.Create()) {
            aes.KeySize = 256;
            aes.BlockSize = 128;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = encKey;
            aes.GenerateIV();
            byte[] iv = aes.IV;

            byte[] plainBytes = Encoding.UTF8.GetBytes(plainText);
            byte[] cipherBytes;
            using (var enc = aes.CreateEncryptor()) {
                cipherBytes = enc.TransformFinalBlock(plainBytes, 0, plainBytes.Length);
            }

            byte[] combined = new byte[iv.Length + cipherBytes.Length];
            System.Buffer.BlockCopy(iv, 0, combined, 0, iv.Length);
            System.Buffer.BlockCopy(cipherBytes, 0, combined, iv.Length, cipherBytes.Length);

            byte[] macBytes;
            using (var hmac = new HMACSHA256(macKey)) {
                macBytes = hmac.ComputeHash(combined);
            }

            return "ENC:v1:" + Convert.ToBase64String(iv) + ":" + Convert.ToBase64String(cipherBytes) + ":" + Convert.ToBase64String(macBytes);
        }
    }

    private static string DecryptField(string storedText) {
        if (string.IsNullOrEmpty(storedText)) return "";
        if (!storedText.StartsWith("ENC:v1:", StringComparison.Ordinal)) return storedText;

        try {
            string[] parts = storedText.Split(':');
            if (parts.Length != 5) return "";

            byte[] iv = Convert.FromBase64String(parts[2]);
            byte[] cipherBytes = Convert.FromBase64String(parts[3]);
            byte[] expectedMac = Convert.FromBase64String(parts[4]);

            byte[] encKey, macKey;
            GetDerivedKeys(out encKey, out macKey);

            byte[] combined = new byte[iv.Length + cipherBytes.Length];
            System.Buffer.BlockCopy(iv, 0, combined, 0, iv.Length);
            System.Buffer.BlockCopy(cipherBytes, 0, combined, iv.Length, cipherBytes.Length);

            using (var hmac = new HMACSHA256(macKey)) {
                byte[] actualMac = hmac.ComputeHash(combined);
                if (!ConstantTimeEqualsBytes(actualMac, expectedMac)) return "";
            }

            using (var aes = Aes.Create()) {
                aes.KeySize = 256;
                aes.BlockSize = 128;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = encKey;
                aes.IV = iv;
                using (var dec = aes.CreateDecryptor()) {
                    byte[] plainBytes = dec.TransformFinalBlock(cipherBytes, 0, cipherBytes.Length);
                    return Encoding.UTF8.GetString(plainBytes);
                }
            }
        } catch {
            return "";
        }
    }

    private static string SanitizeRustDeskId(string raw) {
        if (string.IsNullOrWhiteSpace(raw)) return "";
        string s = raw.Trim('\'', '"', ' ', '\t', '\r', '\n');
        if (s == "-" || s.Length == 0) return "";
        s = Regex.Replace(s, @"\s+", " ");
        string digits = s.Replace(" ", "");
        if (digits.Length < 6 || digits.Length > 15 || !Regex.IsMatch(digits, @"^[0-9]+$")) {
            return "";
        }
        return s;
    }

    private static string StripRustDeskPwdFromSysInfo(string sysJson, out string extractedPwd) {
        extractedPwd = "";
        if (string.IsNullOrWhiteSpace(sysJson)) return sysJson;
        try {
            var js = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
            var dict = js.Deserialize<Dictionary<string, object>>(sysJson);
            if (dict != null) {
                bool modified = false;
                if (dict.ContainsKey("rustdeskId")) {
                    string cleanSysId = dict["rustdeskId"] != null ? SanitizeRustDeskId(dict["rustdeskId"].ToString()) : "";
                    if ((dict["rustdeskId"] as string ?? "") != cleanSysId) {
                        dict["rustdeskId"] = cleanSysId;
                        modified = true;
                    }
                }
                if (dict.ContainsKey("RustDeskId")) {
                    string cleanSysId2 = dict["RustDeskId"] != null ? SanitizeRustDeskId(dict["RustDeskId"].ToString()) : "";
                    if ((dict["RustDeskId"] as string ?? "") != cleanSysId2) {
                        dict["RustDeskId"] = cleanSysId2;
                        modified = true;
                    }
                }
                if (dict.ContainsKey("rustdeskPwd")) {
                    if (dict["rustdeskPwd"] != null) {
                        extractedPwd = dict["rustdeskPwd"].ToString().Trim('\'', '"', ' ');
                    }
                    dict.Remove("rustdeskPwd");
                    modified = true;
                }
                if (dict.ContainsKey("RustDeskPwd")) {
                    if (string.IsNullOrEmpty(extractedPwd) && dict["RustDeskPwd"] != null) {
                        extractedPwd = dict["RustDeskPwd"].ToString().Trim('\'', '"', ' ');
                    }
                    dict.Remove("RustDeskPwd");
                    modified = true;
                }
                if (modified) {
                    return js.Serialize(dict);
                }
                return sysJson;
            }
        } catch {}
        return "";
    }

    private static void EnsureSecurityMigration(SQLiteConnection conn) {
        if (_securityMigrationCompleted) return;
        lock (_cryptoInitLock) {
            if (_securityMigrationCompleted) return;
            try {
                try {
                    string curJm = "";
                    using (var jmChk = new SQLiteCommand("PRAGMA journal_mode;", conn)) {
                        curJm = (jmChk.ExecuteScalar() as string ?? "").Trim();
                    }
                    if (!string.Equals(curJm, "delete", StringComparison.OrdinalIgnoreCase)) {
                        using (var walCmd = new SQLiteCommand("PRAGMA journal_mode=DELETE;", conn)) {
                            walCmd.ExecuteNonQuery();
                        }
                    }
                    if (SqliteTableExists(conn, "Jobs")) {
                        bool hasIdx = false;
                        using (var ixChk = new SQLiteCommand("SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_jobs_host_status' LIMIT 1", conn)) {
                            object ixRes = ixChk.ExecuteScalar();
                            hasIdx = (ixRes != null && ixRes != DBNull.Value);
                        }
                        if (!hasIdx) {
                            using (var ixCmd = new SQLiteCommand("CREATE INDEX IF NOT EXISTS idx_jobs_host_status ON Jobs(Host, Status);", conn)) {
                                ixCmd.ExecuteNonQuery();
                            }
                        }
                    }
                } catch {}
                if (SqliteTableExists(conn, "Clients")) {
                    if (!SqliteColumnExists(conn, "Clients", "RustDeskId")) {
                        try { using (var c1 = new SQLiteCommand("ALTER TABLE Clients ADD COLUMN RustDeskId TEXT", conn)) { c1.ExecuteNonQuery(); } } catch {}
                    }
                    if (!SqliteColumnExists(conn, "Clients", "RustDeskPwd")) {
                        try { using (var c2 = new SQLiteCommand("ALTER TABLE Clients ADD COLUMN RustDeskPwd TEXT", conn)) { c2.ExecuteNonQuery(); } } catch {}
                    }
                    if (!SqliteColumnExists(conn, "Clients", "PendingUpdates")) {
                        try { using (var c3 = new SQLiteCommand("ALTER TABLE Clients ADD COLUMN PendingUpdates TEXT", conn)) { c3.ExecuteNonQuery(); } } catch {}
                    }
                    if (!SqliteColumnExists(conn, "Clients", "CreatedAt")) {
                        try { using (var c4 = new SQLiteCommand("ALTER TABLE Clients ADD COLUMN CreatedAt TEXT", conn)) { c4.ExecuteNonQuery(); } } catch {}
                    }
                }
                var rowsToUpdate = new List<Tuple<string, string, string, string>>();
                using (var cmd = new SQLiteCommand("SELECT Host, Secret, RustDeskPwd, SysInfo FROM Clients WHERE (Secret IS NOT NULL AND Secret <> '' AND Secret NOT LIKE 'HASH:v1:%') OR (RustDeskPwd IS NOT NULL AND RustDeskPwd <> '' AND RustDeskPwd NOT LIKE 'ENC:v1:%') OR (SysInfo LIKE '%rustdeskPwd%')", conn)) {
                    using (var r = cmd.ExecuteReader()) {
                        while (r.Read()) {
                            string h = r["Host"] as string ?? "";
                            string sec = r["Secret"] as string ?? "";
                            string pwd = (r["RustDeskPwd"] as string ?? "").Trim('\'', '"', ' ');
                            string sys = r["SysInfo"] as string ?? "";
                            if (!string.IsNullOrEmpty(h)) {
                                rowsToUpdate.Add(Tuple.Create(h, sec, pwd, sys));
                            }
                        }
                    }
                }

                if (rowsToUpdate.Count > 0) {
                    using (var tran = conn.BeginTransaction()) {
                        foreach (var item in rowsToUpdate) {
                            string h = item.Item1;
                            string sec = item.Item2;
                            string pwd = item.Item3;
                            string sys = item.Item4;

                            string extractedSysPwd;
                            string cleanedSys = StripRustDeskPwdFromSysInfo(sys, out extractedSysPwd);
                            if (string.IsNullOrEmpty(pwd) && !string.IsNullOrEmpty(extractedSysPwd) && extractedSysPwd != "-") {
                                pwd = extractedSysPwd;
                            }

                            string newSec = !string.IsNullOrEmpty(sec) ? HashSecret(sec) : sec;
                            string newPwd = (!string.IsNullOrEmpty(pwd) && pwd != "-") ? EncryptField(pwd) : "";

                            using (var upd = new SQLiteCommand("UPDATE Clients SET Secret = @sec, RustDeskPwd = @pwd, SysInfo = @sys WHERE Host = @host", conn, tran)) {
                                upd.Parameters.AddWithValue("@sec", newSec);
                                upd.Parameters.AddWithValue("@pwd", !string.IsNullOrEmpty(newPwd) ? (object)newPwd : DBNull.Value);
                                upd.Parameters.AddWithValue("@sys", !string.IsNullOrEmpty(cleanedSys) ? (object)cleanedSys : DBNull.Value);
                                upd.Parameters.AddWithValue("@host", h);
                                upd.ExecuteNonQuery();
                            }
                        }
                        tran.Commit();
                    }
                    try {
                        using (var vac = new SQLiteCommand("PRAGMA secure_delete = ON; VACUUM;", conn)) {
                            vac.ExecuteNonQuery();
                        }
                    } catch {}
                }
                _securityMigrationCompleted = true;
            } catch {}
        }
    }

    private static string SanitizeActor(string raw) {
        if (string.IsNullOrWhiteSpace(raw)) return "";
        string cleaned = Regex.Replace(raw.Trim(), @"[^a-zA-Z0-9._@-]", "");
        return cleaned.Length > 64 ? cleaned.Substring(0, 64) : cleaned;
    }

    private static string _cachedRmmApiToken = null;

    private static string GetOrCreateRmmApiToken() {
        if (!string.IsNullOrEmpty(_cachedRmmApiToken)) return _cachedRmmApiToken;
        lock (_cryptoInitLock) {
            if (!string.IsNullOrEmpty(_cachedRmmApiToken)) return _cachedRmmApiToken;
            string appData = System.Web.HttpContext.Current.Server.MapPath("~/App_Data");
            if (!Directory.Exists(appData)) Directory.CreateDirectory(appData);
            string tokenPath = Path.Combine(appData, "rmm_api.token");
            if (File.Exists(tokenPath)) {
                string existing = File.ReadAllText(tokenPath, Encoding.UTF8).Trim();
                if (existing.Length >= 32) {
                    _cachedRmmApiToken = existing;
                    return _cachedRmmApiToken;
                }
            }
            byte[] rnd = new byte[32];
            using (var rng = new RNGCryptoServiceProvider()) {
                rng.GetBytes(rnd);
            }
            string created = "rmm_" + BytesToHex(rnd);
            File.WriteAllText(tokenPath, created, new UTF8Encoding(false));
            _cachedRmmApiToken = created;
            return _cachedRmmApiToken;
        }
    }

    private static bool IsValidZabbixWebhookToken(string incomingToken) {
        string tok = (incomingToken ?? "").Trim();
        if (tok.Length < 16) return false;
        string envToken = Environment.GetEnvironmentVariable("RMM_ZABBIX_TOKEN") ?? "";
        if (envToken.Length >= 16 && ConstantTimeEqualsBytes(Encoding.UTF8.GetBytes(tok), Encoding.UTF8.GetBytes(envToken))) return true;

        try {
            using (var conn = new SQLiteConnection(GetConnectionString())) {
                conn.Open();
                if (SqliteTableExists(conn, "RmmSettings")) {
                    using (var cmd = new SQLiteCommand("SELECT SettingKey, SettingValue FROM RmmSettings WHERE SettingKey IN ('zabbix_webhook_tokens', 'zabbix_disable_legacy_token')", conn))
                    using (var r = cmd.ExecuteReader()) {
                        while (r.Read()) {
                            string k = (r["SettingKey"] as string ?? "").Trim();
                            string v = (r["SettingValue"] as string ?? "").Trim();
                            if (string.Equals(k, "zabbix_webhook_tokens", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(v)) {
                                string plainList = DecryptField(v);
                                if (!string.IsNullOrEmpty(plainList)) {
                                    string[] entries = plainList.Split(new char[] { ',', ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                                    byte[] inBytes = Encoding.UTF8.GetBytes(tok);
                                    foreach (string rawEntry in entries) {
                                        string candidate = rawEntry.Trim();
                                        int eqIdx = candidate.IndexOf('=');
                                        if (eqIdx > 0 && eqIdx < candidate.Length - 1) {
                                            candidate = candidate.Substring(eqIdx + 1).Trim();
                                        }
                                        if (candidate.Length >= 16 && ConstantTimeEqualsBytes(inBytes, Encoding.UTF8.GetBytes(candidate))) {
                                            return true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } catch {}

        return false;
    }

    private static bool IsAutoRustDeskEmailEnabled(SQLiteConnection conn) {
        try {
            if (conn != null && SqliteTableExists(conn, "RmmSettings")) {
                using (var cmd = new SQLiteCommand("SELECT SettingValue FROM RmmSettings WHERE SettingKey = 'rustdesk_auto_mail_enabled' LIMIT 1", conn)) {
                    string val = (cmd.ExecuteScalar() as string ?? "").Trim();
                    return (val == "1" || string.Equals(val, "true", StringComparison.OrdinalIgnoreCase));
                }
            }
        } catch {}
        return false;
    }

    private static bool IsCallerIpAuthorizedForDesktopSupport(SQLiteConnection conn, string targetHost, string callerIp) {
        string ip = (callerIp ?? "").Trim();
        if (string.IsNullOrEmpty(ip) || string.IsNullOrEmpty(targetHost)) return false;
        if (ip == "127.0.0.1" || ip == "::1") return true;
        try {
            string dbIp = "";
            using (var cmd = new SQLiteCommand("SELECT Ip FROM Clients WHERE UPPER(Host) = @h LIMIT 1", conn)) {
                cmd.Parameters.AddWithValue("@h", targetHost.Trim().ToUpperInvariant());
                object o = cmd.ExecuteScalar();
                if (o == null || o == DBNull.Value) return false;
                dbIp = Convert.ToString(o).Trim();
            }
            if (!string.IsNullOrEmpty(dbIp) && string.Equals(dbIp, ip, StringComparison.OrdinalIgnoreCase)) {
                return true;
            }
            string hostSk, hostLoc, callerSk, callerLoc;
            double lat1, lon1, lat2, lon2;
            ResolveClientLocationWithKeyConn(conn, targetHost, dbIp, "", out hostSk, out hostLoc, out lat1, out lon1);
            ResolveClientLocationWithKeyConn(conn, "", ip, "", out callerSk, out callerLoc, out lat2, out lon2);
            if (!string.IsNullOrEmpty(callerSk) &&
                !string.Equals(callerSk, "UNBEKANNT", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(callerSk, "__BLACKLIST__", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(hostSk, callerSk, StringComparison.OrdinalIgnoreCase)) {
                return true;
            }
        } catch {}
        return false;
    }

    private static bool IsTrustedReverseProxyIp(string rawIp) {
        if (string.IsNullOrWhiteSpace(rawIp)) return false;
        string clean = rawIp.Trim();
        IPAddress ip;
        if (!IPAddress.TryParse(clean, out ip)) return false;
        if (IPAddress.IsLoopback(ip)) return true;

        string configuredProxies = (System.Configuration.ConfigurationManager.AppSettings["TrustedProxyIps"] ?? "").Trim();
        if (!string.IsNullOrEmpty(configuredProxies)) {
            foreach (string p in configuredProxies.Split(new char[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries)) {
                if (string.Equals(clean, p.Trim(), StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }


        return false;
    }

    private static string ResolveTrustedClientIp(HttpRequest req) {
        if (req == null) return "0.0.0.0";
        string remoteAddr = (req.ServerVariables["REMOTE_ADDR"] ?? "").Trim();
        if (IsTrustedReverseProxyIp(remoteAddr)) {
            // 1. Primär: X-Real-IP wird von NPMplus direkt auf $remote_addr überschrieben (nicht durch Clients fälschbar)
            string realIp = (req.ServerVariables["HTTP_X_REAL_IP"] ?? "").Trim();
            IPAddress parsedReal;
            if (!string.IsNullOrEmpty(realIp) && IPAddress.TryParse(realIp, out parsedReal)) {
                return parsedReal.ToString();
            }
            // 2. Fallback: Letzter (vom Reverse-Proxy angehängter) Eintrag aus X-Forwarded-For, NIEMALS der erste Eintrag!
            string xff = (req.ServerVariables["HTTP_X_FORWARDED_FOR"] ?? "").Trim();
            if (!string.IsNullOrEmpty(xff)) {
                string[] hops = xff.Split(new char[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
                for (int hi = hops.Length - 1; hi >= 0; hi--) {
                    IPAddress parsedXff;
                    if (IPAddress.TryParse(hops[hi].Trim(), out parsedXff)) {
                        return parsedXff.ToString();
                    }
                }
            }
        }
        IPAddress parsedRemote;
        if (IPAddress.TryParse(remoteAddr, out parsedRemote)) {
            return parsedRemote.ToString();
        }
        return "0.0.0.0";
    }

    private static readonly object _regHistoryFileLock = new object();

    private static bool IsAllowedStateMutationRequest(HttpRequest req) {
        if (req == null) return false;
        if (!string.Equals(req.HttpMethod, "POST", StringComparison.OrdinalIgnoreCase)) return false;
        string secFetchSite = (req.Headers["Sec-Fetch-Site"] ?? "").Trim();
        if (string.Equals(secFetchSite, "cross-site", StringComparison.OrdinalIgnoreCase)) return false;
        string origin = (req.Headers["Origin"] ?? "").Trim();
        if (!string.IsNullOrEmpty(origin) && !string.Equals(origin, "null", StringComparison.OrdinalIgnoreCase)) {
            Uri originUri;
            if (!Uri.TryCreate(origin, UriKind.Absolute, out originUri)) return false;
            string reqHost = (req.Headers["Host"] ?? (req.Url != null ? req.Url.Host : "")).Split(':')[0].Trim();
            if (!string.IsNullOrEmpty(reqHost) && !string.Equals(originUri.Host, reqHost, StringComparison.OrdinalIgnoreCase)) {
                return false;
            }
        }
        return true;
    }

    private static void ArchiveAuditEntryToDailyFile(HttpServerUtility server, Dictionary<string, object> auditEntry) {
        if (server == null || auditEntry == null) return;
        string dateKey = DateTime.Now.ToString("yyyy-MM-dd");
        var js = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
        lock (_regHistoryFileLock) {
            try {
                string histDir = server.MapPath("~/History");
                if (!Directory.Exists(histDir)) Directory.CreateDirectory(histDir);
                string filePath = Path.Combine(histDir, dateKey + ".json");
                var list = new List<Dictionary<string, object>>();
                if (File.Exists(filePath)) {
                    string raw = File.ReadAllText(filePath, Encoding.UTF8);
                    if (!string.IsNullOrWhiteSpace(raw)) {
                        try {
                            string trimmed = raw.TrimStart();
                            if (trimmed.StartsWith("[")) {
                                var parsed = js.Deserialize<List<Dictionary<string, object>>>(raw);
                                if (parsed != null) list.AddRange(parsed);
                            } else if (trimmed.StartsWith("{")) {
                                var single = js.Deserialize<Dictionary<string, object>>(raw);
                                if (single != null) list.Add(single);
                            }
                        } catch {
                            return;
                        }
                    }
                }
                list.Add(auditEntry);
                string tmpFile = filePath + ".tmp." + Guid.NewGuid().ToString("N");
                File.WriteAllText(tmpFile, js.Serialize(list), new UTF8Encoding(false));
                File.Copy(tmpFile, filePath, true);
                try { File.Delete(tmpFile); } catch {}
            } catch {}
        }
    }

    private static string ResolveAutheliaUsername(HttpRequest req) {
        if (req == null) return "";
        var ctx = HttpContext.Current;
        if (ctx != null && ctx.Items != null && ctx.Items.Contains("__rmm_resolved_auth_user")) {
            return (ctx.Items["__rmm_resolved_auth_user"] as string) ?? "";
        }

        HttpCookie sessionCookie = req.Cookies["authelia_session"];
        if (sessionCookie != null && !string.IsNullOrWhiteSpace(sessionCookie.Value)) {
            string cookieVal = sessionCookie.Value.Trim();
            Tuple<string, DateTime, DateTime> graceFallback = null;
            lock (_regAuthCacheLock) {
                Tuple<string, DateTime, DateTime> cached;
                if (_regAuthCache.TryGetValue(cookieVal, out cached)) {
                    if (cached.Item2 > DateTime.UtcNow) {
                        if (ctx != null && ctx.Items != null) ctx.Items["__rmm_resolved_auth_user"] = cached.Item1;
                        return cached.Item1;
                    }
                    if (cached.Item3 > DateTime.UtcNow) {
                        graceFallback = cached;
                    } else {
                        _regAuthCache.Remove(cookieVal);
                    }
                }
            }

            try {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                if (ServicePointManager.DefaultConnectionLimit < 100) ServicePointManager.DefaultConnectionLimit = 100;
            } catch {}
            string[] endpoints = AppConfig.AuthVerifyEndpoints;
            bool explicitReject = false;
            foreach (string ep in endpoints) {
                try {
                    var vReq = (HttpWebRequest)WebRequest.Create(ep);
                    vReq.Method = "GET";
                    vReq.AllowAutoRedirect = false;
                    vReq.Timeout = 4500;
                    vReq.ReadWriteTimeout = 4500;
                    vReq.Headers.Add("Cookie", "authelia_session=" + cookieVal);
                    vReq.Headers.Add("X-Original-Method", "GET");
                    vReq.Headers.Add("X-Original-URL", AppConfig.BaseUrl + "/result.html");
                    using (var vResp = (HttpWebResponse)vReq.GetResponse()) {
                        ForwardAutheliaSetCookieHeader(vResp);
                        if ((int)vResp.StatusCode >= 200 && (int)vResp.StatusCode < 300) {
                            string rUser = SanitizeActor(vResp.Headers["Remote-User"]);
                            if (!string.IsNullOrEmpty(rUser)) {
                                DateTime nowUtc = DateTime.UtcNow;
                                lock (_regAuthCacheLock) {
                                    if (_regAuthCache.Count > 250) _regAuthCache.Clear();
                                    _regAuthCache[cookieVal] = Tuple.Create(rUser, nowUtc.AddSeconds(60), nowUtc.AddMinutes(15));
                                }
                                if (ctx != null && ctx.Items != null) ctx.Items["__rmm_resolved_auth_user"] = rUser;
                                return rUser;
                            }
                        }
                    }
                } catch (WebException wex) {
                    if (wex.Response is HttpWebResponse) {
                        var errResp = (HttpWebResponse)wex.Response;
                        int code = (int)errResp.StatusCode;
                        if (code == 401 || code == 403) {
                            explicitReject = true;
                            lock (_regAuthCacheLock) { _regAuthCache.Remove(cookieVal); }
                            break;
                        }
                    }
                } catch {}
            }

            if (!explicitReject && graceFallback != null && graceFallback.Item3 > DateTime.UtcNow) {
                lock (_regAuthCacheLock) {
                    _regAuthCache[cookieVal] = Tuple.Create(graceFallback.Item1, DateTime.UtcNow.AddSeconds(15), graceFallback.Item3);
                }
                if (ctx != null && ctx.Items != null) ctx.Items["__rmm_resolved_auth_user"] = graceFallback.Item1;
                return graceFallback.Item1;
            }
        }

        string iisUser = SanitizeActor(req.ServerVariables["AUTH_USER"] ?? req.ServerVariables["LOGON_USER"]);
        if (!string.IsNullOrEmpty(iisUser)) return iisUser;

        string rmmHdrToken = (req.Headers["X-Rmm-Token"] ?? req.Form["rmmToken"] ?? "").Trim();
        if (!string.IsNullOrEmpty(rmmHdrToken) && ConstantTimeEquals(rmmHdrToken, GetOrCreateRmmApiToken())) {
            return "api.automation";
        }

        string xff = (req.ServerVariables["HTTP_X_FORWARDED_FOR"] ?? "").Trim();
        string rem = (req.ServerVariables["REMOTE_ADDR"] ?? "").Trim();
        if (string.IsNullOrEmpty(xff) && (rem == "127.0.0.1" || rem == "::1")) {
            return "localhost.admin";
        }

        return "";
    }

    private static string ResolveActionTriggeredBy(SQLiteConnection conn, HttpRequest req, string hostName, string actionText, string preResolvedDirectUser = null) {
        if (string.IsNullOrWhiteSpace(actionText) || actionText.IndexOf("[by:", StringComparison.OrdinalIgnoreCase) >= 0) {
            return "";
        }

        // 1. Direkter Browser-Aufruf aus dem Dashboard (vorab außerhalb der SQLite-Transaktion aufgelöst)
        string directUser = preResolvedDirectUser != null ? preResolvedDirectUser : ResolveAutheliaUsername(req);
        if (!string.IsNullOrEmpty(directUser)) {
            return directUser;
        }

        // Rein autonome Geräte-Meldungen niemals einem Techniker zuordnen!
        if (Regex.IsMatch(actionText, @"(?i)heartbeat|quellverwaltung aktiv|agent gestartet|weeklyupgrade|w.chentliches auto-update|rolloutdaemon|kiosk-aktion|hilfe-anfrage")) {
            return "";
        }

        try {
            // 2. Exakter Job-Bezug bei "Remote-Job <id> gestartet: ..."
            var mStart = Regex.Match(actionText, @"Remote-Job\s+([a-zA-Z0-9_-]+)\s+gestartet", RegexOptions.IgnoreCase);
            if (mStart.Success) {
                string jId = mStart.Groups[1].Value;
                using (var cmd = new SQLiteCommand("SELECT TriggeredBy FROM Jobs WHERE Id = @id LIMIT 1", conn)) {
                    cmd.Parameters.AddWithValue("@id", jId);
                    string by = SanitizeActor(cmd.ExecuteScalar() as string);
                    if (!string.IsNullOrEmpty(by)) return by;
                }
                return "";
            }

            // 3. Abschluss-Meldung von Service.cs unmittelbar nach jobs.aspx?complete=1 (letzte 10 Minuten auf diesem Host)
            using (var cmd = new SQLiteCommand("SELECT TriggeredBy, CompletedAt, CreatedAt FROM Jobs WHERE UPPER(Host) = @host AND TriggeredBy IS NOT NULL AND TriggeredBy <> '' AND Status IN ('completed', 'failed', 'in_progress') ORDER BY rowid DESC LIMIT 5", conn)) {
                cmd.Parameters.AddWithValue("@host", hostName.Trim().ToUpper());
                using (var r = cmd.ExecuteReader()) {
                    string[] fmts = new string[] { "dd.MM.yyyy HH:mm:ss", "yyyy-MM-dd HH:mm:ss", "dd.MM.yyyy HH:mm" };
                    while (r.Read()) {
                        string by = SanitizeActor(r["TriggeredBy"] as string);
                        if (string.IsNullOrEmpty(by)) continue;
                        string refTime = (r["CompletedAt"] as string ?? "").Trim();
                        if (string.IsNullOrEmpty(refTime)) refTime = (r["CreatedAt"] as string ?? "").Trim();
                        DateTime dt;
                        if (DateTime.TryParseExact(refTime, fmts, CultureInfo.InvariantCulture, DateTimeStyles.None, out dt)) {
                            if (Math.Abs((DateTime.Now - dt).TotalMinutes) <= 10.0) {
                                return by;
                            }
                        }
                    }
                }
            }
        } catch {}

        return "";
    }

    public class PackageEntry {
        public string id { get; set; }
        public string version { get; set; }
    }

    internal static bool IsPlausiblePackageId(string id) {
        return !string.IsNullOrEmpty(id) && Regex.IsMatch(id.Trim(), @"\A[A-Za-z0-9_][A-Za-z0-9._+\-]{0,127}\z");
    }

    private static string NormalizeKbToken(string raw) {
        if (string.IsNullOrWhiteSpace(raw)) return "";
        var m = Regex.Match(raw, @"KB(\d{5,9})", RegexOptions.IgnoreCase);
        if (m.Success) return "KB" + m.Groups[1].Value;
        return "";
    }

    private static string CanonicalizeActionEquivalenceKey(string rawMsg) {
        if (string.IsNullOrWhiteSpace(rawMsg)) return "";
        string s = Regex.Replace(rawMsg, @"^\[[^\]]+\]\s*", "");
        s = Regex.Replace(s, @"\s*\[by:[^\]]+\]\s*$", "").Trim();
        var mPkg = Regex.Match(s, @"^Paket\s+(\S+)\s+(?:(installiert|aktualisiert|deinstalliert)\s+(erfolgreich|fehlgeschlagen)|(erfolgreich|fehlgeschlagen)\s+(installiert|aktualisiert|deinstalliert))$", RegexOptions.IgnoreCase);
        if (mPkg.Success) {
            string p = mPkg.Groups[1].Value.Trim().ToLowerInvariant();
            string v = (mPkg.Groups[2].Success ? mPkg.Groups[2].Value : mPkg.Groups[5].Value).Trim().ToLowerInvariant();
            string r = (mPkg.Groups[3].Success ? mPkg.Groups[3].Value : mPkg.Groups[4].Value).Trim().ToLowerInvariant();
            bool ok = (r == "erfolgreich");
            if (p == "winupdate_search" || p == "winupdate_install" || p == "winupdate_reboot" || p == "winupdate_install_module" || p == "all") {
                return "done:" + p + ":" + (ok ? "ok" : "fail");
            }
            return "done:pkg:" + v + ":" + p + ":" + (ok ? "ok" : "fail");
        }
        if (Regex.IsMatch(s, @"Suche nach (?:Windows|Linux APT)-Updates erfolgreich abgeschlossen$", RegexOptions.IgnoreCase)) return "done:winupdate_search:ok";
        if (Regex.IsMatch(s, @"Suche nach (?:Windows|Linux APT)-Updates ist fehlgeschlagen$", RegexOptions.IgnoreCase)) return "done:winupdate_search:fail";
        if (Regex.IsMatch(s, @"(?:Windows|Linux APT)-Updates wurden erfolgreich installiert$", RegexOptions.IgnoreCase)) return "done:winupdate_install:ok";
        if (Regex.IsMatch(s, @"Installation der (?:Windows|Linux APT)-Updates ist fehlgeschlagen$", RegexOptions.IgnoreCase)) return "done:winupdate_install:fail";
        if (Regex.IsMatch(s, @"System-Neustart wurde erfolgreich eingeleitet$", RegexOptions.IgnoreCase)) return "done:winupdate_reboot:ok";
        if (Regex.IsMatch(s, @"System-Neustart ist fehlgeschlagen$", RegexOptions.IgnoreCase)) return "done:winupdate_reboot:fail";
        if (Regex.IsMatch(s, @"Windows-Update-Modul wurde erfolgreich eingerichtet$", RegexOptions.IgnoreCase)) return "done:winupdate_install_module:ok";
        if (Regex.IsMatch(s, @"Einrichtung des Windows-Update-Moduls ist fehlgeschlagen$", RegexOptions.IgnoreCase)) return "done:winupdate_install_module:fail";
        if (Regex.IsMatch(s, @"Alle Pakete wurden erfolgreich aktualisiert$", RegexOptions.IgnoreCase)) return "done:all:ok";
        if (Regex.IsMatch(s, @"Update aller Pakete ist fehlgeschlagen$", RegexOptions.IgnoreCase)) return "done:all:fail";
        var mFmtOk = Regex.Match(s, @"Paket\s+'([^']+)'\s+wurde\s+erfolgreich\s+(installiert|aktualisiert|deinstalliert)$", RegexOptions.IgnoreCase);
        if (mFmtOk.Success) return "done:pkg:" + mFmtOk.Groups[2].Value.ToLowerInvariant() + ":" + mFmtOk.Groups[1].Value.Trim().ToLowerInvariant() + ":ok";
        var mFmtFail = Regex.Match(s, @"(Installation|Update|Deinstallation)\s+von\s+Paket\s+'([^']+)'\s+ist\s+fehlgeschlagen$", RegexOptions.IgnoreCase);
        if (mFmtFail.Success) {
            string kind = mFmtFail.Groups[1].Value.ToLowerInvariant();
            string verb = kind == "update" ? "aktualisiert" : (kind == "deinstallation" ? "deinstalliert" : "installiert");
            return "done:pkg:" + verb + ":" + mFmtFail.Groups[2].Value.Trim().ToLowerInvariant() + ":fail";
        }
        string pveCanon = TryCanonicalizePveHistoryEntry(s);
        if (!string.IsNullOrEmpty(pveCanon)) return pveCanon;
        return s.ToLowerInvariant();
    }

    private static object _dockerSchemaLock = new object();
    private static bool _dockerSchemaChecked = false;

    private static void EnsureDockerStackPoliciesSchema(SQLiteConnection conn) {
        if (conn == null || _dockerSchemaChecked) return;
        lock (_dockerSchemaLock) {
            if (_dockerSchemaChecked) return;
            try {
                using (var cmd = new SQLiteCommand(@"
CREATE TABLE IF NOT EXISTS DockerStackPolicies (
    Host TEXT NOT NULL,
    StackId TEXT NOT NULL,
    StackName TEXT DEFAULT '',
    IsCritical INTEGER NOT NULL DEFAULT 0,
    IsLocked INTEGER NOT NULL DEFAULT 0,
    UpdatedAt TEXT DEFAULT '',
    UpdatedBy TEXT DEFAULT '',
    PRIMARY KEY (Host, StackId)
);", conn)) {
                    cmd.ExecuteNonQuery();
                }
                _dockerSchemaChecked = true;
            } catch {}
        }
    }

    private static Dictionary<string, Dictionary<string, Dictionary<string, object>>> ReadAllDockerStackPoliciesByHost(SQLiteConnection conn) {
        var byHost = new Dictionary<string, Dictionary<string, Dictionary<string, object>>>(StringComparer.OrdinalIgnoreCase);
        if (conn == null) return byHost;
        try {
            if (!SqliteTableExists(conn, "DockerStackPolicies")) return byHost;
            using (var cmd = new SQLiteCommand("SELECT Host, StackId, StackName, IsCritical, IsLocked, UpdatedAt, UpdatedBy FROM DockerStackPolicies", conn))
            using (var r = cmd.ExecuteReader()) {
                while (r.Read()) {
                    string h = (r["Host"] as string ?? "").Trim().ToUpperInvariant();
                    string sid = (r["StackId"] as string ?? "").Trim().ToLowerInvariant();
                    if (string.IsNullOrEmpty(h) || string.IsNullOrEmpty(sid)) continue;
                    Dictionary<string, Dictionary<string, object>> map;
                    if (!byHost.TryGetValue(h, out map)) {
                        map = new Dictionary<string, Dictionary<string, object>>(StringComparer.OrdinalIgnoreCase);
                        byHost[h] = map;
                    }
                    int crit = 0, lck = 0;
                    try { crit = Convert.ToInt32(r["IsCritical"]) != 0 ? 1 : 0; } catch {}
                    try { lck = Convert.ToInt32(r["IsLocked"]) != 0 ? 1 : 0; } catch {}
                    map[sid] = new Dictionary<string, object> {
                        { "stackId", sid },
                        { "stackName", r["StackName"] as string ?? "" },
                        { "isCritical", crit != 0 },
                        { "isLocked", lck != 0 },
                        { "updatedAt", r["UpdatedAt"] as string ?? "" },
                        { "updatedBy", r["UpdatedBy"] as string ?? "" }
                    };
                }
            }
        } catch {}
        return byHost;
    }

    private static bool ReadDictBoolInReg(Dictionary<string, object> dict, string key) {
        if (dict == null || string.IsNullOrEmpty(key)) return false;
        object val;
        if (!dict.TryGetValue(key, out val) || val == null) return false;
        if (val is bool) return (bool)val;
        string s = Convert.ToString(val, CultureInfo.InvariantCulture).Trim();
        return string.Equals(s, "true", StringComparison.OrdinalIgnoreCase) || s == "1";
    }

    private static bool TryCheckDockerPolicyLockedInRegisterDb(SQLiteConnection conn, SQLiteTransaction tran, string targetHost, string policyKey, out bool isLocked, out string lockedName, out string dbError) {
        isLocked = false;
        lockedName = "";
        dbError = "";
        if (conn == null || string.IsNullOrEmpty(targetHost) || string.IsNullOrEmpty(policyKey)) {
            dbError = "Ungueltige Datenbankverbindung bei Sperrpruefung.";
            return false;
        }
        try {
            using (var polCmd = tran != null
                ? new SQLiteCommand("SELECT IsLocked, StackName FROM DockerStackPolicies WHERE UPPER(Host) = @h AND LOWER(StackId) = @sid LIMIT 1", conn, tran)
                : new SQLiteCommand("SELECT IsLocked, StackName FROM DockerStackPolicies WHERE UPPER(Host) = @h AND LOWER(StackId) = @sid LIMIT 1", conn)) {
                polCmd.Parameters.AddWithValue("@h", targetHost);
                polCmd.Parameters.AddWithValue("@sid", policyKey.ToLowerInvariant());
                using (var pr = polCmd.ExecuteReader()) {
                    if (pr.Read()) {
                        int isLck = Convert.ToInt32(pr["IsLocked"] == DBNull.Value ? 0 : pr["IsLocked"]);
                        if (isLck != 0) {
                            isLocked = true;
                            lockedName = (pr["StackName"] as string ?? "").Trim();
                        }
                    }
                }
            }
            return true;
        } catch (Exception ex) {
            dbError = ex.Message;
            return false;
        }
    }

    private static bool TryLoadClientSysInfoDictInReg(SQLiteConnection conn, SQLiteTransaction tran, JavaScriptSerializer js, string targetHost, out Dictionary<string, object> sysDict, out string dbError) {
        sysDict = null;
        dbError = "";
        if (conn == null || js == null || string.IsNullOrEmpty(targetHost)) {
            dbError = "Ungueltige Datenbankverbindung bei Inventarpruefung.";
            return false;
        }
        string rawSys = null;
        try {
            using (var sysCmd = tran != null
                ? new SQLiteCommand("SELECT SysInfo FROM Clients WHERE UPPER(Host) = @h LIMIT 1", conn, tran)
                : new SQLiteCommand("SELECT SysInfo FROM Clients WHERE UPPER(Host) = @h LIMIT 1", conn)) {
                sysCmd.Parameters.AddWithValue("@h", targetHost);
                object val = sysCmd.ExecuteScalar();
                rawSys = (val == null || val == DBNull.Value) ? null : (val as string);
            }
        } catch (Exception ex) {
            dbError = ex.Message;
            return false;
        }
        if (!string.IsNullOrWhiteSpace(rawSys)) {
            try {
                sysDict = js.Deserialize<Dictionary<string, object>>(rawSys);
            } catch {
                sysDict = null;
            }
        }
        return true;
    }

    private static Dictionary<string, object> FindPveLxcAppEntryInReg(Dictionary<string, object> sysDict, string vmidStr) {
        if (sysDict == null || string.IsNullOrEmpty(vmidStr)) return null;
        object arrObj;
        if (sysDict.TryGetValue("pveLxcApps", out arrObj) && arrObj is System.Collections.IEnumerable && !(arrObj is string)) {
            foreach (object elem in (System.Collections.IEnumerable)arrObj) {
                var d = elem as Dictionary<string, object>;
                if (d != null && GetDictString(d, "vmid") == vmidStr) return d;
            }
        }
        return null;
    }

    private static Dictionary<string, object> FindPveVmAppEntryInReg(Dictionary<string, object> sysDict, string vmidStr) {
        if (sysDict == null || string.IsNullOrEmpty(vmidStr)) return null;
        object arrObj;
        if (sysDict.TryGetValue("pveVmApps", out arrObj) && arrObj is System.Collections.IEnumerable && !(arrObj is string)) {
            foreach (object elem in (System.Collections.IEnumerable)arrObj) {
                var d = elem as Dictionary<string, object>;
                if (d != null && GetDictString(d, "vmid") == vmidStr) return d;
            }
        }
        return null;
    }

    private static List<string> CollectActivePveBackupStorageNamesInReg(Dictionary<string, object> sysDict) {
        var names = new List<string>();
        if (sysDict == null) return names;
        object sumObj;
        if (sysDict.TryGetValue("pveLxcAppsSummary", out sumObj) && sumObj is Dictionary<string, object>) {
            object bkObj;
            var sumDict = (Dictionary<string, object>)sumObj;
            if (sumDict.TryGetValue("backupStorages", out bkObj) && bkObj is System.Collections.IEnumerable && !(bkObj is string)) {
                foreach (object elem in (System.Collections.IEnumerable)bkObj) {
                    var sd = elem as Dictionary<string, object>;
                    string nm = GetDictString(sd, "name");
                    if (!string.IsNullOrEmpty(nm) && !names.Contains(nm)) names.Add(nm);
                }
            }
        }
        if (names.Count == 0) {
            object stObj;
            if (sysDict.TryGetValue("pveStorages", out stObj) && stObj is System.Collections.IEnumerable && !(stObj is string)) {
                foreach (object elem in (System.Collections.IEnumerable)stObj) {
                    var sd = elem as Dictionary<string, object>;
                    if (sd == null) continue;
                    string nm = GetDictString(sd, "name");
                    string tp = GetDictString(sd, "type").ToLowerInvariant();
                    string ct = GetDictString(sd, "content").ToLowerInvariant();
                    string st = GetDictString(sd, "status").ToLowerInvariant();
                    if (!string.IsNullOrEmpty(nm) && (st == "" || st == "available" || st == "active") && (tp == "pbs" || ct.Contains("backup"))) {
                        if (!names.Contains(nm)) names.Add(nm);
                    }
                }
            }
        }
        return names;
    }

    private static bool ValidateAndAuthorizeDockerJobInRegister(SQLiteConnection conn, SQLiteTransaction tran, JavaScriptSerializer js, string targetHost, ref string pkgId, ref string act, string verParam, out int httpStatus, out string errMsg, out string exactDupJobId) {
        httpStatus = 200;
        errMsg = "";
        exactDupJobId = null;
        if (string.IsNullOrEmpty(pkgId)) return true;
        string rawTrimmed = pkgId.Trim();
        if (!rawTrimmed.StartsWith("docker_", StringComparison.OrdinalIgnoreCase)) return true;

        if (tran == null) {
            EnsureDockerStackPoliciesSchema(conn);
        }
        string normPkg = rawTrimmed.ToLowerInvariant();
        string normAct = (act ?? "").Trim().ToLowerInvariant();

        var mCtRef = Regex.Match(normPkg, @"^docker_ct_(\d{1,9})_refresh$");
        var mCtApp = Regex.Match(normPkg, @"^docker_ct_(\d{1,9})_appupdate$");
        var mCtRep = Regex.Match(normPkg, @"^docker_ct_(\d{1,9})_repair$");
        var mCtUpd = Regex.Match(normPkg, @"^docker_ct_(\d{1,9})_update_([0-9a-f]{16})$");
        var mVmRef = Regex.Match(normPkg, @"^docker_vm_(\d{1,9})_refresh$");
        var mVmApt = Regex.Match(normPkg, @"^docker_vm_(\d{1,9})_aptupdate$");
        var mVmUpd = Regex.Match(normPkg, @"^docker_vm_(\d{1,9})_update_([0-9a-f]{16})$");

        if (normPkg == "docker_refresh") {
            if (normAct != "upgrade" && normAct != "install") {
                httpStatus = 400;
                errMsg = "Ungueltige Aktion fuer docker_refresh (upgrade erwartet).";
                return false;
            }
            pkgId = "docker_refresh";
            act = "upgrade";
        } else if (mVmRef.Success) {
            if (normAct != "upgrade" && normAct != "install") {
                httpStatus = 400;
                errMsg = "Ungueltige Aktion fuer VM-Refresh (upgrade erwartet).";
                return false;
            }
            string vmidStr = mVmRef.Groups[1].Value;
            Dictionary<string, object> sysDict;
            string sysErr;
            if (!TryLoadClientSysInfoDictInReg(conn, tran, js, targetHost, out sysDict, out sysErr)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Host-Inventarpruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            if (sysDict == null || !string.Equals(GetDictString(sysDict, "linuxKind"), "pve", StringComparison.OrdinalIgnoreCase)) {
                httpStatus = 400;
                errMsg = "Host '" + targetHost + "' ist kein Proxmox VE Hypervisor.";
                return false;
            }
            pkgId = "docker_vm_" + vmidStr + "_refresh";
            act = "upgrade";
        } else if (mVmApt.Success) {
            if (normAct != "upgrade") {
                httpStatus = 400;
                errMsg = "Linux-VM APT-Updates erfordern zwingend action='upgrade'.";
                return false;
            }
            string vmidStr = mVmApt.Groups[1].Value;
            bool isPolLocked;
            string lockedLbl;
            string polErr;
            if (!TryCheckDockerPolicyLockedInRegisterDb(conn, tran, targetHost, "vmapp_" + vmidStr, out isPolLocked, out lockedLbl, out polErr)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Sicherheits-/Sperrpruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            if (isPolLocked) {
                httpStatus = 403;
                errMsg = "Linux-VM " + vmidStr + (!string.IsNullOrEmpty(lockedLbl) ? (" ('" + lockedLbl + "')") : "") + " ist fuer RMM-Updates gesperrt.";
                return false;
            }
            Dictionary<string, object> sysDict;
            string sysErr;
            if (!TryLoadClientSysInfoDictInReg(conn, tran, js, targetHost, out sysDict, out sysErr)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Host-Inventarpruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            var vmEntry = FindPveVmAppEntryInReg(sysDict, vmidStr);
            if (vmEntry == null) {
                httpStatus = 400;
                errMsg = "Linux-VM " + vmidStr + " wurde im Proxmox-QGA-Inventar nicht gefunden. Bitte 'Jetzt pruefen' ausfuehren oder qemu-guest-agent pruefen.";
                return false;
            }
            if (ReadDictBoolInReg(vmEntry, "hasOwnAgent")) {
                httpStatus = 400;
                errMsg = "Keine Doppelverwaltung: In VM " + vmidStr + " laeuft ein eigener RMM-Agent – bitte APT-Updates direkt ueber den Host-Eintrag der VM starten.";
                return false;
            }
            var bkNames = CollectActivePveBackupStorageNamesInReg(sysDict);
            if (bkNames.Count == 0) {
                httpStatus = 400;
                errMsg = "Pflicht-Backup vor VM-Update nicht moeglich: Kein aktiver Backup-Storage (PBS/vzdump) auf Host '" + targetHost + "' gemeldet.";
                return false;
            }
            string reqStore = (verParam ?? "").Trim();
            if (!string.IsNullOrEmpty(reqStore)) {
                if (!Regex.IsMatch(reqStore, @"^[a-zA-Z0-9][a-zA-Z0-9_\-]{0,47}$")) {
                    httpStatus = 400;
                    errMsg = "Ungueltiger Backup-Storage-Name.";
                    return false;
                }
                bool storeFound = false;
                for (int bi = 0; bi < bkNames.Count; bi++) {
                    if (string.Equals(bkNames[bi], reqStore, StringComparison.OrdinalIgnoreCase)) { storeFound = true; break; }
                }
                if (!storeFound) {
                    httpStatus = 400;
                    errMsg = "Gewuehlter Backup-Storage '" + reqStore + "' ist auf '" + targetHost + "' nicht als aktiver Backup-Storage verfuegbar.";
                    return false;
                }
            }
            pkgId = "docker_vm_" + vmidStr + "_aptupdate";
            act = "upgrade";
        } else if (mVmUpd.Success) {
            if (normAct != "upgrade") {
                httpStatus = 400;
                errMsg = "VM-Docker-Stack-Updates erfordern zwingend action='upgrade'.";
                return false;
            }
            string vmidStr = mVmUpd.Groups[1].Value;
            string stackIdHex = mVmUpd.Groups[2].Value;
            bool isVmLocked1, isVmLocked2;
            string lockedLbl1, lockedLbl2, polErr1, polErr2;
            if (!TryCheckDockerPolicyLockedInRegisterDb(conn, tran, targetHost, "vm_" + vmidStr + "_" + stackIdHex, out isVmLocked1, out lockedLbl1, out polErr1) ||
                !TryCheckDockerPolicyLockedInRegisterDb(conn, tran, targetHost, stackIdHex, out isVmLocked2, out lockedLbl2, out polErr2)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Sicherheits-/Sperrpruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            if (isVmLocked1 || isVmLocked2) {
                string lockedLbl = isVmLocked1 ? lockedLbl1 : lockedLbl2;
                httpStatus = 403;
                errMsg = "Docker-Stack" + (!string.IsNullOrEmpty(lockedLbl) ? (" '" + lockedLbl + "'") : "") + " in VM " + vmidStr + " ist gesperrt.";
                return false;
            }
            Dictionary<string, object> sysDict;
            string sysErr;
            if (!TryLoadClientSysInfoDictInReg(conn, tran, js, targetHost, out sysDict, out sysErr)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Host-Inventarpruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            var vmEntry = FindPveVmAppEntryInReg(sysDict, vmidStr);
            if (vmEntry == null) {
                httpStatus = 400;
                errMsg = "Linux-VM " + vmidStr + " wurde im Proxmox-QGA-Inventar nicht gefunden. Bitte zuerst 'Jetzt pruefen' ausfuehren.";
                return false;
            }
            if (ReadDictBoolInReg(vmEntry, "hasOwnAgent")) {
                httpStatus = 400;
                errMsg = "Keine Doppelverwaltung: In VM " + vmidStr + " laeuft ein eigener RMM-Agent – bitte Docker-Stacks direkt auf dem Host-Eintrag der VM aktualisieren.";
                return false;
            }
            bool foundVmStack = false;
            bool vmStackUpdatable = false;
            string vmRoReason = "";
            object vmStacksObj;
            if (vmEntry.TryGetValue("dockerStacks", out vmStacksObj) && vmStacksObj is System.Collections.IEnumerable && !(vmStacksObj is string)) {
                foreach (object sElem in (System.Collections.IEnumerable)vmStacksObj) {
                    var sDict = sElem as Dictionary<string, object>;
                    if (sDict == null) continue;
                    if (GetDictString(sDict, "stackId").ToLowerInvariant() == stackIdHex) {
                        foundVmStack = true;
                        vmStackUpdatable = ReadDictBoolInReg(sDict, "updatable");
                        vmRoReason = GetDictString(sDict, "readOnlyReason");
                        break;
                    }
                }
            }
            if (!foundVmStack) {
                httpStatus = 400;
                errMsg = "Docker-Stack (" + stackIdHex + ") wurde in VM " + vmidStr + " nicht gefunden. Bitte zuerst 'Jetzt pruefen' ausfuehren.";
                return false;
            }
            if (!vmStackUpdatable) {
                httpStatus = 400;
                errMsg = "Docker-Stack in VM " + vmidStr + " ist schreibgeschuetzt" + (!string.IsNullOrEmpty(vmRoReason) ? (": " + vmRoReason) : ".");
                return false;
            }
            pkgId = "docker_vm_" + vmidStr + "_update_" + stackIdHex;
            act = "upgrade";
        } else if (mCtRef.Success) {
            if (normAct != "upgrade" && normAct != "install") {
                httpStatus = 400;
                errMsg = "Ungueltige Aktion fuer LXC-Refresh (upgrade erwartet).";
                return false;
            }
            string vmidStr = mCtRef.Groups[1].Value;
            Dictionary<string, object> sysDict;
            string sysErr;
            if (!TryLoadClientSysInfoDictInReg(conn, tran, js, targetHost, out sysDict, out sysErr)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Host-Inventarpruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            if (sysDict == null || !string.Equals(GetDictString(sysDict, "linuxKind"), "pve", StringComparison.OrdinalIgnoreCase)) {
                httpStatus = 400;
                errMsg = "Host '" + targetHost + "' ist kein Proxmox VE Hypervisor.";
                return false;
            }
            pkgId = "docker_ct_" + vmidStr + "_refresh";
            act = "upgrade";
        } else if (mCtRep.Success) {
            string vmidStr = mCtRep.Groups[1].Value;
            bool isPolLocked;
            string lockedLbl, polErr, sysErr;
            Dictionary<string, object> sysDict;
            if (!TryCheckDockerPolicyLockedInRegisterDb(conn, tran, targetHost, "ctapp_" + vmidStr, out isPolLocked, out lockedLbl, out polErr)
                || !TryLoadClientSysInfoDictInReg(conn, tran, js, targetHost, out sysDict, out sysErr)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Sicherheitspruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            if (isPolLocked) {
                httpStatus = 403;
                errMsg = "LXC " + vmidStr + " ist fuer RMM-Updates gesperrt.";
                return false;
            }
            var ctEntry = FindPveLxcAppEntryInReg(sysDict, vmidStr);
            if (normAct != "upgrade" || ctEntry == null || !ReadDictBoolInReg(ctEntry, "repairable") || !Regex.IsMatch(verParam ?? "", @"\A[a-z0-9][a-z0-9-]{0,62}\z")) {
                httpStatus = 400;
                errMsg = "Reparatur fuer LXC " + vmidStr + " nicht moeglich: Container nicht als reparierbar gemeldet oder App-Name ungueltig.";
                return false;
            }
            pkgId = "docker_ct_" + vmidStr + "_repair";
            act = "upgrade";
        } else if (mCtApp.Success) {
            if (normAct != "upgrade") {
                httpStatus = 400;
                errMsg = "LXC-Community-Updates erfordern zwingend action='upgrade'.";
                return false;
            }
            string vmidStr = mCtApp.Groups[1].Value;
            bool isPolLocked;
            string lockedLbl;
            string polErr;
            if (!TryCheckDockerPolicyLockedInRegisterDb(conn, tran, targetHost, "ctapp_" + vmidStr, out isPolLocked, out lockedLbl, out polErr)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Sicherheits-/Sperrpruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            if (isPolLocked) {
                httpStatus = 403;
                errMsg = "Community-LXC " + vmidStr + (!string.IsNullOrEmpty(lockedLbl) ? (" ('" + lockedLbl + "')") : "") + " ist fuer RMM-Updates gesperrt.";
                return false;
            }
            Dictionary<string, object> sysDict;
            string sysErr;
            if (!TryLoadClientSysInfoDictInReg(conn, tran, js, targetHost, out sysDict, out sysErr)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Host-Inventarpruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            var ctEntry = FindPveLxcAppEntryInReg(sysDict, vmidStr);
            if (ctEntry == null) {
                httpStatus = 400;
                errMsg = "LXC " + vmidStr + " wurde im gespeicherten Proxmox-Container-Inventar nicht gefunden (bitte pruefen, ob CT laeuft, ungesperrt ist und Tag 'community-script' traegt).";
                return false;
            }
            if (!ReadDictBoolInReg(ctEntry, "isCommunityScript") || !ReadDictBoolInReg(ctEntry, "slugValid") || string.IsNullOrEmpty(GetDictString(ctEntry, "slug"))) {
                httpStatus = 400;
                errMsg = "LXC " + vmidStr + " besitzt kein gueltiges Community-Script (/usr/bin/update oder App-Slug fehlt/ungueltig).";
                return false;
            }
            bool originValid = ctEntry.ContainsKey("updateOriginValid")
                ? ReadDictBoolInReg(ctEntry, "updateOriginValid")
                : !ReadDictBoolInReg(ctEntry, "legacyGiteaUrl");
            if (!originValid || ReadDictBoolInReg(ctEntry, "legacyGiteaUrl")) {
                string originErr = GetDictString(ctEntry, "updateOriginError");
                httpStatus = 400;
                errMsg = "Community-Update fuer LXC " + vmidStr + " abgelehnt: /usr/bin/update verweist auf eine veraltete oder fremde Quelle"
                    + (!string.IsNullOrEmpty(originErr) ? (" (" + originErr + ")") : "")
                    + " – bitte Quelle im Container manuell korrigieren.";
                return false;
            }
            var bkNames = CollectActivePveBackupStorageNamesInReg(sysDict);
            if (bkNames.Count == 0) {
                httpStatus = 400;
                errMsg = "Pflicht-Backup vor LXC-Update nicht moeglich: Kein aktiver Backup-Storage (PBS/vzdump) auf Host '" + targetHost + "' gemeldet.";
                return false;
            }
            string reqStore = (verParam ?? "").Trim();
            if (!string.IsNullOrEmpty(reqStore)) {
                if (!Regex.IsMatch(reqStore, @"^[a-zA-Z0-9][a-zA-Z0-9_\-]{0,47}$")) {
                    httpStatus = 400;
                    errMsg = "Ungueltiger Backup-Storage-Name.";
                    return false;
                }
                bool storeFound = false;
                for (int bi = 0; bi < bkNames.Count; bi++) {
                    if (string.Equals(bkNames[bi], reqStore, StringComparison.OrdinalIgnoreCase)) { storeFound = true; break; }
                }
                if (!storeFound) {
                    httpStatus = 400;
                    errMsg = "Gewuehlter Backup-Storage '" + reqStore + "' ist auf '" + targetHost + "' nicht als aktiver Backup-Storage verfuegbar.";
                    return false;
                }
            }
            pkgId = "docker_ct_" + vmidStr + "_appupdate";
            act = "upgrade";
        } else if (mCtUpd.Success) {
            if (normAct != "upgrade") {
                httpStatus = 400;
                errMsg = "LXC-Docker-Stack-Updates erfordern zwingend action='upgrade'.";
                return false;
            }
            string vmidStr = mCtUpd.Groups[1].Value;
            string stackIdHex = mCtUpd.Groups[2].Value;
            bool isCtLocked1, isCtLocked2;
            string lockedLbl1, lockedLbl2, polErr1, polErr2;
            if (!TryCheckDockerPolicyLockedInRegisterDb(conn, tran, targetHost, "ct_" + vmidStr + "_" + stackIdHex, out isCtLocked1, out lockedLbl1, out polErr1) ||
                !TryCheckDockerPolicyLockedInRegisterDb(conn, tran, targetHost, stackIdHex, out isCtLocked2, out lockedLbl2, out polErr2)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Sicherheits-/Sperrpruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            if (isCtLocked1 || isCtLocked2) {
                string lockedLbl = isCtLocked1 ? lockedLbl1 : lockedLbl2;
                httpStatus = 403;
                errMsg = "Docker-Stack" + (!string.IsNullOrEmpty(lockedLbl) ? (" '" + lockedLbl + "'") : "") + " in LXC " + vmidStr + " ist gesperrt.";
                return false;
            }
            Dictionary<string, object> sysDict;
            string sysErr;
            if (!TryLoadClientSysInfoDictInReg(conn, tran, js, targetHost, out sysDict, out sysErr)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Host-Inventarpruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            var ctEntry = FindPveLxcAppEntryInReg(sysDict, vmidStr);
            if (ctEntry == null) {
                httpStatus = 400;
                errMsg = "LXC " + vmidStr + " wurde im gespeicherten Proxmox-Inventar nicht gefunden. Bitte zuerst 'Jetzt pruefen' ausfuehren.";
                return false;
            }
            if (ReadDictBoolInReg(ctEntry, "hasOwnAgent")) {
                httpStatus = 400;
                errMsg = "Keine Doppelverwaltung: In LXC " + vmidStr + " laeuft ein eigener RMM-Agent – bitte Docker-Stacks direkt auf dem Host-Eintrag des Containers aktualisieren.";
                return false;
            }
            if (string.Equals(GetDictString(ctEntry, "updateMode"), "community_self_compose", StringComparison.OrdinalIgnoreCase)) {
                httpStatus = 400;
                errMsg = "Diese Community-Script-App aktualisiert seine Container selbst ueber das Community-App-Update.";
                return false;
            }
            bool foundCtStack = false;
            bool ctStackUpdatable = false;
            string ctRoReason = "";
            object ctStacksObj;
            if (ctEntry.TryGetValue("dockerStacks", out ctStacksObj) && ctStacksObj is System.Collections.IEnumerable && !(ctStacksObj is string)) {
                foreach (object sElem in (System.Collections.IEnumerable)ctStacksObj) {
                    var sDict = sElem as Dictionary<string, object>;
                    if (sDict == null) continue;
                    if (GetDictString(sDict, "stackId").ToLowerInvariant() == stackIdHex) {
                        foundCtStack = true;
                        ctStackUpdatable = ReadDictBoolInReg(sDict, "updatable");
                        ctRoReason = GetDictString(sDict, "readOnlyReason");
                        break;
                    }
                }
            }
            if (!foundCtStack) {
                httpStatus = 400;
                errMsg = "Docker-Stack (" + stackIdHex + ") wurde in LXC " + vmidStr + " nicht gefunden. Bitte zuerst 'Jetzt pruefen' ausfuehren.";
                return false;
            }
            if (!ctStackUpdatable) {
                httpStatus = 400;
                errMsg = "Docker-Stack in LXC " + vmidStr + " ist schreibgeschuetzt" + (!string.IsNullOrEmpty(ctRoReason) ? (": " + ctRoReason) : ".");
                return false;
            }
            pkgId = "docker_ct_" + vmidStr + "_update_" + stackIdHex;
            act = "upgrade";
        } else {
            var mUpd = Regex.Match(normPkg, @"^docker_update_([0-9a-f]{16})$");
            if (!mUpd.Success) {
                httpStatus = 400;
                errMsg = "Ungueltiger Docker-Auftragsparameter.";
                return false;
            }
            if (normAct != "upgrade") {
                httpStatus = 400;
                errMsg = "Docker-Stack-Updates erfordern zwingend action='upgrade'.";
                return false;
            }
            string stackIdHex = mUpd.Groups[1].Value;
            pkgId = "docker_update_" + stackIdHex;
            act = "upgrade";

            bool isLocked;
            string lockedName;
            string polErr;
            if (!TryCheckDockerPolicyLockedInRegisterDb(conn, tran, targetHost, stackIdHex, out isLocked, out lockedName, out polErr)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Sicherheits-/Sperrpruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            if (isLocked) {
                httpStatus = 403;
                errMsg = "Docker-Stack" + (!string.IsNullOrEmpty(lockedName) ? (" '" + lockedName + "'") : "") + " ist gesperrt (Updates gesperrt).";
                return false;
            }

            bool foundStack = false;
            bool stackUpdatable = false;
            string roReason = "";
            Dictionary<string, object> sysDict;
            string sysErr;
            if (!TryLoadClientSysInfoDictInReg(conn, tran, js, targetHost, out sysDict, out sysErr)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Host-Inventarpruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            object stacksObj;
            if (sysDict != null && sysDict.TryGetValue("dockerStacks", out stacksObj) && stacksObj is System.Collections.IEnumerable && !(stacksObj is string)) {
                foreach (object sElem in (System.Collections.IEnumerable)stacksObj) {
                    var sDict = sElem as Dictionary<string, object>;
                    if (sDict == null) continue;
                    string candId = GetDictString(sDict, "stackId").ToLowerInvariant();
                    if (candId == stackIdHex) {
                        foundStack = true;
                        stackUpdatable = ReadDictBoolInReg(sDict, "updatable");
                        roReason = GetDictString(sDict, "readOnlyReason");
                        break;
                    }
                }
            }
            if (!foundStack || !stackUpdatable) {
                httpStatus = 400;
                errMsg = !foundStack
                    ? ("Docker-Stack (" + stackIdHex + ") wurde in der Host-Telemetrie nicht gefunden.")
                    : ("Dieser Docker-Stack ist schreibgeschuetzt und nicht per Compose aktualisierbar" + (!string.IsNullOrEmpty(roReason) ? (": " + roReason) : "."));
                return false;
            }
        }

        try {
            const int maxQueuedDockerJobsPerHost = 15;
            int activeDockerCount = 0;
            var mNewCtEx = Regex.Match(pkgId, @"^docker_(ct|vm)_(\d{1,9})_(appupdate|repair|aptupdate)$", RegexOptions.IgnoreCase);
            string newExKind = mNewCtEx.Success ? mNewCtEx.Groups[1].Value.ToLowerInvariant() : "";
            string newExCtVmid = mNewCtEx.Success ? mNewCtEx.Groups[2].Value : "";
            using (var actCmd = tran != null
                ? new SQLiteCommand("SELECT Id, PackageId FROM Jobs WHERE UPPER(Host) = @h AND LOWER(PackageId) LIKE 'docker_%' AND Status IN ('pending', 'in_progress') ORDER BY rowid ASC", conn, tran)
                : new SQLiteCommand("SELECT Id, PackageId FROM Jobs WHERE UPPER(Host) = @h AND LOWER(PackageId) LIKE 'docker_%' AND Status IN ('pending', 'in_progress') ORDER BY rowid ASC", conn)) {
                actCmd.Parameters.AddWithValue("@h", targetHost);
                using (var ar = actCmd.ExecuteReader()) {
                    while (ar.Read()) {
                        string activeId = (ar["Id"] as string ?? "").Trim();
                        string activePkg = (ar["PackageId"] as string ?? "").Trim().ToLowerInvariant();
                        activeDockerCount++;
                        if (string.Equals(activePkg, pkgId, StringComparison.OrdinalIgnoreCase)) {
                            exactDupJobId = activeId;
                            return true;
                        }
                        if (!string.IsNullOrEmpty(newExCtVmid)) {
                            var mActCtEx = Regex.Match(activePkg, @"^docker_(ct|vm)_(\d{1,9})_(appupdate|repair|aptupdate)$");
                            if (mActCtEx.Success && mActCtEx.Groups[1].Value.ToLowerInvariant() == newExKind && mActCtEx.Groups[2].Value == newExCtVmid) {
                                httpStatus = 409;
                                errMsg = "Fuer Gast " + newExCtVmid + " ist bereits ein aktiver Auftrag in der Pipeline (#" + activeId + ": " + activePkg + ").";
                                return false;
                            }
                        }
                    }
                }
            }
            if (activeDockerCount >= maxQueuedDockerJobsPerHost) {
                httpStatus = 409;
                errMsg = "Docker-Pipeline voll: Auf Host '" + targetHost + "' sind bereits " + activeDockerCount + " Docker-/LXC-/VM-Auftraege eingereiht (max. " + maxQueuedDockerJobsPerHost + "). Bitte Abschluss abwarten.";
                return false;
            }
        } catch {
            httpStatus = 503;
            errMsg = "Datenbankfehler bei Pruefung aktiver Docker-Auftraege – Auftrag abgelehnt (Fail-Closed).";
            return false;
        }

        return true;
    }

    private static string TryCanonicalizePveHistoryEntry(string s) {
        if (string.IsNullOrWhiteSpace(s)) return "";
        if (Regex.IsMatch(s, @"Proxmox VE & Cluster-Status aktualisiert$", RegexOptions.IgnoreCase)) return "done:pve:refresh:ok";
        if (Regex.IsMatch(s, @"Proxmox Status-Aktualisierung fehlgeschlagen$", RegexOptions.IgnoreCase)) return "done:pve:refresh:fail";
        if (Regex.IsMatch(s, @"Proxmox(?: VE)?:\s*Alle G\u00E4ste geordnet heruntergefahren$", RegexOptions.IgnoreCase)) return "done:pve:all_shutdown:ok";
        if (Regex.IsMatch(s, @"Proxmox(?: VE)?:\s*Herunterfahren aller G\u00E4ste fehlgeschlagen$", RegexOptions.IgnoreCase)) return "done:pve:all_shutdown:fail";
        if (Regex.IsMatch(s, @"Proxmox(?: VE)? Wartungs-Neustart eingeleitet", RegexOptions.IgnoreCase)) return "done:pve:maint_reboot:ok";
        if (Regex.IsMatch(s, @"(?:PVE|Proxmox(?: VE)?) Wartungs-Neustart abgebrochen", RegexOptions.IgnoreCase)) return "done:pve:maint_reboot:fail";
        var mEvOk = Regex.Match(s, @"Proxmox(?: VE)? Node (?:erfolgreich )?nach '([^']+)' evakuiert", RegexOptions.IgnoreCase);
        if (mEvOk.Success) return "done:pve:evacuate:" + mEvOk.Groups[1].Value.ToLowerInvariant() + ":ok";
        var mEvFail = Regex.Match(s, @"Proxmox(?: VE)? Evakuierung nach '([^']+)' .*fehlgeschlagen", RegexOptions.IgnoreCase);
        if (mEvFail.Success) return "done:pve:evacuate:" + mEvFail.Groups[1].Value.ToLowerInvariant() + ":fail";
        var mMigOk = Regex.Match(s, @"(?:PVE|Proxmox) Gast (\d+)(?:\s*\([^)]*\))? erfolgreich nach '([^']+)' migriert$", RegexOptions.IgnoreCase);
        if (mMigOk.Success) return "done:pve:migrate:" + mMigOk.Groups[1].Value + ":" + mMigOk.Groups[2].Value.ToLowerInvariant() + ":ok";
        var mMigFail = Regex.Match(s, @"(?:PVE|Proxmox) Migration von Gast (\d+)(?:\s*\([^)]*\))? nach '([^']+)' fehlgeschlagen$", RegexOptions.IgnoreCase);
        if (mMigFail.Success) return "done:pve:migrate:" + mMigFail.Groups[1].Value + ":" + mMigFail.Groups[2].Value.ToLowerInvariant() + ":fail";
        var mGBeat = Regex.Match(s, @"PVE Gast (\d+)(?:\s*\([^)]*\))?\s+(.+?):\s*(erfolgreich|fehlgeschlagen)$", RegexOptions.IgnoreCase);
        if (mGBeat.Success) {
            string vtxt = mGBeat.Groups[2].Value.ToLowerInvariant();
            string opk = vtxt.Contains("snapshot") ? "snapshot" : (vtxt.Contains("backup") ? "backup" : (vtxt.Contains("heruntergefahren") ? "shutdown" : (vtxt.Contains("neu gestartet") ? "reboot" : (vtxt.Contains("hart gestoppt") ? "stop" : "start"))));
            return "done:pve:guest:" + mGBeat.Groups[1].Value + ":" + opk + ":" + (mGBeat.Groups[3].Value.Equals("erfolgreich", StringComparison.OrdinalIgnoreCase) ? "ok" : "fail");
        }
        var mGDone = Regex.Match(s, @"Proxmox Gast (\d+)\s+erfolgreich\s+(.+)$", RegexOptions.IgnoreCase);
        if (mGDone.Success) {
            string vtxt = mGDone.Groups[2].Value.ToLowerInvariant();
            string opk = vtxt.Contains("snapshot") ? "snapshot" : (vtxt.Contains("backup") ? "backup" : (vtxt.Contains("heruntergefahren") ? "shutdown" : (vtxt.Contains("neu gestartet") ? "reboot" : (vtxt.Contains("hart gestoppt") ? "stop" : "start"))));
            return "done:pve:guest:" + mGDone.Groups[1].Value + ":" + opk + ":ok";
        }
        var mGFail = Regex.Match(s, @"Proxmox Aktion \(([^)]+)\) f\u00FCr Gast (\d+) fehlgeschlagen$", RegexOptions.IgnoreCase);
        if (mGFail.Success) return "done:pve:guest:" + mGFail.Groups[2].Value + ":" + mGFail.Groups[1].Value.ToLowerInvariant() + ":fail";
        if (Regex.IsMatch(s, @"Hyper-V & VM-Status aktualisiert$", RegexOptions.IgnoreCase)) return "done:hv:refresh:ok";
        if (Regex.IsMatch(s, @"Hyper-V Status-Aktualisierung fehlgeschlagen", RegexOptions.IgnoreCase)) return "done:hv:refresh:fail";
        if (Regex.IsMatch(s, @"Hyper-V:\s*Alle VMs (?:wurden )?geordnet heruntergefahren$", RegexOptions.IgnoreCase)) return "done:hv:all_shutdown:ok";
        if (Regex.IsMatch(s, @"Hyper-V:\s*Herunterfahren aller VMs fehlgeschlagen", RegexOptions.IgnoreCase)) return "done:hv:all_shutdown:fail";
        if (Regex.IsMatch(s, @"Hyper-V Wartungs-Neustart eingeleitet", RegexOptions.IgnoreCase)) return "done:hv:maint_reboot:ok";
        if (Regex.IsMatch(s, @"Hyper-V Wartungs-Neustart abgebrochen", RegexOptions.IgnoreCase)) return "done:hv:maint_reboot:fail";
        if (Regex.IsMatch(s, @"Hyper-V Cluster-Node erfolgreich geleert", RegexOptions.IgnoreCase)) return "done:hv:cluster_drain:ok";
        if (Regex.IsMatch(s, @"Hyper-V Cluster-Node-Drain fehlgeschlagen", RegexOptions.IgnoreCase)) return "done:hv:cluster_drain:fail";
        if (Regex.IsMatch(s, @"Hyper-V Cluster-Node wieder aktiv$", RegexOptions.IgnoreCase)) return "done:hv:cluster_resume:ok";
        if (Regex.IsMatch(s, @"Hyper-V Cluster-Node-Aktivierung fehlgeschlagen", RegexOptions.IgnoreCase)) return "done:hv:cluster_resume:fail";
        if (Regex.IsMatch(s, @"Docker & Compose-Stacks aktualisiert$", RegexOptions.IgnoreCase) || Regex.IsMatch(s, @"Docker & LXC-Apps geprueft", RegexOptions.IgnoreCase)) return "done:docker:refresh:ok";
        if (Regex.IsMatch(s, @"Docker Status-Aktualisierung fehlgeschlagen", RegexOptions.IgnoreCase)) return "done:docker:refresh:fail";
        var mDkOk = Regex.Match(s, @"Docker-Stack \(([0-9a-f]{8,16})\) erfolgreich aktualisiert", RegexOptions.IgnoreCase);
        if (mDkOk.Success) return "done:docker:update:" + mDkOk.Groups[1].Value.Substring(0, 8).ToLowerInvariant() + ":ok";
        var mDkFail = Regex.Match(s, @"Docker-Stack(?:-Update)? \(([0-9a-f]{8,16})\) (?:Update )?fehlgeschlagen", RegexOptions.IgnoreCase);
        if (mDkFail.Success) return "done:docker:update:" + mDkFail.Groups[1].Value.Substring(0, 8).ToLowerInvariant() + ":fail";
        var mCtRefOk = Regex.Match(s, @"(?:Proxmox )?LXC (\d+):?\s*Update-Pr(?:\u00FC|ue)fung abgeschlossen", RegexOptions.IgnoreCase);
        if (mCtRefOk.Success) return "done:docker:ctrefresh:" + mCtRefOk.Groups[1].Value + ":ok";
        var mCtAppOk = Regex.Match(s, @"(?:Proxmox )?LXC (\d+):?\s*Community-App-Update erfolgreich abgeschlossen", RegexOptions.IgnoreCase);
        if (mCtAppOk.Success) return "done:docker:ctapp:" + mCtAppOk.Groups[1].Value + ":ok";
        var mCtAppSk = Regex.Match(s, @"(?:Proxmox )?LXC (\d+):?\s*Community-App-Update (?:\u00FC|ue)bersprungen", RegexOptions.IgnoreCase);
        if (mCtAppSk.Success) return "done:docker:ctapp:" + mCtAppSk.Groups[1].Value + ":ok";
        var mCtAppFl = Regex.Match(s, @"(?:Proxmox )?LXC (\d+):?\s*Community-App-Update fehlgeschlagen", RegexOptions.IgnoreCase);
        if (mCtAppFl.Success) return "done:docker:ctapp:" + mCtAppFl.Groups[1].Value + ":fail";
        var mCtStOk = Regex.Match(s, @"(?:Proxmox )?LXC (\d+):?\s*Docker-Stack \(([0-9a-f]{8,16})\) erfolgreich aktualisiert", RegexOptions.IgnoreCase);
        if (mCtStOk.Success) return "done:docker:ctstack:" + mCtStOk.Groups[1].Value + ":" + mCtStOk.Groups[2].Value.Substring(0, 8).ToLowerInvariant() + ":ok";
        var mCtStFl = Regex.Match(s, @"(?:Proxmox )?LXC (\d+):?\s*Docker-Stack(?:-Update)? \(([0-9a-f]{8,16})\) (?:Update )?fehlgeschlagen", RegexOptions.IgnoreCase);
        if (mCtStFl.Success) return "done:docker:ctstack:" + mCtStFl.Groups[1].Value + ":" + mCtStFl.Groups[2].Value.Substring(0, 8).ToLowerInvariant() + ":fail";
        return "";
    }

    private static string FormatPveQueueActionLabel(string pkg) {
        if (string.IsNullOrWhiteSpace(pkg)) return "";
        string p = pkg.Trim();
        string pl = p.ToLowerInvariant();
        if (pl.StartsWith("docker_", StringComparison.Ordinal)) {
            if (pl == "docker_refresh") return "\uD83D\uDC33 Docker-Stacks & LXC-Apps pr\u00FCfen";
            var mDk = Regex.Match(pl, @"^docker_update_([0-9a-f]{16})$");
            if (mDk.Success) return "\uD83D\uDC33 Docker-Stack (" + mDk.Groups[1].Value.Substring(0, 8) + ") aktualisieren";
            var mCtR = Regex.Match(pl, @"^docker_ct_(\d{1,9})_refresh$");
            if (mCtR.Success) return "\uD83D\uDCE6 Proxmox LXC " + mCtR.Groups[1].Value + ": App- & Stack-Updates pr\u00FCfen";
            var mCtRp = Regex.Match(pl, @"^docker_ct_(\d{1,9})_repair$");
            if (mCtRp.Success) return "\uD83D\uDD27 Proxmox LXC " + mCtRp.Groups[1].Value + ": Update-Datei reparieren";
            var mCtA = Regex.Match(pl, @"^docker_ct_(\d{1,9})_appupdate$");
            if (mCtA.Success) return "\uD83D\uDCE6 Proxmox LXC " + mCtA.Groups[1].Value + ": Community-App-Update (inkl. Pflicht-Backup)";
            var mCtS = Regex.Match(pl, @"^docker_ct_(\d{1,9})_update_([0-9a-f]{16})$");
            if (mCtS.Success) return "\uD83D\uDC33 Proxmox LXC " + mCtS.Groups[1].Value + ": Docker-Stack (" + mCtS.Groups[2].Value.Substring(0, 8) + ") aktualisieren";
            var mVmR = Regex.Match(pl, @"^docker_vm_(\d{1,9})_refresh$");
            if (mVmR.Success) return "\uD83D\uDDA5\uFE0F Proxmox Linux-VM " + mVmR.Groups[1].Value + ": Docker- & APT-Updates pr\u00FCfen (QGA)";
            var mVmA = Regex.Match(pl, @"^docker_vm_(\d{1,9})_aptupdate$");
            if (mVmA.Success) return "\uD83D\uDC27 Proxmox Linux-VM " + mVmA.Groups[1].Value + ": APT-Abh\u00E4ngigkeiten aktualisieren (inkl. Pflicht-Backup)";
            var mVmS = Regex.Match(pl, @"^docker_vm_(\d{1,9})_update_([0-9a-f]{16})$");
            if (mVmS.Success) return "\uD83D\uDC33 Proxmox Linux-VM " + mVmS.Groups[1].Value + ": Docker-Stack (" + mVmS.Groups[2].Value.Substring(0, 8) + ") aktualisieren";
            return "\uD83D\uDC33 Docker-Aktion '" + p + "'";
        }
        if (pl.StartsWith("hv_", StringComparison.Ordinal)) {
            if (pl == "hv_refresh") return "\uD83D\uDFE6 Hyper-V & VM-Status aktualisieren";
            if (pl == "hv_all_shutdown") return "\uD83D\uDFE6 Hyper-V: Alle VMs geordnet herunterfahren";
            if (pl == "hv_maint_reboot") return "\uD83D\uDFE6 Hyper-V Wartungs-Neustart (VMs sauber stoppen -> Host-Reboot)";
            if (pl == "hv_cluster_drain") return "\uD83D\uDFE6 Hyper-V Cluster-Node leeren (Live-Drain)";
            if (pl == "hv_cluster_resume") return "\uD83D\uDFE6 Hyper-V Cluster-Node wieder aktivieren";
            var mHvG = Regex.Match(pl, @"^hv_guest_(start|shutdown|reboot|save|stop|checkpoint)_([0-9a-f]{32})$");
            if (mHvG.Success) {
                string op = mHvG.Groups[1].Value;
                string shortId = mHvG.Groups[2].Value.Substring(0, 8);
                string lbl = op == "start" ? "starten" : (op == "shutdown" ? "sauber herunterfahren" : (op == "reboot" ? "neu starten" : (op == "save" ? "Status speichern (Save)" : (op == "stop" ? "hart ausschalten" : "Checkpoint erstellen"))));
                return "\uD83D\uDFE6 Hyper-V VM (" + shortId + ") " + lbl;
            }
            return "\uD83D\uDFE6 Hyper-V-Aktion '" + p + "'";
        }
        if (!pl.StartsWith("pve_", StringComparison.Ordinal)) return "";
        if (pl == "pve_refresh") return "\uD83D\uDFE7 Proxmox VE & Cluster-Status aktualisieren";
        if (pl == "pve_all_shutdown") return "\uD83D\uDFE7 Proxmox: Alle G\u00E4ste geordnet herunterfahren";
        if (pl == "pve_maint_reboot" || pl == "pve_maint_reboot_force") return "\uD83D\uDFE7 Proxmox Wartungs-Neustart (G\u00E4ste sauber stoppen -> Host-Reboot)";
        var mEv = Regex.Match(pl, @"^pve_evacuate_([a-z0-9][a-z0-9\-]{0,62})$");
        if (mEv.Success) return "\uD83D\uDFE7 Proxmox Node-Evakuierung -> '" + mEv.Groups[1].Value + "'";
        var mMg = Regex.Match(pl, @"^pve_guest_migrate_(\d{1,9})_([a-z0-9][a-z0-9\-]{0,62})$");
        if (mMg.Success) return "\uD83D\uDFE7 Proxmox Migration Gast " + mMg.Groups[1].Value + " -> '" + mMg.Groups[2].Value + "'";
        var mGs = Regex.Match(pl, @"^pve_guest_(start|shutdown|reboot|stop|snapshot|backup)_(\d{1,9})$");
        if (mGs.Success) {
            string op = mGs.Groups[1].Value;
            string vid = mGs.Groups[2].Value;
            string lbl = op == "start" ? "starten" : (op == "shutdown" ? "sauber herunterfahren" : (op == "reboot" ? "neu starten" : (op == "stop" ? "hart stoppen" : (op == "snapshot" ? "Snapshot erstellen" : "vzdump-Backup starten"))));
            return "\uD83D\uDFE7 Proxmox Gast " + vid + " " + lbl;
        }
        return "\uD83D\uDFE7 Proxmox-Aktion '" + p + "'";
    }

    private static bool IsActionEntryWithinSeconds(string rawEntry, int maxSeconds) {
        if (string.IsNullOrWhiteSpace(rawEntry)) return false;
        var m = Regex.Match(rawEntry, @"^\[(\d{2}\.\d{2}\.\d{4}\s+\d{2}:\d{2}:\d{2})\]");
        if (!m.Success) return false;
        DateTime dt;
        if (DateTime.TryParseExact(m.Groups[1].Value, "dd.MM.yyyy HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out dt)) {
            return Math.Abs((DateTime.Now - dt).TotalSeconds) <= maxSeconds;
        }
        return false;
    }

    private static bool WasInstallMoreRecentThanSearch(List<string> history) {
        if (history == null || history.Count == 0) return false;
        // history[0] ist der neueste Eintrag
        for (int i = 0; i < history.Count; i++) {
            string line = history[i] ?? "";
            if (Regex.IsMatch(line, @"Suche nach (?:Windows|Linux APT)-Updates.*erfolgreich|winupdate_search\s+installiert\s+erfolgreich", RegexOptions.IgnoreCase)) {
                return false;
            }
            if (Regex.IsMatch(line, @"(?:Windows|Linux APT)-Updates wurden erfolgreich installiert|winupdate_install\s+installiert\s+erfolgreich", RegexOptions.IgnoreCase)) {
                return true;
            }
        }
        return false;
    }

    private static string SanitizePendingUpdatesJson(
        string pendingRaw,
        List<PackageEntry> incomingUpdates,
        Dictionary<string, object> sysInfo,
        List<string> history,
        JavaScriptSerializer js
    ) {
        if (string.IsNullOrWhiteSpace(pendingRaw)) return pendingRaw;
        string trimmed = pendingRaw.Trim();
        if (trimmed == "[]") return "";

        try {
            var installedKbs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (incomingUpdates != null) {
                foreach (var u in incomingUpdates) {
                    if (u == null) continue;
                    string k = NormalizeKbToken(u.id);
                    if (!string.IsNullOrEmpty(k)) installedKbs.Add(k);
                }
            }
            if (sysInfo != null && sysInfo.ContainsKey("lastUpdate") && sysInfo["lastUpdate"] != null) {
                string lastUp = sysInfo["lastUpdate"].ToString();
                foreach (Match m in Regex.Matches(lastUp, @"KB(\d{5,9})", RegexOptions.IgnoreCase)) {
                    installedKbs.Add("KB" + m.Groups[1].Value);
                }
            }

            object parsed = js.DeserializeObject(trimmed);
            Dictionary<string, object> rootObj = null;
            if (parsed is object[]) {
                object[] arr = (object[])parsed;
                if (arr.Length > 0 && arr[0] is Dictionary<string, object>) {
                    rootObj = (Dictionary<string, object>)arr[0];
                }
            } else if (parsed is Dictionary<string, object>) {
                rootObj = (Dictionary<string, object>)parsed;
            }
            if (rootObj == null) return pendingRaw;

            string rebootReq = (rootObj.ContainsKey("rebootRequired") && rootObj["rebootRequired"] != null)
                ? rootObj["rebootRequired"].ToString()
                : "Nein";
            bool hasFreshScanStamp = rootObj.ContainsKey("scannedAt") && rootObj["scannedAt"] != null && !string.IsNullOrWhiteSpace(rootObj["scannedAt"].ToString());

            // Ältere Clients (ohne scannedAt) aktualisieren pending_updates.json nach winupdate_install nicht:
            // Wenn die letzte Installation erfolgreicher/neuer war als die letzte Suche, ist die lokale Liste veraltet.
            bool clearLegacyPreInstallList = !hasFreshScanStamp && WasInstallMoreRecentThanSearch(history);

            var filteredList = new List<Dictionary<string, string>>();
            if (!clearLegacyPreInstallList && rootObj.ContainsKey("pendingUpdates") && rootObj["pendingUpdates"] is object[]) {
                object[] rawPend = (object[])rootObj["pendingUpdates"];
                foreach (object item in rawPend) {
                    var d = item as Dictionary<string, object>;
                    if (d == null) continue;
                    string idVal = (d.ContainsKey("id") && d["id"] != null) ? d["id"].ToString().Trim() : "";
                    string verVal = (d.ContainsKey("version") && d["version"] != null) ? d["version"].ToString().Trim() : "Update";
                    string titleVal = (d.ContainsKey("title") && d["title"] != null) ? d["title"].ToString().Trim() : "";
                    if (string.IsNullOrEmpty(idVal)) continue;

                    string kbToken = NormalizeKbToken(idVal);
                    if (string.IsNullOrEmpty(kbToken)) kbToken = NormalizeKbToken(titleVal);
                    if (string.IsNullOrEmpty(kbToken)) kbToken = NormalizeKbToken(verVal);

                    // Bereits installierte KBs (aus Win32_QuickFixEngineering oder WUA lastUpdate) niemals als pendent behalten
                    if (!string.IsNullOrEmpty(kbToken) && installedKbs.Contains(kbToken)) {
                        continue;
                    }

                    var cleanEntry = new Dictionary<string, string>();
                    cleanEntry["id"] = idVal;
                    cleanEntry["version"] = verVal;
                    if (!string.IsNullOrEmpty(titleVal)) cleanEntry["title"] = titleVal;
                    filteredList.Add(cleanEntry);
                }
            }

            var outDict = new Dictionary<string, object>();
            outDict["rebootRequired"] = rebootReq;
            outDict["pendingUpdates"] = filteredList;
            if (hasFreshScanStamp) {
                outDict["scannedAt"] = rootObj["scannedAt"].ToString();
            }
            return js.Serialize(outDict);
        } catch {
            return "";
        }
    }

    public class LocationRuleEntry {
        public string SiteKey { get; set; }
        public string Name { get; set; }
        public double Lat { get; set; }
        public double Lon { get; set; }
        public string PrefixesRaw { get; set; }
        public string WanIpsRaw { get; set; }
        public string HostContainsRaw { get; set; }
        public string NotifyEmail { get; set; }
        public int CveScanIntervalDays { get; set; }
        public List<string> Prefixes { get; set; }
        public List<string> WanIps { get; set; }
        public List<string> HostContains { get; set; }
    }

    private static List<string> SplitCsvTokens(string raw, bool upper) {
        var res = new List<string>();
        if (string.IsNullOrWhiteSpace(raw)) return res;
        string[] parts = raw.Split(new char[] { ',', ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < parts.Length; i++) {
            string t = parts[i].Trim().Trim('*');
            if (parts[i].Trim().EndsWith(".*", StringComparison.Ordinal)) {
                t = parts[i].Trim(); // IP-Wildcard wie 198.51.100.* erhalten
            }
            if (string.IsNullOrEmpty(t)) continue;
            string norm = upper ? t.ToUpperInvariant() : t;
            if (seen.Add(norm)) res.Add(norm);
        }
        return res;
    }

    private static string JoinCsvTokens(List<string> tokens) {
        if (tokens == null || tokens.Count == 0) return "";
        return string.Join(", ", tokens.ToArray());
    }

    private static LocationRuleEntry CreateRuleEntry(string siteKey, string name, double lat, double lon, string prefixesRaw, string wanIpsRaw, string hostContainsRaw, string notifyEmail = "", int cveScanIntervalDays = 0) {
        var prefixes = SplitCsvTokens(prefixesRaw, true);
        var wanIps = SplitCsvTokens(wanIpsRaw, false);
        var contains = SplitCsvTokens(hostContainsRaw, true);
        return new LocationRuleEntry {
            SiteKey = (siteKey ?? "").Trim(),
            Name = (name ?? "").Trim(),
            Lat = lat,
            Lon = lon,
            PrefixesRaw = JoinCsvTokens(prefixes),
            WanIpsRaw = JoinCsvTokens(wanIps),
            HostContainsRaw = JoinCsvTokens(contains),
            NotifyEmail = (notifyEmail ?? "").Trim(),
            CveScanIntervalDays = cveScanIntervalDays > 0 ? cveScanIntervalDays : 0,
            Prefixes = prefixes,
            WanIps = wanIps,
            HostContains = contains
        };
    }

    private static List<LocationRuleEntry> GetDefaultSeedLocations() {
        return new List<LocationRuleEntry>();
    }

    private static void InvalidateLocationCache() {
        lock (_locationCacheLock) {
            _locationCacheLoadedUtc = DateTime.MinValue;
            _cachedLocationRules = null;
            _cachedLocationByKey = null;
            _cachedHostOverrides = null;
            _cachedHostNotifyEmails = null;
            _cachedBlacklistedHosts = null;
            _cachedLocationPoliciesAll = null;
            _cachedLocationPoliciesBySite = null;
        }
    }

    private static void EnsureLocationsSchemaAndSeed(SQLiteConnection conn) {
        if (_locationSchemaInitialized) return;
        lock (_locationCacheLock) {
            if (_locationSchemaInitialized) return;
            bool needTables = !SqliteTableExists(conn, "Locations")
                           || !SqliteTableExists(conn, "HostLocationOverrides")
                           || !SqliteTableExists(conn, "HostNotifyEmails")
                           || !SqliteTableExists(conn, "LocationPackagePolicies")
                           || !SqliteTableExists(conn, "RmmSettings");
            if (needTables) {
                using (var cmd = new SQLiteCommand(@"
CREATE TABLE IF NOT EXISTS Locations (
    SiteKey TEXT PRIMARY KEY,
    Name TEXT NOT NULL,
    Lat REAL NOT NULL DEFAULT 47.3769,
    Lon REAL NOT NULL DEFAULT 8.5417,
    Prefixes TEXT DEFAULT '',
    WanIps TEXT DEFAULT '',
    HostContains TEXT DEFAULT '',
    NotifyEmail TEXT DEFAULT '',
    CveScanIntervalDays INTEGER NOT NULL DEFAULT 0,
    UpdatedAt TEXT DEFAULT '',
    UpdatedBy TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS HostLocationOverrides (
    Host TEXT PRIMARY KEY,
    SiteKey TEXT NOT NULL,
    UpdatedAt TEXT DEFAULT '',
    UpdatedBy TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS HostNotifyEmails (
    Host TEXT PRIMARY KEY,
    NotifyEmail TEXT NOT NULL DEFAULT '',
    LastNotifiedPwdHash TEXT DEFAULT '',
    LastNotifiedAt TEXT DEFAULT '',
    UpdatedAt TEXT DEFAULT '',
    UpdatedBy TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS LocationPackagePolicies (
    SiteKey TEXT NOT NULL COLLATE NOCASE,
    PackageId TEXT NOT NULL COLLATE NOCASE,
    TargetScope TEXT NOT NULL DEFAULT 'win_clients',
    KeepUpdated INTEGER NOT NULL DEFAULT 0,
    Enabled INTEGER NOT NULL DEFAULT 1,
    Note TEXT NOT NULL DEFAULT '',
    ExtraHosts TEXT NOT NULL DEFAULT '',
    UpdatedAt TEXT NOT NULL DEFAULT '',
    UpdatedBy TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (SiteKey, PackageId)
);
CREATE TABLE IF NOT EXISTS RmmSettings (
    SettingKey TEXT PRIMARY KEY,
    SettingValue TEXT DEFAULT '',
    UpdatedAt TEXT DEFAULT '',
    UpdatedBy TEXT DEFAULT ''
);
", conn)) {
                    cmd.ExecuteNonQuery();
                }
            }

            if (!SqliteColumnExists(conn, "Locations", "NotifyEmail")) {
                try { using (var colCmd = new SQLiteCommand("ALTER TABLE Locations ADD COLUMN NotifyEmail TEXT DEFAULT ''", conn)) { colCmd.ExecuteNonQuery(); } } catch {}
            }
            if (!SqliteColumnExists(conn, "HostNotifyEmails", "LastNotifiedPwdHash")) {
                try { using (var colCmd2 = new SQLiteCommand("ALTER TABLE HostNotifyEmails ADD COLUMN LastNotifiedPwdHash TEXT DEFAULT ''", conn)) { colCmd2.ExecuteNonQuery(); } } catch {}
            }
            if (!SqliteColumnExists(conn, "HostNotifyEmails", "LastNotifiedAt")) {
                try { using (var colCmd3 = new SQLiteCommand("ALTER TABLE HostNotifyEmails ADD COLUMN LastNotifiedAt TEXT DEFAULT ''", conn)) { colCmd3.ExecuteNonQuery(); } } catch {}
            }
            if (!SqliteColumnExists(conn, "Locations", "CveScanIntervalDays")) {
                try { using (var colCveCmd = new SQLiteCommand("ALTER TABLE Locations ADD COLUMN CveScanIntervalDays INTEGER NOT NULL DEFAULT 0", conn)) { colCveCmd.ExecuteNonQuery(); } } catch {}
            }
            if (!SqliteColumnExists(conn, "LocationPackagePolicies", "ExtraHosts")) {
                try { using (var colPolEhCmd = new SQLiteCommand("ALTER TABLE LocationPackagePolicies ADD COLUMN ExtraHosts TEXT NOT NULL DEFAULT ''", conn)) { colPolEhCmd.ExecuteNonQuery(); } } catch {}
            }

            long count = 0;
            using (var cntCmd = new SQLiteCommand("SELECT COUNT(*) FROM Locations", conn)) {
                object val = cntCmd.ExecuteScalar();
                if (val != null && val != DBNull.Value) count = Convert.ToInt64(val);
            }

            if (count == 0) {
                string nowStr = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss");
                using (var tran = conn.BeginTransaction()) {
                    foreach (var seed in GetDefaultSeedLocations()) {
                        using (var ins = new SQLiteCommand(@"
INSERT OR IGNORE INTO Locations (SiteKey, Name, Lat, Lon, Prefixes, WanIps, HostContains, UpdatedAt, UpdatedBy)
VALUES (@sk, @name, @lat, @lon, @pref, @ips, @cont, @now, 'system-seed')", conn, tran)) {
                            ins.Parameters.AddWithValue("@sk", seed.SiteKey);
                            ins.Parameters.AddWithValue("@name", seed.Name);
                            ins.Parameters.AddWithValue("@lat", seed.Lat);
                            ins.Parameters.AddWithValue("@lon", seed.Lon);
                            ins.Parameters.AddWithValue("@pref", seed.PrefixesRaw);
                            ins.Parameters.AddWithValue("@ips", seed.WanIpsRaw);
                            ins.Parameters.AddWithValue("@cont", seed.HostContainsRaw);
                            ins.Parameters.AddWithValue("@now", nowStr);
                            ins.ExecuteNonQuery();
                        }
                    }
                    tran.Commit();
                }
            }
            _locationSchemaInitialized = true;
        }
    }

    private static void EnsureLocationCacheLoaded(SQLiteConnection existingConn) {
        if (_cachedLocationRules != null && (DateTime.UtcNow - _locationCacheLoadedUtc).TotalSeconds < 30.0) {
            return;
        }
        lock (_locationCacheLock) {
            if (_cachedLocationRules != null && (DateTime.UtcNow - _locationCacheLoadedUtc).TotalSeconds < 30.0) {
                return;
            }
            try {
                bool ownConn = (existingConn == null);
                SQLiteConnection conn = existingConn;
                if (ownConn) {
                    conn = new SQLiteConnection(GetConnectionString());
                    conn.Open();
                }
                try {
                    EnsureLocationsSchemaAndSeed(conn);

                    var rules = new List<LocationRuleEntry>();
                    var byKey = new Dictionary<string, LocationRuleEntry>(StringComparer.OrdinalIgnoreCase);
                    using (var cmd = new SQLiteCommand("SELECT SiteKey, Name, Lat, Lon, Prefixes, WanIps, HostContains, NotifyEmail, CveScanIntervalDays FROM Locations ORDER BY Name COLLATE NOCASE ASC", conn)) {
                        using (var r = cmd.ExecuteReader()) {
                            while (r.Read()) {
                                string sk = (r["SiteKey"] as string ?? "").Trim();
                                string nm = (r["Name"] as string ?? "").Trim();
                                if (string.IsNullOrEmpty(sk) || string.IsNullOrEmpty(nm)) continue;
                                double la = 47.3769, lo = 8.5417;
                                try { if (r["Lat"] != DBNull.Value) la = Convert.ToDouble(r["Lat"], CultureInfo.InvariantCulture); } catch {}
                                try { if (r["Lon"] != DBNull.Value) lo = Convert.ToDouble(r["Lon"], CultureInfo.InvariantCulture); } catch {}
                                string pr = r["Prefixes"] as string ?? "";
                                string wi = r["WanIps"] as string ?? "";
                                string hc = r["HostContains"] as string ?? "";
                                string ne = r["NotifyEmail"] as string ?? "";
                                int cveDays = 0;
                                try { if (r["CveScanIntervalDays"] != DBNull.Value) cveDays = Convert.ToInt32(r["CveScanIntervalDays"], CultureInfo.InvariantCulture); } catch {}
                                var entry = CreateRuleEntry(sk, nm, la, lo, pr, wi, hc, ne, cveDays);
                                rules.Add(entry);
                                byKey[sk] = entry;
                            }
                        }
                    }

                    var overrides = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    var blacklist = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    using (var cmdOv = new SQLiteCommand("SELECT Host, SiteKey FROM HostLocationOverrides", conn)) {
                        using (var rOv = cmdOv.ExecuteReader()) {
                            while (rOv.Read()) {
                                string h = (rOv["Host"] as string ?? "").Trim().ToUpperInvariant();
                                string sk = (rOv["SiteKey"] as string ?? "").Trim();
                                if (string.IsNullOrEmpty(h) || string.IsNullOrEmpty(sk)) continue;
                                if (string.Equals(sk, "__BLACKLIST__", StringComparison.OrdinalIgnoreCase)) {
                                    blacklist.Add(h);
                                } else {
                                    overrides[h] = sk;
                                }
                            }
                        }
                    }

                    var hostNotifyEmails = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    using (var cmdEm = new SQLiteCommand("SELECT Host, NotifyEmail FROM HostNotifyEmails", conn)) {
                        using (var rEm = cmdEm.ExecuteReader()) {
                            while (rEm.Read()) {
                                string h = (rEm["Host"] as string ?? "").Trim().ToUpperInvariant();
                                string em = (rEm["NotifyEmail"] as string ?? "").Trim();
                                if (!string.IsNullOrEmpty(h) && !string.IsNullOrEmpty(em)) {
                                    hostNotifyEmails[h] = em;
                                }
                            }
                        }
                    }

                    var polAll = new List<LocationPackagePolicyEntry>();
                    var polBySite = new Dictionary<string, List<LocationPackagePolicyEntry>>(StringComparer.OrdinalIgnoreCase);
                    try {
                        using (var cmdPol = new SQLiteCommand("SELECT SiteKey, PackageId, TargetScope, KeepUpdated, Enabled, Note, ExtraHosts, UpdatedAt, UpdatedBy FROM LocationPackagePolicies ORDER BY SiteKey COLLATE NOCASE ASC, PackageId COLLATE NOCASE ASC", conn)) {
                            using (var rPol = cmdPol.ExecuteReader()) {
                                while (rPol.Read()) {
                                    string pSk = (rPol["SiteKey"] as string ?? "").Trim();
                                    string pPkg = (rPol["PackageId"] as string ?? "").Trim().ToLowerInvariant();
                                    if (string.IsNullOrEmpty(pSk) || string.IsNullOrEmpty(pPkg)) continue;
                                    string pScope = NormalizePolicyTargetScope(rPol["TargetScope"] as string ?? "");
                                    bool pKeep = false;
                                    bool pEn = true;
                                    try { if (rPol["KeepUpdated"] != DBNull.Value) pKeep = Convert.ToInt32(rPol["KeepUpdated"], CultureInfo.InvariantCulture) != 0; } catch {}
                                    try { if (rPol["Enabled"] != DBNull.Value) pEn = Convert.ToInt32(rPol["Enabled"], CultureInfo.InvariantCulture) != 0; } catch {}
                                    string pExtra = "";
                                    try { pExtra = NormalizePolicyExtraHosts(rPol["ExtraHosts"] as string ?? ""); } catch {}
                                    var polObj = new LocationPackagePolicyEntry {
                                        SiteKey = pSk,
                                        PackageId = pPkg,
                                        TargetScope = pScope,
                                        KeepUpdated = pKeep,
                                        Enabled = pEn,
                                        Note = (rPol["Note"] as string ?? "").Trim(),
                                        ExtraHosts = pExtra,
                                        UpdatedAt = (rPol["UpdatedAt"] as string ?? "").Trim(),
                                        UpdatedBy = (rPol["UpdatedBy"] as string ?? "").Trim()
                                    };
                                    polAll.Add(polObj);
                                    List<LocationPackagePolicyEntry> siteList;
                                    if (!polBySite.TryGetValue(pSk, out siteList)) {
                                        siteList = new List<LocationPackagePolicyEntry>();
                                        polBySite[pSk] = siteList;
                                    }
                                    siteList.Add(polObj);
                                }
                            }
                        }
                    } catch {}

                    _cachedLocationRules = rules;
                    _cachedLocationByKey = byKey;
                    _cachedHostOverrides = overrides;
                    _cachedHostNotifyEmails = hostNotifyEmails;
                    _cachedBlacklistedHosts = blacklist;
                    _cachedLocationPoliciesAll = polAll;
                    _cachedLocationPoliciesBySite = polBySite;
                    _locationCacheLoadedUtc = DateTime.UtcNow;
                } finally {
                    if (ownConn && conn != null) {
                        conn.Dispose();
                    }
                }
            } catch {
                if (_cachedLocationRules == null) {
                    var fallback = GetDefaultSeedLocations();
                    var fbByKey = new Dictionary<string, LocationRuleEntry>(StringComparer.OrdinalIgnoreCase);
                    foreach (var f in fallback) fbByKey[f.SiteKey] = f;
                    _cachedLocationRules = fallback;
                    _cachedLocationByKey = fbByKey;
                    _cachedHostOverrides = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    _cachedHostNotifyEmails = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    _cachedBlacklistedHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    _cachedLocationPoliciesAll = new List<LocationPackagePolicyEntry>();
                    _cachedLocationPoliciesBySite = new Dictionary<string, List<LocationPackagePolicyEntry>>(StringComparer.OrdinalIgnoreCase);
                    _locationCacheLoadedUtc = DateTime.UtcNow;
                }
            }
        }
    }

    private static bool IsHostBlacklisted(string hostName, SQLiteConnection conn) {
        if (string.IsNullOrWhiteSpace(hostName)) return false;
        EnsureLocationCacheLoaded(conn);
        var bl = _cachedBlacklistedHosts;
        return bl != null && bl.Contains(hostName.Trim().ToUpperInvariant());
    }

    private static bool MatchesIpRule(string ip, string pattern) {
        if (string.IsNullOrEmpty(ip) || string.IsNullOrEmpty(pattern)) return false;
        if (pattern.EndsWith("*", StringComparison.Ordinal)) {
            string prefix = pattern.TrimEnd('*');
            return !string.IsNullOrEmpty(prefix) && ip.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
        }
        return string.Equals(ip, pattern, StringComparison.OrdinalIgnoreCase);
    }

    private static void ResolveClientLocationWithKey(string hostName, string clientIp, string siteOverride, out string siteKey, out string locName, out double lat, out double lon) {
        ResolveClientLocationWithKeyConn(null, hostName, clientIp, siteOverride, out siteKey, out locName, out lat, out lon);
    }

    private static void ResolveClientLocationWithKeyConn(SQLiteConnection conn, string hostName, string clientIp, string siteOverride, out string siteKey, out string locName, out double lat, out double lon) {
        EnsureLocationCacheLoaded(conn);
        var rules = _cachedLocationRules ?? new List<LocationRuleEntry>();
        var byKey = _cachedLocationByKey ?? new Dictionary<string, LocationRuleEntry>(StringComparer.OrdinalIgnoreCase);
        var overrides = _cachedHostOverrides ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        string h = (hostName ?? "").Trim().ToUpperInvariant();
        string ip = (clientIp ?? "").Trim();
        string ovr = (siteOverride ?? "").Trim();

        // Stufe 0a: Expliziter Override-Parameter (z.B. Zabbix site_override)
        if (!string.IsNullOrEmpty(ovr) && !ovr.StartsWith("{", StringComparison.Ordinal)) {
            LocationRuleEntry directRule;
            if (byKey.TryGetValue(ovr, out directRule)) {
                siteKey = directRule.SiteKey; locName = directRule.Name; lat = directRule.Lat; lon = directRule.Lon; return;
            }
            for (int i = 0; i < rules.Count; i++) {
                if (string.Equals(rules[i].Name, ovr, StringComparison.OrdinalIgnoreCase)) {
                    siteKey = rules[i].SiteKey; locName = rules[i].Name; lat = rules[i].Lat; lon = rules[i].Lon; return;
                }
            }
        }

        // Stufe 0b: Feste Einzel-Host-Zuweisung aus dem Web-UI (HostLocationOverrides) - höchste Priorität!
        string pinnedSiteKey;
        if (!string.IsNullOrEmpty(h) && overrides.TryGetValue(h, out pinnedSiteKey)) {
            LocationRuleEntry pinnedRule;
            if (byKey.TryGetValue(pinnedSiteKey, out pinnedRule)) {
                siteKey = pinnedRule.SiteKey; locName = pinnedRule.Name; lat = pinnedRule.Lat; lon = pinnedRule.Lon; return;
            }
        }

        // Stufe 1a: Hostname-Präfixe (längstes passendes Präfix gewinnt, damit z.B. SITE019 vor SITE01 greift)
        if (!string.IsNullOrEmpty(h)) {
            LocationRuleEntry bestPrefixMatch = null;
            int bestPrefixLen = -1;
            for (int i = 0; i < rules.Count; i++) {
                var rule = rules[i];
                for (int p = 0; p < rule.Prefixes.Count; p++) {
                    string pref = rule.Prefixes[p];
                    if (!string.IsNullOrEmpty(pref) && pref.Length > bestPrefixLen && h.StartsWith(pref, StringComparison.OrdinalIgnoreCase)) {
                        bestPrefixMatch = rule;
                        bestPrefixLen = pref.Length;
                    }
                }
            }
            if (bestPrefixMatch != null) {
                siteKey = bestPrefixMatch.SiteKey; locName = bestPrefixMatch.Name; lat = bestPrefixMatch.Lat; lon = bestPrefixMatch.Lon; return;
            }

            // Stufe 1b: Enthält-Filter im Hostnamen (z.B. *GW*)
            for (int i = 0; i < rules.Count; i++) {
                var rule = rules[i];
                for (int c = 0; c < rule.HostContains.Count; c++) {
                    string tok = rule.HostContains[c];
                    if (!string.IsNullOrEmpty(tok) && h.IndexOf(tok, StringComparison.OrdinalIgnoreCase) >= 0) {
                        siteKey = rule.SiteKey; locName = rule.Name; lat = rule.Lat; lon = rule.Lon; return;
                    }
                }
            }
        }

        // Stufe 2: WAN-IP / Subnetz-Wildcard-Zuordnung
        if (!string.IsNullOrEmpty(ip)) {
            LocationRuleEntry directIpRule;
            if (byKey.TryGetValue(ip, out directIpRule)) {
                siteKey = directIpRule.SiteKey; locName = directIpRule.Name; lat = directIpRule.Lat; lon = directIpRule.Lon; return;
            }
            for (int i = 0; i < rules.Count; i++) {
                var rule = rules[i];
                for (int w = 0; w < rule.WanIps.Count; w++) {
                    if (MatchesIpRule(ip, rule.WanIps[w])) {
                        siteKey = rule.SiteKey; locName = rule.Name; lat = rule.Lat; lon = rule.Lon; return;
                    }
                }
            }
        }


        siteKey = !string.IsNullOrEmpty(ip) ? ip : "0.0.0.0";
        locName = !string.IsNullOrEmpty(ovr) && !ovr.StartsWith("{", StringComparison.Ordinal) ? ovr : ("Unbekannter Standort (" + siteKey + ")");
        lat = 47.376900;
        lon = 8.541700;
    }

    internal static string ResolveSiteKey(SQLiteConnection conn, string hostName, string clientIp) {
        string siteKey, locName;
        double lat, lon;
        ResolveClientLocationWithKeyConn(conn, hostName, clientIp, "", out siteKey, out locName, out lat, out lon);
        return siteKey;
    }

    private static void ResolveClientLocation(string hostName, string clientIp, out string locName, out double lat, out double lon) {
        string dummyKey;
        ResolveClientLocationWithKey(hostName, clientIp, "", out dummyKey, out locName, out lat, out lon);
    }

    private static bool IsClientIpInKnownLocation(SQLiteConnection conn, string ipRaw) {
        string ip = (ipRaw ?? "").Trim();
        if (string.IsNullOrEmpty(ip)) return false;
        try {
            EnsureLocationCacheLoaded(conn);
            List<LocationRuleEntry> rules;
            Dictionary<string, LocationRuleEntry> byKey;
            lock (_locationCacheLock) {
                rules = _cachedLocationRules ?? new List<LocationRuleEntry>();
                byKey = _cachedLocationByKey ?? new Dictionary<string, LocationRuleEntry>(StringComparer.OrdinalIgnoreCase);
            }
            if (byKey.ContainsKey(ip)) return true;
            for (int i = 0; i < rules.Count; i++) {
                var rule = rules[i];
                for (int w = 0; w < rule.WanIps.Count; w++) {
                    if (MatchesIpRule(ip, rule.WanIps[w])) return true;
                }
            }
        } catch {}
        return false;
    }

    private static int RecomputeAllClientLocationsInDb(SQLiteConnection conn) {
        InvalidateLocationCache();
        EnsureLocationCacheLoaded(conn);

        int updatedCount = 0;
        var clientUpdates = new List<Tuple<string, string, double, double>>();
        using (var cmd = new SQLiteCommand("SELECT Host, Ip, Location, Lat, Lon FROM Clients", conn)) {
            using (var r = cmd.ExecuteReader()) {
                while (r.Read()) {
                    string h = (r["Host"] as string ?? "").Trim();
                    if (string.IsNullOrEmpty(h)) continue;
                    if (IsHostBlacklisted(h, conn)) continue;
                    string ip = (r["Ip"] as string ?? "").Trim();
                    string curLoc = (r["Location"] as string ?? "").Trim();
                    double curLat = 0, curLon = 0;
                    try { if (r["Lat"] != DBNull.Value) curLat = Convert.ToDouble(r["Lat"], CultureInfo.InvariantCulture); } catch {}
                    try { if (r["Lon"] != DBNull.Value) curLon = Convert.ToDouble(r["Lon"], CultureInfo.InvariantCulture); } catch {}

                    string sk, newLoc;
                    double newLat, newLon;
                    ResolveClientLocationWithKeyConn(conn, h, ip, "", out sk, out newLoc, out newLat, out newLon);

                    if (!string.Equals(curLoc, newLoc, StringComparison.Ordinal) ||
                        Math.Abs(curLat - newLat) > 0.00001 ||
                        Math.Abs(curLon - newLon) > 0.00001) {
                        clientUpdates.Add(Tuple.Create(h, newLoc, newLat, newLon));
                    }
                }
            }
        }

        if (clientUpdates.Count > 0) {
            using (var tran = conn.BeginTransaction()) {
                for (int i = 0; i < clientUpdates.Count; i++) {
                    var u = clientUpdates[i];
                    using (var upd = new SQLiteCommand("UPDATE Clients SET Location = @loc, Lat = @lat, Lon = @lon WHERE Host = @host", conn, tran)) {
                        upd.Parameters.AddWithValue("@loc", u.Item2);
                        upd.Parameters.AddWithValue("@lat", u.Item3);
                        upd.Parameters.AddWithValue("@lon", u.Item4);
                        upd.Parameters.AddWithValue("@host", u.Item1);
                        updatedCount += upd.ExecuteNonQuery();
                    }
                }
                tran.Commit();
            }
        }

        // Aktive Zabbix-Alarme ebenfalls sofort auf aktualisierte Standort-Namen/Koordinaten abgleichen
        try {
            EnsureZabbixSchema(conn);
            var zbxRows = new List<Tuple<string, string, string, string>>();
            using (var zCmd = new SQLiteCommand("SELECT AlertKey, HostName, SenderIp, Location FROM ZabbixAlerts WHERE Status = 'PROBLEM'", conn)) {
                using (var zr = zCmd.ExecuteReader()) {
                    while (zr.Read()) {
                        zbxRows.Add(Tuple.Create(
                            zr["AlertKey"] as string ?? "",
                            zr["HostName"] as string ?? "",
                            zr["SenderIp"] as string ?? "",
                            zr["Location"] as string ?? ""
                        ));
                    }
                }
            }
            for (int i = 0; i < zbxRows.Count; i++) {
                var zr = zbxRows[i];
                string zSk, zLoc;
                double zLat, zLon;
                ResolveClientLocationWithKeyConn(conn, zr.Item2, zr.Item3, "", out zSk, out zLoc, out zLat, out zLon);
                using (var zUpd = new SQLiteCommand("UPDATE ZabbixAlerts SET SiteKey = @sk, Location = @loc, Lat = @lat, Lon = @lon WHERE AlertKey = @key", conn)) {
                    zUpd.Parameters.AddWithValue("@sk", zSk);
                    zUpd.Parameters.AddWithValue("@loc", zLoc);
                    zUpd.Parameters.AddWithValue("@lat", zLat);
                    zUpd.Parameters.AddWithValue("@lon", zLon);
                    zUpd.Parameters.AddWithValue("@key", zr.Item1);
                    zUpd.ExecuteNonQuery();
                }
            }
        } catch {}

        return updatedCount;
    }

    public class SmtpRuntimeConfig {
        public bool Enabled { get; set; }
        public string Host { get; set; }
        public int Port { get; set; }
        public bool UseTls { get; set; }
        public string FromEmail { get; set; }
        public string FromName { get; set; }
        public string Username { get; set; }
        public string Password { get; set; }
    }

    private static List<string> NormalizeEmailAddressList(string raw, out string invalidAddress) {
        invalidAddress = "";
        var list = new List<string>();
        if (string.IsNullOrWhiteSpace(raw)) return list;
        string[] parts = raw.Split(new char[] { ',', ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < parts.Length; i++) {
            string addr = parts[i].Trim();
            if (string.IsNullOrEmpty(addr)) continue;
            if (addr.IndexOfAny(new char[] { '\r', '\n', '<', '>', '"', '\'' }) >= 0 ||
                addr.Length > 160 ||
                !Regex.IsMatch(addr, @"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,24}$")) {
                invalidAddress = addr;
                return new List<string>();
            }
            if (seen.Add(addr)) {
                list.Add(addr);
            }
        }
        return list;
    }

    private static string ComputeSha256Hex(string input) {
        using (var sha = SHA256.Create()) {
            return BytesToHex(sha.ComputeHash(Encoding.UTF8.GetBytes(input ?? "")));
        }
    }

    private static SmtpRuntimeConfig LoadSmtpRuntimeConfig(SQLiteConnection conn) {
        EnsureLocationsSchemaAndSeed(conn);
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try {
            using (var cmd = new SQLiteCommand("SELECT SettingKey, SettingValue FROM RmmSettings WHERE SettingKey LIKE 'smtp_%'", conn)) {
                using (var r = cmd.ExecuteReader()) {
                    while (r.Read()) {
                        string k = r["SettingKey"] as string ?? "";
                        string v = r["SettingValue"] as string ?? "";
                        if (!string.IsNullOrEmpty(k)) map[k] = v;
                    }
                }
            }
        } catch {}

        string enabledStr;
        bool enabled = !map.TryGetValue("smtp_enabled", out enabledStr) || (!string.Equals(enabledStr, "0", StringComparison.OrdinalIgnoreCase) && !string.Equals(enabledStr, "false", StringComparison.OrdinalIgnoreCase));

        string host;
        if (!map.TryGetValue("smtp_host", out host) || string.IsNullOrWhiteSpace(host)) host = DefaultSmtpHost;

        string portStr;
        int port = DefaultSmtpPort;
        if (map.TryGetValue("smtp_port", out portStr)) {
            int pParsed;
            if (int.TryParse(portStr.Trim(), out pParsed) && pParsed >= 1 && pParsed <= 65535) port = pParsed;
        }

        string tlsStr;
        bool useTls = !map.TryGetValue("smtp_tls", out tlsStr) || (!string.Equals(tlsStr, "0", StringComparison.OrdinalIgnoreCase) && !string.Equals(tlsStr, "false", StringComparison.OrdinalIgnoreCase));

        string fromEmail;
        if (!map.TryGetValue("smtp_from_email", out fromEmail) || string.IsNullOrWhiteSpace(fromEmail)) fromEmail = DefaultSmtpFromEmail;

        string fromName;
        if (!map.TryGetValue("smtp_from_name", out fromName) || string.IsNullOrWhiteSpace(fromName)) fromName = DefaultSmtpFromName;

        string user;
        if (!map.TryGetValue("smtp_user", out user) || string.IsNullOrWhiteSpace(user)) user = DefaultSmtpUser;

        string passEnc;
        string passPlain = "";
        if (map.TryGetValue("smtp_pass_enc", out passEnc) && !string.IsNullOrWhiteSpace(passEnc)) {
            passPlain = DecryptField(passEnc);
        }

        return new SmtpRuntimeConfig {
            Enabled = enabled,
            Host = (host ?? "").Trim(),
            Port = port,
            UseTls = useTls,
            FromEmail = (fromEmail ?? "").Trim(),
            FromName = (fromName ?? "").Trim(),
            Username = (user ?? "").Trim(),
            Password = passPlain ?? ""
        };
    }

    private static void UpsertRmmSetting(SQLiteConnection conn, SQLiteTransaction tran, string key, string val, string nowStr, string actor) {
        using (var cmd = new SQLiteCommand(@"
INSERT INTO RmmSettings (SettingKey, SettingValue, UpdatedAt, UpdatedBy)
VALUES (@k, @v, @now, @by)
ON CONFLICT(SettingKey) DO UPDATE SET SettingValue = @v, UpdatedAt = @now, UpdatedBy = @by", conn, tran)) {
            cmd.Parameters.AddWithValue("@k", key);
            cmd.Parameters.AddWithValue("@v", val ?? "");
            cmd.Parameters.AddWithValue("@now", nowStr);
            cmd.Parameters.AddWithValue("@by", actor ?? "");
            cmd.ExecuteNonQuery();
        }
    }

    private static string ReadSmtpResponse(StreamReader reader) {
        var sb = new StringBuilder();
        while (true) {
            string line = reader.ReadLine();
            if (line == null) break;
            sb.AppendLine(line);
            if (line.Length >= 4 && line[3] == '-') continue;
            break;
        }
        return sb.ToString().Trim();
    }

    private static void ExpectSmtpCode(string resp, params string[] allowedPrefixes) {
        if (string.IsNullOrEmpty(resp)) throw new InvalidOperationException("Keine Antwort vom SMTP-Server erhalten.");
        for (int i = 0; i < allowedPrefixes.Length; i++) {
            if (resp.StartsWith(allowedPrefixes[i], StringComparison.Ordinal)) return;
        }
        throw new InvalidOperationException("SMTP-Fehler: " + resp);
    }

    private static void SendSmtpImplicitSsl465(SmtpRuntimeConfig cfg, List<string> toList, string subject, string plainBody, string htmlBody) {
        using (var tcp = new TcpClient()) {
            var ar = tcp.BeginConnect(cfg.Host, cfg.Port, null, null);
            if (!ar.AsyncWaitHandle.WaitOne(15000)) {
                throw new TimeoutException("Zeitüberschreitung beim Verbindungsaufbau zu " + cfg.Host + ":" + cfg.Port);
            }
            tcp.EndConnect(ar);
            tcp.ReceiveTimeout = 15000;
            tcp.SendTimeout = 15000;

            using (var ssl = new SslStream(tcp.GetStream(), false)) {
                ssl.AuthenticateAsClient(cfg.Host);
                var utf8NoBom = new UTF8Encoding(false);
                using (var reader = new StreamReader(ssl, utf8NoBom, false, 4096, true))
                using (var writer = new StreamWriter(ssl, utf8NoBom, 4096, true) { NewLine = "\r\n", AutoFlush = true }) {
                    ExpectSmtpCode(ReadSmtpResponse(reader), "220");
                    writer.WriteLine("EHLO rmm.local");
                    ExpectSmtpCode(ReadSmtpResponse(reader), "250");

                    if (!string.IsNullOrEmpty(cfg.Username)) {
                        byte[] authBytes = Encoding.UTF8.GetBytes("\0" + cfg.Username + "\0" + (cfg.Password ?? ""));
                        writer.WriteLine("AUTH PLAIN " + Convert.ToBase64String(authBytes));
                        ExpectSmtpCode(ReadSmtpResponse(reader), "235");
                    }

                    writer.WriteLine("MAIL FROM:<" + cfg.FromEmail + ">");
                    ExpectSmtpCode(ReadSmtpResponse(reader), "250");

                    for (int i = 0; i < toList.Count; i++) {
                        writer.WriteLine("RCPT TO:<" + toList[i] + ">");
                        ExpectSmtpCode(ReadSmtpResponse(reader), "250", "251");
                    }

                    writer.WriteLine("DATA");
                    ExpectSmtpCode(ReadSmtpResponse(reader), "354");

                    string boundary = "=_RmmBoundary_" + Guid.NewGuid().ToString("N");
                    string safeFromName = (cfg.FromName ?? TenantBrandName).Replace("\r", "").Replace("\n", "").Replace("\"", "");
                    string subjB64 = "=?UTF-8?B?" + Convert.ToBase64String(Encoding.UTF8.GetBytes(subject ?? "")) + "?=";
                    string fromNameB64 = "=?UTF-8?B?" + Convert.ToBase64String(Encoding.UTF8.GetBytes(safeFromName)) + "?=";

                    var mime = new StringBuilder();
                    mime.Append("From: ").Append(fromNameB64).Append(" <").Append(cfg.FromEmail).Append(">\r\n");
                    mime.Append("To: ").Append(string.Join(", ", toList.ToArray())).Append("\r\n");
                    mime.Append("Subject: ").Append(subjB64).Append("\r\n");
                    mime.Append("Date: ").Append(DateTime.Now.ToString("ddd, dd MMM yyyy HH:mm:ss zzz", CultureInfo.InvariantCulture).Remove(DateTime.Now.ToString("ddd, dd MMM yyyy HH:mm:ss zzz", CultureInfo.InvariantCulture).LastIndexOf(':'), 1)).Append("\r\n");
                    mime.Append("Message-ID: <").Append(Guid.NewGuid().ToString("N")).Append("@").Append(cfg.Host).Append(">\r\n");
                    mime.Append("MIME-Version: 1.0\r\n");
                    mime.Append("Content-Type: multipart/alternative; boundary=\"").Append(boundary).Append("\"\r\n\r\n");

                    mime.Append("--").Append(boundary).Append("\r\n");
                    mime.Append("Content-Type: text/plain; charset=UTF-8\r\n");
                    mime.Append("Content-Transfer-Encoding: base64\r\n\r\n");
                    mime.Append(Convert.ToBase64String(Encoding.UTF8.GetBytes(plainBody ?? ""), Base64FormattingOptions.InsertLineBreaks)).Append("\r\n\r\n");

                    mime.Append("--").Append(boundary).Append("\r\n");
                    mime.Append("Content-Type: text/html; charset=UTF-8\r\n");
                    mime.Append("Content-Transfer-Encoding: base64\r\n\r\n");
                    mime.Append(Convert.ToBase64String(Encoding.UTF8.GetBytes(htmlBody ?? ""), Base64FormattingOptions.InsertLineBreaks)).Append("\r\n\r\n");

                    mime.Append("--").Append(boundary).Append("--\r\n");

                    string[] lines = mime.ToString().Split(new string[] { "\r\n" }, StringSplitOptions.None);
                    for (int l = 0; l < lines.Length; l++) {
                        string ln = lines[l];
                        if (ln.StartsWith(".", StringComparison.Ordinal)) ln = "." + ln;
                        writer.WriteLine(ln);
                    }
                    writer.WriteLine(".");
                    ExpectSmtpCode(ReadSmtpResponse(reader), "250");
                    try { writer.WriteLine("QUIT"); } catch {}
                }
            }
        }
    }

    private static bool SendSmtpMail(SmtpRuntimeConfig cfg, List<string> toList, string subject, string plainBody, string htmlBody, out string errorMsg) {
        errorMsg = "";
        if (cfg == null || string.IsNullOrWhiteSpace(cfg.Host)) {
            errorMsg = "SMTP-Server ist noch nicht konfiguriert.";
            return false;
        }
        if (string.IsNullOrWhiteSpace(cfg.FromEmail)) {
            errorMsg = "Absender-E-Mail-Adresse fehlt in den SMTP-Einstellungen.";
            return false;
        }
        if (string.IsNullOrWhiteSpace(cfg.Password)) {
            errorMsg = "SMTP-Passwort ist noch nicht in den Einstellungen hinterlegt.";
            return false;
        }
        if (toList == null || toList.Count == 0) {
            errorMsg = "Keine gültige Empfänger-E-Mail-Adresse angegeben.";
            return false;
        }

        try {
            try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; } catch {}
            try { ServicePointManager.SecurityProtocol |= (SecurityProtocolType)12288; } catch {}

            if (cfg.Port == 465 && cfg.UseTls) {
                SendSmtpImplicitSsl465(cfg, toList, subject, plainBody, htmlBody);
                return true;
            }

            using (var msg = new MailMessage()) {
                msg.From = new MailAddress(cfg.FromEmail, string.IsNullOrWhiteSpace(cfg.FromName) ? TenantBrandName : cfg.FromName, Encoding.UTF8);
                for (int i = 0; i < toList.Count; i++) {
                    msg.To.Add(new MailAddress(toList[i]));
                }
                msg.Subject = subject ?? "";
                msg.SubjectEncoding = Encoding.UTF8;
                msg.BodyEncoding = Encoding.UTF8;
                msg.AlternateViews.Add(AlternateView.CreateAlternateViewFromString(plainBody ?? "", Encoding.UTF8, "text/plain"));
                msg.AlternateViews.Add(AlternateView.CreateAlternateViewFromString(htmlBody ?? "", Encoding.UTF8, "text/html"));

                using (var client = new SmtpClient(cfg.Host, cfg.Port)) {
                    client.DeliveryMethod = SmtpDeliveryMethod.Network;
                    client.EnableSsl = cfg.UseTls;
                    client.UseDefaultCredentials = false;
                    if (!string.IsNullOrEmpty(cfg.Username)) {
                        client.Credentials = new NetworkCredential(cfg.Username, cfg.Password ?? "");
                    }
                    client.Timeout = 15000;
                    client.Send(msg);
                }
            }
            return true;
        } catch (Exception ex) {
            string detail = ex.Message;
            if (ex.InnerException != null && !string.IsNullOrWhiteSpace(ex.InnerException.Message)) {
                detail += " (" + ex.InnerException.Message + ")";
            }
            errorMsg = detail;
            return false;
        }
    }

    private static void BuildRustDeskEmailContent(string hostName, string locName, string rustDeskId, string plainPwd, string updatedAtStr, bool isManual, out string subject, out string plainBody, out string htmlBody) {
        string cleanHost = (hostName ?? "-").Trim().ToUpperInvariant();
        string cleanLoc = string.IsNullOrWhiteSpace(locName) ? "-" : locName.Trim();
        string cleanId = string.IsNullOrWhiteSpace(rustDeskId) ? "-" : rustDeskId.Trim();
        string cleanPwd = (plainPwd ?? "").Trim();
        string rdUri = "rustdesk://connection/new/" + Uri.EscapeDataString(cleanId) + "?password=" + Uri.EscapeDataString(cleanPwd);

        subject = "[" + TenantBrandName + "] " + AppConfig.Mail("Neue RustDesk-Zugangsdaten für ", "New RustDesk credentials for ") + cleanHost + (cleanLoc != "-" ? (" (" + cleanLoc + ")") : "");

        var pt = new StringBuilder();
        pt.AppendLine(AppConfig.Mail("Guten Tag,", "Hello,"));
        pt.AppendLine();
        if (isManual) {
            pt.AppendLine(AppConfig.Mail("hiermit erhalten Sie die aktuellen RustDesk-Zugangsdaten für Ihr System:", "here are the current RustDesk credentials for your system:"));
        } else {
            pt.AppendLine(AppConfig.Mail("aus Sicherheitsgründen wurde das RustDesk-Passwort Ihres Systems turnusgemäss erneuert. Bitte verwenden Sie ab sofort die folgenden Zugangsdaten:", "for security reasons the RustDesk password of your system was renewed on schedule. Please use the following credentials from now on:"));
        }
        pt.AppendLine();
        pt.AppendLine("  Computer / Hostname : " + cleanHost);
        pt.AppendLine(AppConfig.Mail("  Standort            : ", "  Location            : ") + cleanLoc);
        pt.AppendLine(AppConfig.Mail("  RustDesk-ID         : ", "  RustDesk ID         : ") + cleanId);
        pt.AppendLine(AppConfig.Mail("  Neues Passwort      : ", "  New password        : ") + cleanPwd);
        pt.AppendLine(AppConfig.Mail("  Stand               : ", "  As of               : ") + updatedAtStr);
        pt.AppendLine();
        pt.AppendLine(AppConfig.Mail("Direktlink (falls RustDesk lokal installiert ist):", "Direct link (if RustDesk is installed locally):"));
        pt.AppendLine("  " + rdUri);
        pt.AppendLine();
        pt.AppendLine(AppConfig.Mail("Freundliche Grüsse", "Kind regards"));
        pt.AppendLine(TenantBrandName + AppConfig.Mail(" IT-Support", " IT support"));
        plainBody = pt.ToString();

        string hBrand = HttpUtility.HtmlEncode(TenantBrandName);
        string hHost  = HttpUtility.HtmlEncode(cleanHost);
        string hLoc   = HttpUtility.HtmlEncode(cleanLoc);
        string hId    = HttpUtility.HtmlEncode(cleanId);
        string hPwd   = HttpUtility.HtmlEncode(cleanPwd);
        string hDate  = HttpUtility.HtmlEncode(updatedAtStr);
        string hUri   = HttpUtility.HtmlAttributeEncode(rdUri);
        string introHtml = isManual
            ? AppConfig.Mail("hiermit erhalten Sie die aktuellen <strong>RustDesk-Zugangsdaten</strong> für den Fernzugriff auf Ihr System:", "here are the current <strong>RustDesk credentials</strong> for remote access to your system:")
            : AppConfig.Mail("aus Sicherheitsgründen wurde das RustDesk-Kennwort für das untenstehende System turnusgemäss aktualisiert. Bitte verwenden Sie ab sofort folgendes neues Passwort:", "for security reasons the RustDesk password of the system below was renewed on schedule. Please use the following new password from now on:");

        htmlBody = @"<!DOCTYPE html>
<html lang=""" + AppConfig.Mail("de", "en") + @""">
<head><meta charset=""UTF-8""></head>
<body style=""margin:0;padding:24px 12px;background-color:#f1f5f9;font-family:'Segoe UI',Arial,sans-serif;color:#0f172a;"">
  <table role=""presentation"" cellpadding=""0"" cellspacing=""0"" style=""max-width:560px;width:100%;margin:0 auto;background:#ffffff;border-radius:12px;border:1px solid #e2e8f0;overflow:hidden;"">
    <tr>
      <td style=""background:#0f172a;padding:18px 24px;color:#f8fafc;"">
        <div style=""font-size:12px;letter-spacing:0.06em;text-transform:uppercase;color:#01a0e2;font-weight:700;"">" + hBrand + AppConfig.Mail(" Fernwartung", " remote support") + @"</div>
        <div style=""font-size:19px;font-weight:700;margin-top:4px;"">" + AppConfig.Mail("RustDesk-Zugangsdaten: ", "RustDesk credentials: ") + hHost + @"</div>
      </td>
    </tr>
    <tr>
      <td style=""padding:22px 24px;font-size:14px;line-height:1.55;color:#334155;"">
        <p style=""margin:0 0 14px 0;"">" + AppConfig.Mail("Guten Tag,", "Hello,") + @"</p>
        <p style=""margin:0 0 18px 0;"">" + introHtml + @"</p>
        <table role=""presentation"" cellpadding=""0"" cellspacing=""0"" style=""width:100%;background:#f8fafc;border:1px solid #cbd5e1;border-radius:10px;padding:14px 16px;"">
          <tr><td style=""padding:5px 0;color:#64748b;width:155px;font-size:13px;"">Computer / Host:</td><td style=""padding:5px 0;font-weight:700;color:#0f172a;font-family:Consolas,monospace;font-size:14px;"">" + hHost + @"</td></tr>
          <tr><td style=""padding:5px 0;color:#64748b;font-size:13px;"">" + AppConfig.Mail("Standort:", "Location:") + @"</td><td style=""padding:5px 0;font-weight:600;color:#0f172a;font-size:14px;"">" + hLoc + @"</td></tr>
          <tr><td style=""padding:5px 0;color:#64748b;font-size:13px;"">" + AppConfig.Mail("RustDesk-ID:", "RustDesk ID:") + @"</td><td style=""padding:5px 0;font-weight:700;color:#008cc7;font-family:Consolas,monospace;font-size:16px;letter-spacing:0.5px;"">" + hId + @"</td></tr>
          <tr><td style=""padding:8px 0 4px 0;color:#64748b;font-size:13px;"">" + AppConfig.Mail("Neues Passwort:", "New password:") + @"</td><td style=""padding:8px 0 4px 0;""><span style=""display:inline-block;background:#0f172a;color:#01a0e2;font-family:Consolas,'Courier New',monospace;font-size:16px;font-weight:700;padding:6px 12px;border-radius:6px;letter-spacing:0.8px;"">" + hPwd + @"</span></td></tr>
          <tr><td style=""padding:5px 0 0 0;color:#94a3b8;font-size:12px;"">" + AppConfig.Mail("Aktualisiert am:", "Updated on:") + @"</td><td style=""padding:5px 0 0 0;color:#64748b;font-size:12px;"">" + hDate + @"</td></tr>
        </table>
        <div style=""margin:20px 0 14px 0;text-align:center;"">
          <a href=""" + hUri + @""" style=""display:inline-block;background:#008cc7;color:#ffffff;text-decoration:none;font-weight:700;font-size:14px;padding:10px 20px;border-radius:8px;"">" + AppConfig.Mail("Direkt in RustDesk verbinden", "Connect directly in RustDesk") + @"</a>
        </div>
        <p style=""margin:12px 0 0 0;font-size:12px;color:#64748b;"">" + AppConfig.Mail("Hinweis: Falls der Button in Ihrem E-Mail-Programm nicht direkt öffnet, starten Sie RustDesk, geben Sie die ID <strong>", "Note: if the button does not open in your mail program, start RustDesk, enter the ID <strong>") + @"" + hId + @"</strong>" + AppConfig.Mail(" ein und fügen Sie beim Verbinden das neue Passwort ein.", " and paste the new password when connecting.") + @"</p>
      </td>
    </tr>
    <tr>
      <td style=""background:#f8fafc;border-top:1px solid #e2e8f0;padding:12px 24px;font-size:12px;color:#64748b;"">
        " + AppConfig.Mail("Automatische Sicherheitsbenachrichtigung", "Automatic security notification") + @" &bull; " + hBrand + AppConfig.Mail(" IT-Support", " IT support") + @"
      </td>
    </tr>
  </table>
</body>
</html>";
    }

    private static void AppendNotificationHistoryLine(SQLiteConnection conn, string hostName, string messageText, string actor) {
        if (conn == null || string.IsNullOrWhiteSpace(hostName) || string.IsNullOrWhiteSpace(messageText)) return;
        try {
            var js = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
            List<string> hList = new List<string>();
            int actCnt = 0;
            bool hostExists = false;
            using (var sel = new SQLiteCommand("SELECT Actions, ActionHistory FROM Clients WHERE UPPER(Host) = @h LIMIT 1", conn)) {
                sel.Parameters.AddWithValue("@h", hostName.Trim().ToUpperInvariant());
                using (var r = sel.ExecuteReader()) {
                    if (r.Read()) {
                        hostExists = true;
                        try { actCnt = Convert.ToInt32(r["Actions"]); } catch { actCnt = 0; }
                        string raw = r["ActionHistory"] as string;
                        if (!string.IsNullOrWhiteSpace(raw)) {
                            try { hList = js.Deserialize<List<string>>(raw) ?? new List<string>(); } catch {}
                        }
                    }
                }
            }
            if (!hostExists) return;
            string nowStr = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss");
            string suffix = !string.IsNullOrWhiteSpace(actor) ? (" [by:" + actor.Trim() + "]") : "";
            hList.Insert(0, "[" + nowStr + "] " + messageText + suffix);
            if (hList.Count > 25) hList = hList.GetRange(0, 25);
            using (var upd = new SQLiteCommand("UPDATE Clients SET Actions = @act, ActionHistory = @hist WHERE UPPER(Host) = @h", conn)) {
                upd.Parameters.AddWithValue("@act", actCnt + 1);
                upd.Parameters.AddWithValue("@hist", js.Serialize(hList));
                upd.Parameters.AddWithValue("@h", hostName.Trim().ToUpperInvariant());
                upd.ExecuteNonQuery();
            }
        } catch {}
    }

    private static string ResolveEffectiveHostNotifyEmail(SQLiteConnection conn, string hostName, string clientIp, string existingLoc, out string resolvedLocName, out string sourceKind) {
        sourceKind = "";
        string sk;
        double lat, lon;
        ResolveClientLocationWithKeyConn(conn, hostName, clientIp, existingLoc, out sk, out resolvedLocName, out lat, out lon);

        string hClean = (hostName ?? "").Trim().ToUpperInvariant();
        var hostEmails = _cachedHostNotifyEmails;
        string hostMail;
        if (!string.IsNullOrEmpty(hClean) && hostEmails != null && hostEmails.TryGetValue(hClean, out hostMail) && !string.IsNullOrWhiteSpace(hostMail)) {
            sourceKind = "host";
            return hostMail.Trim();
        }

        var byKey = _cachedLocationByKey;
        LocationRuleEntry rule;
        if (!string.IsNullOrEmpty(sk) && byKey != null && byKey.TryGetValue(sk, out rule) && rule != null && !string.IsNullOrWhiteSpace(rule.NotifyEmail)) {
            sourceKind = "location";
            return rule.NotifyEmail.Trim();
        }
        return "";
    }

    private static bool SendRustDeskPasswordNotification(
        SQLiteConnection conn,
        string hostName,
        string clientIp,
        string existingLoc,
        string rustDeskId,
        string plainPwd,
        string overrideEmailRaw,
        bool isManual,
        string actor,
        out string sentRecipientsSummary,
        out string errorOut
    ) {
        sentRecipientsSummary = "";
        errorOut = "";
        string hUpper = (hostName ?? "").Trim().ToUpperInvariant();
        if (string.IsNullOrEmpty(hUpper) || string.IsNullOrWhiteSpace(plainPwd)) {
            errorOut = "Hostname oder RustDesk-Passwort fehlt in der Datenbank.";
            return false;
        }

        EnsureLocationsSchemaAndSeed(conn);
        string resolvedLocName = "";
        string sourceKind = "";
        string targetRaw = !string.IsNullOrWhiteSpace(overrideEmailRaw)
            ? overrideEmailRaw.Trim()
            : ResolveEffectiveHostNotifyEmail(conn, hUpper, clientIp, existingLoc, out resolvedLocName, out sourceKind);

        if (!string.IsNullOrWhiteSpace(overrideEmailRaw)) {
            string dummySk;
            double dLat, dLon;
            ResolveClientLocationWithKeyConn(conn, hUpper, clientIp, existingLoc, out dummySk, out resolvedLocName, out dLat, out dLon);
        }

        if (string.IsNullOrWhiteSpace(targetRaw)) {
            errorOut = "Keine Kunden-E-Mail für diesen Host oder Standort hinterlegt.";
            return false;
        }

        string invalidAddr;
        var toList = NormalizeEmailAddressList(targetRaw, out invalidAddr);
        if (!string.IsNullOrEmpty(invalidAddr) || toList.Count == 0) {
            errorOut = "Ungültige E-Mail-Adresse: " + (invalidAddr != "" ? invalidAddr : targetRaw);
            return false;
        }

        string pwdHash = ComputeSha256Hex(hUpper + "|" + plainPwd.Trim());
        if (!isManual) {
            try {
                using (var chkHash = new SQLiteCommand("SELECT LastNotifiedPwdHash FROM HostNotifyEmails WHERE UPPER(Host) = @h LIMIT 1", conn)) {
                    chkHash.Parameters.AddWithValue("@h", hUpper);
                    string lastHash = chkHash.ExecuteScalar() as string ?? "";
                    if (string.Equals(lastHash, pwdHash, StringComparison.OrdinalIgnoreCase)) {
                        return false;
                    }
                }
            } catch {}
        }

        var smtpCfg = LoadSmtpRuntimeConfig(conn);
        if (!smtpCfg.Enabled) {
            errorOut = "Der automatische SMTP-Versand ist in den Einstellungen deaktiviert.";
            return false;
        }

        string nowStr = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss");
        string subj, plainBody, htmlBody;
        BuildRustDeskEmailContent(hUpper, resolvedLocName, rustDeskId, plainPwd, nowStr, isManual, out subj, out plainBody, out htmlBody);

        string smtpErr;
        if (!SendSmtpMail(smtpCfg, toList, subj, plainBody, htmlBody, out smtpErr)) {
            errorOut = smtpErr;
            if (!isManual) {
                AppendNotificationHistoryLine(conn, hUpper, "⚠️ RustDesk-Passwort-Mail an " + string.Join(", ", toList.ToArray()) + " fehlgeschlagen: " + smtpErr, "");
            }
            return false;
        }

        sentRecipientsSummary = string.Join(", ", toList.ToArray());
        try {
            using (var upHash = new SQLiteCommand(@"
INSERT INTO HostNotifyEmails (Host, NotifyEmail, LastNotifiedPwdHash, LastNotifiedAt, UpdatedAt, UpdatedBy)
VALUES (@h, '', @hash, @now, @now, @by)
ON CONFLICT(Host) DO UPDATE SET LastNotifiedPwdHash = @hash, LastNotifiedAt = @now", conn)) {
                upHash.Parameters.AddWithValue("@h", hUpper);
                upHash.Parameters.AddWithValue("@hash", pwdHash);
                upHash.Parameters.AddWithValue("@now", nowStr);
                upHash.Parameters.AddWithValue("@by", actor ?? "auto-rotation");
                upHash.ExecuteNonQuery();
            }
        } catch {}

        string histMsg = isManual
            ? ("✉️ RustDesk-Zugangsdaten per E-Mail an " + sentRecipientsSummary + " gesendet")
            : ("✉️ Neues RustDesk-Passwort automatisch per E-Mail an " + sentRecipientsSummary + " gesendet");
        AppendNotificationHistoryLine(conn, hUpper, histMsg, actor);
        return true;
    }

    private static Dictionary<string, object> BuildLocationsApiResponse(SQLiteConnection conn, int updatedClientsCount) {
        EnsureLocationCacheLoaded(conn);
        var rules = _cachedLocationRules ?? new List<LocationRuleEntry>();
        var overrides = _cachedHostOverrides ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var hostEmails = _cachedHostNotifyEmails ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var byKey = _cachedLocationByKey ?? new Dictionary<string, LocationRuleEntry>(StringComparer.OrdinalIgnoreCase);
        var blacklist = _cachedBlacklistedHosts ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var countsBySiteKey = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var hostAssignments = new Dictionary<string, Dictionary<string, object>>(StringComparer.OrdinalIgnoreCase);

        using (var cmd = new SQLiteCommand("SELECT Host, Ip FROM Clients", conn)) {
            using (var r = cmd.ExecuteReader()) {
                while (r.Read()) {
                    string h = (r["Host"] as string ?? "").Trim().ToUpperInvariant();
                    if (string.IsNullOrEmpty(h) || h.Contains("$") || h.IndexOf("COMPUTERNAME", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                    if (blacklist.Contains(h)) continue;
                    string ip = (r["Ip"] as string ?? "").Trim();
                    string sk, locName;
                    double lat, lon;
                    ResolveClientLocationWithKeyConn(conn, h, ip, "", out sk, out locName, out lat, out lon);

                    int curCnt;
                    countsBySiteKey.TryGetValue(sk, out curCnt);
                    countsBySiteKey[sk] = curCnt + 1;

                    string directHostEmail = "";
                    hostEmails.TryGetValue(h, out directHostEmail);
                    string locFallbackEmail = "";
                    LocationRuleEntry locEntry;
                    if (!string.IsNullOrEmpty(sk) && byKey.TryGetValue(sk, out locEntry) && locEntry != null) {
                        locFallbackEmail = locEntry.NotifyEmail ?? "";
                    }
                    string effEmail = !string.IsNullOrWhiteSpace(directHostEmail) ? directHostEmail : (locFallbackEmail ?? "");
                    string effSource = !string.IsNullOrWhiteSpace(directHostEmail) ? "host" : (!string.IsNullOrWhiteSpace(locFallbackEmail) ? "location" : "");

                    hostAssignments[h] = new Dictionary<string, object> {
                        { "siteKey", sk },
                        { "location", locName },
                        { "lat", lat },
                        { "lon", lon },
                        { "ip", ip },
                        { "isPinned", overrides.ContainsKey(h) },
                        { "hostEmail", directHostEmail ?? "" },
                        { "effectiveEmail", effEmail ?? "" },
                        { "emailSource", effSource }
                    };
                }
            }
        }

        var holds = UpdateHolds.Load(conn);
        var locList = new List<Dictionary<string, object>>();
        for (int i = 0; i < rules.Count; i++) {
            var rule = rules[i];
            int hCnt = 0;
            countsBySiteKey.TryGetValue(rule.SiteKey, out hCnt);
            locList.Add(new Dictionary<string, object> {
                { "siteKey", rule.SiteKey },
                { "name", rule.Name },
                { "lat", rule.Lat },
                { "lon", rule.Lon },
                { "prefixes", rule.PrefixesRaw },
                { "wanIps", rule.WanIpsRaw },
                { "hostContains", rule.HostContainsRaw },
                { "notifyEmail", rule.NotifyEmail ?? "" },
                { "cveScanIntervalDays", rule.CveScanIntervalDays },
                { "updateHold", holds.DescribeSite(rule.SiteKey) },
                { "hostCount", hCnt }
            });
        }

        var blSorted = new List<string>(blacklist);
        blSorted.Sort(StringComparer.OrdinalIgnoreCase);

        var smtpCfg = LoadSmtpRuntimeConfig(conn);
        var smtpSummary = new Dictionary<string, object> {
            { "enabled", smtpCfg.Enabled },
            { "host", smtpCfg.Host },
            { "port", smtpCfg.Port },
            { "useTls", smtpCfg.UseTls },
            { "fromEmail", smtpCfg.FromEmail },
            { "fromName", smtpCfg.FromName },
            { "username", smtpCfg.Username },
            { "hasPassword", !string.IsNullOrEmpty(smtpCfg.Password) }
        };

        var cveCfg = LoadCveRuntimeConfig(conn);
        var cveSummary = new Dictionary<string, object> {
            { "enabled", cveCfg.Enabled },
            { "serverUrl", cveCfg.ServerUrl },
            { "hasApiToken", !string.IsNullOrEmpty(cveCfg.ApiToken) },
            { "hasNvdApiKey", !string.IsNullOrEmpty(cveCfg.NvdApiKey) }
        };

        var polPayload = new List<Dictionary<string, object>>();
        var cachedPols = _cachedLocationPoliciesAll ?? new List<LocationPackagePolicyEntry>();
        for (int i = 0; i < cachedPols.Count; i++) {
            var p = cachedPols[i];
            polPayload.Add(new Dictionary<string, object> {
                { "siteKey", p.SiteKey },
                { "packageId", p.PackageId },
                { "targetScope", p.TargetScope },
                { "keepUpdated", p.KeepUpdated },
                { "enabled", p.Enabled },
                { "note", p.Note ?? "" },
                { "extraHosts", p.ExtraHosts ?? "" },
                { "updatedAt", p.UpdatedAt ?? "" },
                { "updatedBy", p.UpdatedBy ?? "" }
            });
        }

        return new Dictionary<string, object> {
            { "status", "ok" },
            { "updatedClients", updatedClientsCount },
            { "locations", locList },
            { "locationPolicies", polPayload },
            { "repoDeltaVersions", GetCachedRepoDeltaVersionMap() },
            { "overrides", overrides },
            { "hostNotifyEmails", hostEmails },
            { "smtpConfig", smtpSummary },
            { "cveConfig", cveSummary },
            { "blacklist", blSorted },
            { "hostAssignments", hostAssignments }
        };
    }

    public class CveRuntimeConfig {
        public bool Enabled { get; set; }
        public string ServerUrl { get; set; }
        public string ApiToken { get; set; }
        public string NvdApiKey { get; set; }
    }

    private static void EnsureCveSchema(SQLiteConnection conn) {
        if (_cveSchemaInitialized) return;
        lock (_cveSchemaLock) {
            if (_cveSchemaInitialized) return;
            if (!SqliteTableExists(conn, "ClientCveStatus") || !SqliteTableExists(conn, "RepoPackageQueue")) {
                using (var cmd = new SQLiteCommand(@"
CREATE TABLE IF NOT EXISTS ClientCveStatus (
    Host TEXT PRIMARY KEY COLLATE NOCASE,
    Platform TEXT DEFAULT '',
    OsSummary TEXT DEFAULT '',
    ComponentsCount INTEGER DEFAULT 0,
    TotalCount INTEGER DEFAULT 0,
    CriticalCount INTEGER DEFAULT 0,
    HighCount INTEGER DEFAULT 0,
    MediumCount INTEGER DEFAULT 0,
    LowCount INTEGER DEFAULT 0,
    KevCount INTEGER DEFAULT 0,
    MaxRiskScore REAL DEFAULT 0,
    MaxCvss REAL DEFAULT 0,
    FindingsJson TEXT DEFAULT '[]',
    ScanStatus TEXT DEFAULT 'ok',
    LastError TEXT DEFAULT '',
    ScannedAt TEXT DEFAULT '',
    ScannedAtUtc TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS RepoPackageQueue (
    PackageId TEXT PRIMARY KEY COLLATE NOCASE,
    Source TEXT DEFAULT 'cve-ui',
    RequestedBy TEXT DEFAULT '',
    RequestedAt TEXT DEFAULT '',
    Status TEXT DEFAULT 'pending',
    AutoDeployHosts TEXT DEFAULT '',
    AutoDeployAction TEXT DEFAULT 'install',
    LastError TEXT DEFAULT ''
);
", conn)) {
                    cmd.ExecuteNonQuery();
                }
            }
            if (!SqliteColumnExists(conn, "RepoPackageQueue", "AutoDeployHosts")) {
                try { using (var c1 = new SQLiteCommand("ALTER TABLE RepoPackageQueue ADD COLUMN AutoDeployHosts TEXT DEFAULT ''", conn)) { c1.ExecuteNonQuery(); } } catch {}
            }
            if (!SqliteColumnExists(conn, "RepoPackageQueue", "AutoDeployAction")) {
                try { using (var c2 = new SQLiteCommand("ALTER TABLE RepoPackageQueue ADD COLUMN AutoDeployAction TEXT DEFAULT 'install'", conn)) { c2.ExecuteNonQuery(); } } catch {}
            }
            if (!SqliteColumnExists(conn, "RepoPackageQueue", "LastError")) {
                try { using (var c3 = new SQLiteCommand("ALTER TABLE RepoPackageQueue ADD COLUMN LastError TEXT DEFAULT ''", conn)) { c3.ExecuteNonQuery(); } } catch {}
            }
            _cveSchemaInitialized = true;
        }
    }

    private static List<string> ReadPendingRepoPackageQueue(SQLiteConnection conn) {
        var list = new List<string>();
        try {
            EnsureCveSchema(conn);
            using (var cmd = new SQLiteCommand("SELECT PackageId FROM RepoPackageQueue WHERE Status IN ('pending', 'downloading') ORDER BY PackageId ASC", conn))
            using (var r = cmd.ExecuteReader()) {
                while (r.Read()) {
                    string p = (r["PackageId"] as string ?? "").Trim().ToLowerInvariant();
                    if (!string.IsNullOrEmpty(p)) list.Add(p);
                }
            }
        } catch {}
        return list;
    }

    private static CveRuntimeConfig LoadCveRuntimeConfig(SQLiteConnection conn) {
        EnsureLocationsSchemaAndSeed(conn);
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try {
            using (var cmd = new SQLiteCommand("SELECT SettingKey, SettingValue FROM RmmSettings WHERE SettingKey LIKE 'cve_%'", conn)) {
                using (var r = cmd.ExecuteReader()) {
                    while (r.Read()) {
                        string k = r["SettingKey"] as string ?? "";
                        string v = r["SettingValue"] as string ?? "";
                        if (!string.IsNullOrEmpty(k)) map[k] = v;
                    }
                }
            }
        } catch {}

        string enStr;
        bool enabled = map.TryGetValue("cve_enabled", out enStr) && (string.Equals(enStr, "1", StringComparison.OrdinalIgnoreCase) || string.Equals(enStr, "true", StringComparison.OrdinalIgnoreCase));

        string serverUrl = "";
        map.TryGetValue("cve_server_url", out serverUrl);

        string tokEnc = "";
        string tokPlain = "";
        if (map.TryGetValue("cve_api_token_enc", out tokEnc) && !string.IsNullOrWhiteSpace(tokEnc)) {
            tokPlain = DecryptField(tokEnc);
        }

        string nvdEnc = "";
        string nvdPlain = "";
        if (map.TryGetValue("cve_nvd_key_enc", out nvdEnc) && !string.IsNullOrWhiteSpace(nvdEnc)) {
            nvdPlain = DecryptField(nvdEnc);
        }

        return new CveRuntimeConfig {
            Enabled = enabled,
            ServerUrl = (serverUrl ?? "").Trim().TrimEnd('/'),
            ApiToken = tokPlain ?? "",
            NvdApiKey = nvdPlain ?? ""
        };
    }

    private static bool ValidateCveServerUrl(string rawUrl, out string normalizedBaseUrl, out string errorMessage) {
        normalizedBaseUrl = "";
        errorMessage = "";
        if (string.IsNullOrWhiteSpace(rawUrl)) {
            errorMessage = "CVE-Server-URL darf nicht leer sein (z.B. http://cve-scanner:8443).";
            return false;
        }
        Uri parsed;
        if (!Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out parsed) ||
            (!string.Equals(parsed.Scheme, "http", StringComparison.OrdinalIgnoreCase) && !string.Equals(parsed.Scheme, "https", StringComparison.OrdinalIgnoreCase))) {
            errorMessage = "Ungültige CVE-Server-URL. Bitte vollständige URL mit http:// oder https:// angeben.";
            return false;
        }
        if (!string.IsNullOrEmpty(parsed.UserInfo) || !string.IsNullOrEmpty(parsed.Query) || !string.IsNullOrEmpty(parsed.Fragment)) {
            errorMessage = "CVE-Server-URL darf keine Benutzerdaten oder Query-Parameter enthalten.";
            return false;
        }
        string hostLower = (parsed.Host ?? "").Trim().ToLowerInvariant();
        if (hostLower.StartsWith("169.254.") || hostLower == "0.0.0.0") {
            errorMessage = "Diese Zieladresse ist als CVE-Server-URL nicht zulässig.";
            return false;
        }
        if ((hostLower == "localhost" || hostLower == "127.0.0.1" || hostLower == "::1" || hostLower == "[::1]") && (parsed.Port == 80 || parsed.Port == 443)) {
            errorMessage = "Loopback auf Port 80/443 zeigt auf den RMM-Server selbst – bitte die IP/Port des CVE-Containers angeben (z.B. http://cve-scanner:8443).";
            return false;
        }
        normalizedBaseUrl = parsed.GetLeftPart(UriPartial.Authority) + parsed.AbsolutePath.TrimEnd('/');
        return true;
    }

    private static int SafeDbInt(object val) {
        if (val == null || val == DBNull.Value) return 0;
        try { return Convert.ToInt32(val, CultureInfo.InvariantCulture); } catch { return 0; }
    }

    private static double SafeDbDouble(object val) {
        if (val == null || val == DBNull.Value) return 0.0;
        try { return Convert.ToDouble(val, CultureInfo.InvariantCulture); } catch { return 0.0; }
    }

    private static Dictionary<string, Dictionary<string, object>> ReadAllClientCveSummaries(SQLiteConnection conn) {
        var map = new Dictionary<string, Dictionary<string, object>>(StringComparer.OrdinalIgnoreCase);
        try {
            EnsureCveSchema(conn);
            using (var cmd = new SQLiteCommand("SELECT Host, Platform, OsSummary, ComponentsCount, TotalCount, CriticalCount, HighCount, MediumCount, LowCount, KevCount, MaxRiskScore, MaxCvss, ScanStatus, LastError, ScannedAt, ScannedAtUtc FROM ClientCveStatus", conn)) {
                using (var r = cmd.ExecuteReader()) {
                    while (r.Read()) {
                        string h = (r["Host"] as string ?? "").Trim().ToUpperInvariant();
                        if (string.IsNullOrEmpty(h)) continue;
                        map[h] = new Dictionary<string, object> {
                            { "platform", r["Platform"] as string ?? "" },
                            { "osSummary", r["OsSummary"] as string ?? "" },
                            { "componentsCount", SafeDbInt(r["ComponentsCount"]) },
                            { "total", SafeDbInt(r["TotalCount"]) },
                            { "critical", SafeDbInt(r["CriticalCount"]) },
                            { "high", SafeDbInt(r["HighCount"]) },
                            { "medium", SafeDbInt(r["MediumCount"]) },
                            { "low", SafeDbInt(r["LowCount"]) },
                            { "kevCount", SafeDbInt(r["KevCount"]) },
                            { "maxRiskScore", SafeDbDouble(r["MaxRiskScore"]) },
                            { "maxCvss", SafeDbDouble(r["MaxCvss"]) },
                            { "scanStatus", r["ScanStatus"] as string ?? "ok" },
                            { "lastError", r["LastError"] as string ?? "" },
                            { "scannedAt", r["ScannedAt"] as string ?? "" },
                            { "scannedAtUtc", r["ScannedAtUtc"] as string ?? "" }
                        };
                    }
                }
            }
        } catch {}
        return map;
    }

    private static bool ForwardSbomToCveServerAndPersist(
        string connStr,
        string hostName,
        string clientIp,
        string sbomRaw,
        JavaScriptSerializer js,
        out Dictionary<string, object> summaryOut,
        out string errorOut
    ) {
        summaryOut = null;
        errorOut = "";
        string nowLocal = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.InvariantCulture);
        string nowUtcIso = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);

        CveRuntimeConfig cveCfg;
        string resolvedSk = "";
        string resolvedLoc = "";
        using (var prepConn = new SQLiteConnection(connStr)) {
            prepConn.Open();
            EnsureCveSchema(prepConn);
            cveCfg = LoadCveRuntimeConfig(prepConn);
            if (!cveCfg.Enabled || string.IsNullOrWhiteSpace(cveCfg.ServerUrl) || string.IsNullOrWhiteSpace(cveCfg.ApiToken)) {
                errorOut = "CVE-Scanner ist in den RMM-Einstellungen noch nicht aktiviert oder konfiguriert (Server-URL / X-RMM-Token fehlt).";
                try {
                    using (var errCmd = new SQLiteCommand(@"
INSERT INTO ClientCveStatus (Host, ScanStatus, LastError, ScannedAt, ScannedAtUtc)
VALUES (@h, 'error', @err, @ts, '')
ON CONFLICT(Host) DO UPDATE SET ScanStatus = 'error', LastError = @err, ScannedAt = @ts", prepConn)) {
                        errCmd.Parameters.AddWithValue("@h", hostName);
                        errCmd.Parameters.AddWithValue("@err", errorOut);
                        errCmd.Parameters.AddWithValue("@ts", nowLocal);
                        errCmd.ExecuteNonQuery();
                    }
                } catch {}
                return false;
            }
            double lat, lon;
            ResolveClientLocationWithKeyConn(prepConn, hostName, clientIp, "", out resolvedSk, out resolvedLoc, out lat, out lon);
        }

        Dictionary<string, object> sbomDict = null;
        try {
            sbomDict = js.Deserialize<Dictionary<string, object>>(sbomRaw);
        } catch {
            sbomDict = null;
        }
        if (sbomDict == null) {
            errorOut = "Ungültiges SBOM-JSON vom Client erhalten.";
            return false;
        }

        sbomDict["host"] = hostName;
        sbomDict["ip"] = clientIp;
        sbomDict["siteKey"] = resolvedSk;
        sbomDict["siteName"] = resolvedLoc;
        if (!string.IsNullOrWhiteSpace(cveCfg.NvdApiKey)) {
            sbomDict["nvdApiKey"] = cveCfg.NvdApiKey;
        }

        try {
            if (System.Web.HttpContext.Current != null && System.Web.HttpContext.Current.Server != null) {
                System.Web.HttpContext.Current.Server.ScriptTimeout = Math.Max(System.Web.HttpContext.Current.Server.ScriptTimeout, 260);
            }
        } catch {}

        bool gateAcquired = false;
        try {
            gateAcquired = _cveIngestGate.WaitOne(180000);
            if (!gateAcquired) {
                errorOut = "CVE-Ingest-Warteschlange ausgelastet (Timeout nach 180s) – nächster Zyklus wiederholt automatisch.";
                return false;
            }
            try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; } catch {}
            var req = (HttpWebRequest)WebRequest.Create(cveCfg.ServerUrl + "/api/v1/rmm/ingest");
            req.Method = "POST";
            req.ContentType = "application/json; charset=utf-8";
            req.Accept = "application/json";
            req.Headers.Add("X-RMM-Token", cveCfg.ApiToken);
            req.Timeout = 195000;
            req.ReadWriteTimeout = 195000;

            byte[] postBytes = Encoding.UTF8.GetBytes(js.Serialize(sbomDict));
            req.ContentLength = postBytes.Length;
            using (var rs = req.GetRequestStream()) {
                rs.Write(postBytes, 0, postBytes.Length);
            }

            string rawResp = "";
            using (var resp = (HttpWebResponse)req.GetResponse())
            using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) {
                rawResp = sr.ReadToEnd();
            }
            if (gateAcquired) { _cveIngestGate.Release(); gateAcquired = false; }

            var parsedResp = js.Deserialize<Dictionary<string, object>>(rawResp);
            var sumDict = (parsedResp != null && parsedResp.ContainsKey("summary")) ? (parsedResp["summary"] as Dictionary<string, object>) : null;
            if (sumDict == null) {
                errorOut = "CVE-Server lieferte keine gültige Zusammenfassung zurück.";
                return false;
            }

            object findingsObj = (parsedResp != null && parsedResp.ContainsKey("findings")) ? parsedResp["findings"] : new object[0];
            var findingsArr = findingsObj as System.Collections.IEnumerable;
            if (findingsArr != null) {
                foreach (object fItem in findingsArr) {
                    var fDict = fItem as Dictionary<string, object>;
                    if (fDict == null) continue;
                    string rt = GetDictString(fDict, "remediationType").ToLowerInvariant();
                    string rg = GetDictString(fDict, "remediationTarget");
                    if (rt == "winupdate" || rt == "apt_dist_upgrade") {
                        fDict["remediationType"] = rt;
                        fDict["remediationTarget"] = "winupdate_install";
                    } else if ((rt == "choco_upgrade" || rt == "choco_install" || rt == "apt_upgrade" || rt == "apt_obsolete_protected") && !string.IsNullOrEmpty(rg) && _safeRemTargetRx.IsMatch(rg)) {
                        fDict["remediationType"] = rt;
                        fDict["remediationTarget"] = rg;
                    } else if (rt == "apt_purge_obsolete" && _obsoletePurgeTargetRx.IsMatch(rg) && rg.Length <= 109) {
                        // Mehrere Altlasten-Pakete, durch genau ein Leerzeichen getrennt; Auftrag "apt_obsolete_purge <pakete>" bleibt <= 128 Zeichen
                        fDict["remediationType"] = rt;
                        fDict["remediationTarget"] = rg;
                    } else {
                        fDict["remediationType"] = "manual";
                        fDict["remediationTarget"] = "";
                    }
                }
            }
            string findingsJson = js.Serialize(findingsObj ?? new object[0]);
            string plat = GetDictString(parsedResp, "platform");
            string osSum = GetDictString(sumDict, "osSummary");
            int compCnt = 0, totCnt = 0, critCnt = 0, highCnt = 0, medCnt = 0, lowCnt = 0, kevCnt = 0;
            double maxRisk = 0.0, maxCvss = 0.0;
            try { compCnt = Convert.ToInt32(sumDict["componentsCount"]); } catch {}
            try { totCnt = Convert.ToInt32(sumDict["total"]); } catch {}
            try { critCnt = Convert.ToInt32(sumDict["critical"]); } catch {}
            try { highCnt = Convert.ToInt32(sumDict["high"]); } catch {}
            try { medCnt = Convert.ToInt32(sumDict["medium"]); } catch {}
            try { lowCnt = Convert.ToInt32(sumDict["low"]); } catch {}
            try { kevCnt = Convert.ToInt32(sumDict["kevCount"]); } catch {}
            try { maxRisk = Convert.ToDouble(sumDict["maxRiskScore"], CultureInfo.InvariantCulture); } catch {}
            try { maxCvss = Convert.ToDouble(sumDict["maxCvss"], CultureInfo.InvariantCulture); } catch {}

            using (var saveConn = new SQLiteConnection(connStr)) {
                saveConn.Open();
                EnsureCveSchema(saveConn);
                using (var upCmd = new SQLiteCommand(@"
INSERT INTO ClientCveStatus (Host, Platform, OsSummary, ComponentsCount, TotalCount, CriticalCount, HighCount, MediumCount, LowCount, KevCount, MaxRiskScore, MaxCvss, FindingsJson, ScanStatus, LastError, ScannedAt, ScannedAtUtc)
VALUES (@h, @plat, @os, @comp, @tot, @crit, @high, @med, @low, @kev, @risk, @cvss, @fjson, 'ok', '', @ts, @utc)
ON CONFLICT(Host) DO UPDATE SET
    Platform = @plat, OsSummary = @os, ComponentsCount = @comp,
    TotalCount = @tot, CriticalCount = @crit, HighCount = @high, MediumCount = @med, LowCount = @low,
    KevCount = @kev, MaxRiskScore = @risk, MaxCvss = @cvss,
    FindingsJson = @fjson, ScanStatus = 'ok', LastError = '', ScannedAt = @ts, ScannedAtUtc = @utc", saveConn)) {
                    upCmd.Parameters.AddWithValue("@h", hostName);
                    upCmd.Parameters.AddWithValue("@plat", plat);
                    upCmd.Parameters.AddWithValue("@os", osSum);
                    upCmd.Parameters.AddWithValue("@comp", compCnt);
                    upCmd.Parameters.AddWithValue("@tot", totCnt);
                    upCmd.Parameters.AddWithValue("@crit", critCnt);
                    upCmd.Parameters.AddWithValue("@high", highCnt);
                    upCmd.Parameters.AddWithValue("@med", medCnt);
                    upCmd.Parameters.AddWithValue("@low", lowCnt);
                    upCmd.Parameters.AddWithValue("@kev", kevCnt);
                    upCmd.Parameters.AddWithValue("@risk", maxRisk);
                    upCmd.Parameters.AddWithValue("@cvss", maxCvss);
                    upCmd.Parameters.AddWithValue("@fjson", findingsJson);
                    upCmd.Parameters.AddWithValue("@ts", nowLocal);
                    upCmd.Parameters.AddWithValue("@utc", nowUtcIso);
                    upCmd.ExecuteNonQuery();
                }

                string histSummary = kevCnt > 0
                    ? string.Format("\uD83D\uDEA8 CVE-Scan: {0} KEV (aktiv ausgenutzt!), {1} Kritisch, {2} Hoch ({3} Komponenten geprüft)", kevCnt, critCnt, highCnt, compCnt)
                    : ((critCnt > 0 || highCnt > 0)
                        ? string.Format("\uD83D\uDEE1\uFE0F CVE-Scan: {0} Kritisch, {1} Hoch, {2} Mittel ({3} Komponenten geprüft)", critCnt, highCnt, medCnt, compCnt)
                        : string.Format("\uD83D\uDEE1\uFE0F CVE-Scan sauber: 0 Kritisch/Hoch ({0} Info/Mittel, {1} Komponenten geprüft)", totCnt, compCnt));
                AppendNotificationHistoryLine(saveConn, hostName, histSummary, "cve-scanner");
            }

            lock (_cveScheduleLock) {
                _cveLastCheckCacheUtc[hostName] = DateTime.UtcNow;
            }

            summaryOut = sumDict;
            return true;
        } catch (WebException wex) {
            string bodyErr = wex.Message;
            try {
                if (wex.Response != null) {
                    using (var esr = new StreamReader(wex.Response.GetResponseStream(), Encoding.UTF8)) {
                        string txt = esr.ReadToEnd();
                        if (!string.IsNullOrWhiteSpace(txt)) bodyErr = txt.Length > 240 ? txt.Substring(0, 240) : txt;
                    }
                }
            } catch {}
            errorOut = "CVE-Server Fehler: " + bodyErr;
        } catch (Exception ex) {
            errorOut = "CVE-Auswertung fehlgeschlagen: " + ex.Message;
        } finally {
            if (gateAcquired) {
                try { _cveIngestGate.Release(); } catch {}
            }
        }

        try {
            using (var errConn = new SQLiteConnection(connStr)) {
                errConn.Open();
                EnsureCveSchema(errConn);
                using (var errUpd = new SQLiteCommand(@"
INSERT INTO ClientCveStatus (Host, ScanStatus, LastError, ScannedAt, ScannedAtUtc)
VALUES (@h, 'error', @err, @ts, '')
ON CONFLICT(Host) DO UPDATE SET ScanStatus = 'error', LastError = @err, ScannedAt = @ts", errConn)) {
                    errUpd.Parameters.AddWithValue("@h", hostName);
                    errUpd.Parameters.AddWithValue("@err", errorOut);
                    errUpd.Parameters.AddWithValue("@ts", nowLocal);
                    errUpd.ExecuteNonQuery();
                }
            }
        } catch {}
        return false;
    }

    private static void MaybeEnqueueScheduledCveScan(SQLiteConnection conn, string hostName, string clientIp) {
        if (conn == null || string.IsNullOrWhiteSpace(hostName)) return;
        DateTime nowUtc = DateTime.UtcNow;
        lock (_cveScheduleLock) {
            DateTime lastChk;
            if (_cveLastCheckCacheUtc.TryGetValue(hostName, out lastChk) && (nowUtc - lastChk).TotalMinutes < 10.0) {
                return;
            }
            _cveLastCheckCacheUtc[hostName] = nowUtc;
        }

        try {
            string sk, locName;
            double lat, lon;
            ResolveClientLocationWithKeyConn(conn, hostName, clientIp, "", out sk, out locName, out lat, out lon);
            var byKey = _cachedLocationByKey;
            LocationRuleEntry rule = null;
            if (byKey == null || string.IsNullOrEmpty(sk) || !byKey.TryGetValue(sk, out rule) || rule == null || rule.CveScanIntervalDays <= 0) {
                return;
            }

            var cveCfg = LoadCveRuntimeConfig(conn);
            if (!cveCfg.Enabled || string.IsNullOrWhiteSpace(cveCfg.ServerUrl) || string.IsNullOrWhiteSpace(cveCfg.ApiToken)) {
                return;
            }

            EnsureCveSchema(conn);
            string lastUtcStr = "";
            string lastScanStatus = "";
            string lastScannedLocalStr = "";
            using (var selCmd = new SQLiteCommand("SELECT ScannedAtUtc, ScanStatus, ScannedAt FROM ClientCveStatus WHERE UPPER(Host) = @h LIMIT 1", conn)) {
                selCmd.Parameters.AddWithValue("@h", hostName);
                using (var sr = selCmd.ExecuteReader()) {
                    if (sr.Read()) {
                        lastUtcStr = (sr["ScannedAtUtc"] as string ?? "").Trim();
                        lastScanStatus = (sr["ScanStatus"] as string ?? "").Trim().ToLowerInvariant();
                        lastScannedLocalStr = (sr["ScannedAt"] as string ?? "").Trim();
                    }
                }
            }
            if (lastScanStatus == "error") {
                DateTime lastErrLocal;
                if (!string.IsNullOrEmpty(lastScannedLocalStr) &&
                    DateTime.TryParseExact(lastScannedLocalStr, "dd.MM.yyyy HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out lastErrLocal)) {
                    if ((DateTime.Now - lastErrLocal).TotalMinutes < 60.0) {
                        return;
                    }
                }
            } else if (!string.IsNullOrEmpty(lastUtcStr)) {
                DateTime lastScanUtc;
                if (DateTime.TryParse(lastUtcStr, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out lastScanUtc)) {
                    if ((nowUtc - lastScanUtc).TotalDays < rule.CveScanIntervalDays) {
                        return;
                    }
                }
            }

            using (var openCmd = new SQLiteCommand("SELECT Id FROM Jobs WHERE UPPER(Host) = @h AND LOWER(PackageId) IN ('cve_scan', 'cve-scan') AND Status IN ('pending', 'in_progress') LIMIT 1", conn)) {
                openCmd.Parameters.AddWithValue("@h", hostName);
                if (openCmd.ExecuteScalar() != null) return;
            }

            // Thundering-Herd-Schutz: Auto-Standort-Scans zeitlich staffeln (max. 1 neuer Auto-Job alle 20s)
            lock (_cveScheduleLock) {
                if ((nowUtc - _lastAutoScheduledCveUtc).TotalSeconds < 20.0) {
                    _cveLastCheckCacheUtc.Remove(hostName);
                    return;
                }
                _lastAutoScheduledCveUtc = nowUtc;
            }

            string jobId = Guid.NewGuid().ToString("N").Substring(0, 8);
            string nowLocalStr = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.InvariantCulture);
            using (var insJob = new SQLiteCommand("INSERT INTO Jobs (Id, Host, PackageId, Version, Action, Status, CreatedAt, CompletedAt, OutputLog, TriggeredBy) VALUES (@id, @h, 'cve_scan', '', 'cvescan', 'pending', @dt, '', '', 'auto-standort')", conn)) {
                insJob.Parameters.AddWithValue("@id", jobId);
                insJob.Parameters.AddWithValue("@h", hostName);
                insJob.Parameters.AddWithValue("@dt", nowLocalStr);
                insJob.ExecuteNonQuery();
            }
            AppendNotificationHistoryLine(conn, hostName, string.Format("\uD83D\uDEE1\uFE0F Turnusmässiger Standort-CVE-Scan eingereiht (Intervall: alle {0} Tage, Job #{1})", rule.CveScanIntervalDays, jobId), "auto-standort");
        } catch {}
    }

    private static string NormalizePolicyTargetScope(string raw) {
        string s = (raw ?? "").Trim().ToLowerInvariant();
        if (s == "win_clients" || s == "win_servers" || s == "win_all" || s == "linux_all" || s == "all") return s;
        return "win_clients";
    }

    private static bool IsForbiddenPolicyMetaPackage(string pkgLower) {
        if (string.IsNullOrEmpty(pkgLower)) return true;
        return pkgLower == "all" ||
               pkgLower == "chocolatey" ||
               pkgLower == "cve_scan" ||
               pkgLower == "cve-scan" ||
               pkgLower.StartsWith("winupdate_", StringComparison.OrdinalIgnoreCase) ||
               pkgLower.StartsWith("docker_", StringComparison.OrdinalIgnoreCase) ||
               pkgLower.StartsWith("pve_", StringComparison.OrdinalIgnoreCase) ||
               pkgLower.StartsWith("hv_", StringComparison.OrdinalIgnoreCase);
    }

    private static Dictionary<string, string> GetCachedCatalogVersionMap() {
        DateTime nowUtc = DateTime.UtcNow;
        if (_cachedCatalogVersions != null && (nowUtc - _cachedCatalogCheckedUtc).TotalSeconds < 60.0) {
            return _cachedCatalogVersions;
        }
        lock (_catalogVerCacheLock) {
            if (_cachedCatalogVersions != null && (nowUtc - _cachedCatalogCheckedUtc).TotalSeconds < 60.0) {
                return _cachedCatalogVersions;
            }
            _cachedCatalogCheckedUtc = nowUtc;
            try {
                if (HttpContext.Current != null && HttpContext.Current.Server != null) {
                    string catPath = HttpContext.Current.Server.MapPath("~/catalog.json");
                    if (File.Exists(catPath)) {
                        DateTime mtime = File.GetLastWriteTimeUtc(catPath);
                        if (_cachedCatalogBaseVersions == null || mtime != _cachedCatalogMtimeUtc) {
                            string raw = File.ReadAllText(catPath, Encoding.UTF8);
                            var ser = new JavaScriptSerializer { MaxJsonLength = 32 * 1024 * 1024 };
                            var arr = ser.Deserialize<List<Dictionary<string, object>>>(raw);
                            var baseMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                            if (arr != null) {
                                for (int i = 0; i < arr.Count; i++) {
                                    var d = arr[i];
                                    if (d == null) continue;
                                    object idObj, verObj;
                                    if (d.TryGetValue("id", out idObj) && d.TryGetValue("version", out verObj) && idObj != null && verObj != null) {
                                        string pid = idObj.ToString().Trim().ToLowerInvariant();
                                        string pver = verObj.ToString().Trim();
                                        if (!string.IsNullOrEmpty(pid) && !string.IsNullOrEmpty(pver)) {
                                            baseMap[pid] = pver;
                                        }
                                    }
                                }
                            }
                            _cachedCatalogBaseVersions = baseMap;
                            _cachedCatalogMtimeUtc = mtime;
                        }
                    }

                    var merged = _cachedCatalogBaseVersions != null
                        ? new Dictionary<string, string>(_cachedCatalogBaseVersions, StringComparer.OrdinalIgnoreCase)
                        : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    var delta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

                    string pkgDir = HttpContext.Current.Server.MapPath("~/App_Data/Packages");
                    if (Directory.Exists(pkgDir)) {
                        foreach (string nupkgPath in Directory.EnumerateFiles(pkgDir, "*.nupkg", SearchOption.AllDirectories)) {
                            string baseName = Path.GetFileNameWithoutExtension(nupkgPath);
                            if (string.IsNullOrEmpty(baseName)) continue;
                            Match m = _nupkgNameVerRx.Match(baseName);
                            if (!m.Success) continue;
                            string pid = m.Groups["id"].Value.Trim().ToLowerInvariant();
                            string pver = m.Groups["ver"].Value.Trim();
                            if (string.IsNullOrEmpty(pid) || string.IsNullOrEmpty(pver)) continue;
                            if (pid.StartsWith("migrate-", StringComparison.OrdinalIgnoreCase)) continue;

                            string curMerged;
                            if (!merged.TryGetValue(pid, out curMerged) || ComparePolicyChocoVersions(pver, curMerged) > 0) {
                                merged[pid] = pver;
                            }
                            string curBase;
                            if (_cachedCatalogBaseVersions == null || !_cachedCatalogBaseVersions.TryGetValue(pid, out curBase) || ComparePolicyChocoVersions(pver, curBase) > 0) {
                                string curDelta;
                                if (!delta.TryGetValue(pid, out curDelta) || ComparePolicyChocoVersions(pver, curDelta) > 0) {
                                    delta[pid] = pver;
                                }
                            }
                        }
                    }

                    _cachedCatalogVersions = merged;
                    _cachedRepoDeltaVersions = delta;
                    return _cachedCatalogVersions;
                }
            } catch {}
            if (_cachedCatalogVersions == null) {
                _cachedCatalogVersions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            }
            if (_cachedRepoDeltaVersions == null) {
                _cachedRepoDeltaVersions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            }
            return _cachedCatalogVersions;
        }
    }

    private static Dictionary<string, string> GetCachedRepoDeltaVersionMap() {
        GetCachedCatalogVersionMap();
        return _cachedRepoDeltaVersions ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    }

    private static int[] ParsePolicyChocoVer4(string verStr) {
        int[] res = new int[] { 0, 0, 0, 0 };
        if (string.IsNullOrWhiteSpace(verStr)) return res;
        string clean = verStr.Split(new char[] { '-', '+' })[0];
        string digitsDots = Regex.Replace(clean, @"[^\d\.]", "");
        string[] parts = digitsDots.Split(new char[] { '.' }, StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < Math.Min(4, parts.Length); i++) {
            int n;
            if (int.TryParse(parts[i], NumberStyles.Integer, CultureInfo.InvariantCulture, out n)) res[i] = n;
        }
        return res;
    }

    private static int ComparePolicyChocoVersions(string v1, string v2) {
        int[] a = ParsePolicyChocoVer4(v1);
        int[] b = ParsePolicyChocoVer4(v2);
        for (int i = 0; i < 4; i++) {
            if (a[i] > b[i]) return 1;
            if (a[i] < b[i]) return -1;
        }
        return 0;
    }

    private static bool IsSynologySysInfo(string sysInfoRaw) {
        if (string.IsNullOrEmpty(sysInfoRaw)) return false;
        return Regex.IsMatch(sysInfoRaw, @"""(?:linuxKind|distro)""\s*:\s*""synology""", RegexOptions.IgnoreCase) ||
               Regex.IsMatch(sysInfoRaw, @"""os""\s*:\s*""DSM\s", RegexOptions.IgnoreCase);
    }

    private static void ClassifyHostPlatformFromSysInfo(string hostUpper, string sysInfoRaw, out bool isLinux, out bool isWinServer) {
        isLinux = false;
        isWinServer = false;
        string sys = sysInfoRaw ?? "";
        if (!string.IsNullOrEmpty(sys)) {
            if (Regex.IsMatch(sys, @"""osFamily""\s*:\s*""linux""", RegexOptions.IgnoreCase) ||
                Regex.IsMatch(sys, @"""os""\s*:\s*""[^""]*(?:Ubuntu|Debian|Proxmox|\bPVE\b|\bLXC\b|Linux)", RegexOptions.IgnoreCase)) {
                isLinux = true;
                return;
            }
            if (Regex.IsMatch(sys, @"""os""\s*:\s*""[^""]*(?:Server|\bSRV\b)", RegexOptions.IgnoreCase)) {
                isWinServer = true;
            }
        }
        if (!isWinServer && !string.IsNullOrEmpty(hostUpper)) {
            if (hostUpper.IndexOf("SRV", StringComparison.OrdinalIgnoreCase) >= 0 ||
                hostUpper.IndexOf("SERVER", StringComparison.OrdinalIgnoreCase) >= 0) {
                isWinServer = true;
            }
        }
    }

    private static string NormalizePolicyExtraHosts(string raw) {
        if (string.IsNullOrWhiteSpace(raw)) return "";
        string[] parts = raw.Split(new char[] { ',', ';', ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<string>();
        for (int i = 0; i < parts.Length; i++) {
            string tok = parts[i].Trim().ToUpperInvariant();
            if (string.IsNullOrEmpty(tok)) continue;
            if (tok.Trim('*').Length == 0) continue;
            if (!_validExtraHostTokRx.IsMatch(tok)) continue;
            if (seen.Add(tok)) list.Add(tok);
        }
        if (list.Count == 0) return "";
        string joined = string.Join(", ", list.ToArray());
        return joined.Length > 500 ? joined.Substring(0, 500) : joined;
    }

    private static bool MatchesWildcardUpper(string textUpper, string patternUpper) {
        if (string.IsNullOrEmpty(textUpper) || string.IsNullOrEmpty(patternUpper)) return false;
        if (patternUpper.IndexOf('*') < 0) {
            return string.Equals(textUpper, patternUpper, StringComparison.OrdinalIgnoreCase);
        }
        int t = 0, p = 0, starIdx = -1, matchIdx = 0;
        while (t < textUpper.Length) {
            if (p < patternUpper.Length && char.ToUpperInvariant(patternUpper[p]) == char.ToUpperInvariant(textUpper[t])) {
                p++;
                t++;
            } else if (p < patternUpper.Length && patternUpper[p] == '*') {
                starIdx = p;
                matchIdx = t;
                p++;
            } else if (starIdx != -1) {
                p = starIdx + 1;
                matchIdx++;
                t = matchIdx;
            } else {
                return false;
            }
        }
        while (p < patternUpper.Length && patternUpper[p] == '*') p++;
        return p == patternUpper.Length;
    }

    private static bool MatchesPolicyExtraHost(string extraHostsRaw, string targetScope, string hostUpper, bool isLinux) {
        if (string.IsNullOrWhiteSpace(extraHostsRaw) || string.IsNullOrWhiteSpace(hostUpper)) return false;
        string sc = NormalizePolicyTargetScope(targetScope);
        if (sc == "linux_all" && !isLinux) return false;
        if (sc != "all" && sc != "linux_all" && isLinux) return false;
        string[] parts = extraHostsRaw.Split(new char[] { ',', ';', ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < parts.Length; i++) {
            string tok = parts[i].Trim().ToUpperInvariant();
            if (tok.Length == 0 || tok.Trim('*').Length == 0) continue;
            if (MatchesWildcardUpper(hostUpper, tok)) return true;
        }
        return false;
    }

    private static bool MatchesPolicyTargetScope(string targetScope, bool isLinux, bool isWinServer) {
        string sc = NormalizePolicyTargetScope(targetScope);
        if (sc == "all") return true;
        if (sc == "linux_all") return isLinux;
        if (sc == "win_all") return !isLinux;
        if (sc == "win_servers") return !isLinux && isWinServer;
        return !isLinux && !isWinServer;
    }

    private static void EnsureJobsTableForPolicies(SQLiteConnection conn) {
        if (_rmmQueueJobsSchemaReady) return;
        try {
            using (var jSchema = new SQLiteCommand("PRAGMA journal_mode=DELETE; CREATE TABLE IF NOT EXISTS Jobs (Id TEXT PRIMARY KEY, Host TEXT, PackageId TEXT, Version TEXT, Action TEXT, Status TEXT, CreatedAt TEXT, StartedAt TEXT DEFAULT '', CompletedAt TEXT, OutputLog TEXT, TriggeredBy TEXT DEFAULT '', TimedOutByServer INTEGER DEFAULT 0); CREATE INDEX IF NOT EXISTS idx_jobs_host_status ON Jobs(Host, Status);", conn)) {
                jSchema.ExecuteNonQuery();
            }
            try { using (var jCol = new SQLiteCommand("ALTER TABLE Jobs ADD COLUMN TriggeredBy TEXT DEFAULT ''", conn)) { jCol.ExecuteNonQuery(); } } catch {}
            try { using (var jCol2 = new SQLiteCommand("ALTER TABLE Jobs ADD COLUMN StartedAt TEXT DEFAULT ''", conn)) { jCol2.ExecuteNonQuery(); } } catch {}
            try { using (var jCol3 = new SQLiteCommand("ALTER TABLE Jobs ADD COLUMN TimedOutByServer INTEGER DEFAULT 0", conn)) { jCol3.ExecuteNonQuery(); } } catch {}
            _rmmQueueJobsSchemaReady = true;
        } catch {}
    }

    private static bool IsClientTimestampOnline(string tsRaw, double maxMinutes) {
        if (string.IsNullOrWhiteSpace(tsRaw)) return false;
        string[] fmts = new string[] { "dd.MM.yyyy HH:mm:ss", "yyyy-MM-dd HH:mm:ss", "dd.MM.yyyy HH:mm" };
        DateTime dt;
        if (!DateTime.TryParseExact(tsRaw.Trim(), fmts, CultureInfo.InvariantCulture, DateTimeStyles.None, out dt)) {
            if (!DateTime.TryParse(tsRaw.Trim(), out dt)) return false;
        }
        double mins = (DateTime.Now - dt).TotalMinutes;
        return mins >= -10.0 && mins <= maxMinutes;
    }

    private static int EnforcePoliciesForSingleHost(
        SQLiteConnection conn,
        string hostUpper,
        string clientIp,
        string sysInfoRaw,
        Dictionary<string, string> providedInstalledMap,
        string triggerActor,
        bool bypassCooldown,
        string onlyPkgFilter) {

        if (conn == null || string.IsNullOrWhiteSpace(hostUpper)) return 0;
        if (IsSynologySysInfo(sysInfoRaw)) return 0; // Synology DSM nutzt .spk Pakete statt Choco/APT
        EnsureLocationCacheLoaded(conn);
        if (IsHostBlacklisted(hostUpper, conn)) return 0;

        string sk, locName;
        double lat, lon;
        ResolveClientLocationWithKeyConn(conn, hostUpper, clientIp, "", out sk, out locName, out lat, out lon);
        if (string.IsNullOrEmpty(sk)) return 0;
        if (UpdateHolds.Load(conn).Find(hostUpper, sk) != null) return 0;

        var bySite = _cachedLocationPoliciesBySite;
        List<LocationPackagePolicyEntry> sitePolicies;
        if (bySite == null || !bySite.TryGetValue(sk, out sitePolicies) || sitePolicies == null || sitePolicies.Count == 0) {
            return 0;
        }

        bool isLin, isWinSrv;
        ClassifyHostPlatformFromSysInfo(hostUpper, sysInfoRaw, out isLin, out isWinSrv);

        var eligiblePolicies = new List<LocationPackagePolicyEntry>();
        for (int i = 0; i < sitePolicies.Count; i++) {
            var pol = sitePolicies[i];
            if (!pol.Enabled) continue;
            if (!string.IsNullOrEmpty(onlyPkgFilter) && !string.Equals(pol.PackageId, onlyPkgFilter, StringComparison.OrdinalIgnoreCase)) continue;
            if (!MatchesPolicyTargetScope(pol.TargetScope, isLin, isWinSrv) && !MatchesPolicyExtraHost(pol.ExtraHosts, pol.TargetScope, hostUpper, isLin)) continue;
            eligiblePolicies.Add(pol);
        }
        if (eligiblePolicies.Count == 0) return 0;

        Dictionary<string, string> installedMap = providedInstalledMap;
        if (installedMap == null) {
            installedMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            try {
                using (var pkgCmd = new SQLiteCommand("SELECT PackageId, Version FROM ClientPackages WHERE UPPER(Host) = @h", conn)) {
                    pkgCmd.Parameters.AddWithValue("@h", hostUpper);
                    using (var rP = pkgCmd.ExecuteReader()) {
                        while (rP.Read()) {
                            string pid = (rP["PackageId"] as string ?? "").Trim().ToLowerInvariant();
                            string pver = (rP["Version"] as string ?? "").Trim();
                            if (!string.IsNullOrEmpty(pid)) installedMap[pid] = pver;
                        }
                    }
                }
            } catch {}
        }

        if (!bypassCooldown && installedMap.Count == 0) {
            return 0;
        }

        var repoMap = GetCachedCatalogVersionMap();
        EnsureJobsTableForPolicies(conn);

        int queuedCount = 0;
        DateTime nowUtc = DateTime.UtcNow;
        DateTime nowLocal = DateTime.Now;
        string nowLocalStr = nowLocal.ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.InvariantCulture);
        string[] jobParseFmts = new string[] { "dd.MM.yyyy HH:mm:ss", "yyyy-MM-dd HH:mm:ss", "dd.MM.yyyy HH:mm" };

        for (int i = 0; i < eligiblePolicies.Count; i++) {
            var pol = eligiblePolicies[i];
            string pkgId = pol.PackageId.Trim().ToLowerInvariant();
            if (IsForbiddenPolicyMetaPackage(pkgId) || !_validPolicyPkgRx.IsMatch(pkgId)) continue;

            string repoVer = "";
            if (!isLin && repoMap != null) {
                repoMap.TryGetValue(pkgId, out repoVer);
                repoVer = repoVer ?? "";
            }

            string localVer;
            bool isInstalled = installedMap.TryGetValue(pkgId, out localVer);
            string neededAction = "";
            string neededVer = "";

            if (!isInstalled) {
                neededAction = "install";
                neededVer = repoVer;
            } else if (pol.KeepUpdated && !string.IsNullOrEmpty(repoVer)) {
                string cleanLocal = (localVer ?? "").Trim();
                if (!string.IsNullOrEmpty(cleanLocal) &&
                    !string.Equals(cleanLocal, "installiert", StringComparison.OrdinalIgnoreCase) &&
                    ComparePolicyChocoVersions(repoVer, cleanLocal) > 0) {
                    neededAction = "upgrade";
                    neededVer = repoVer;
                }
            }

            if (string.IsNullOrEmpty(neededAction)) continue;

            string cooldownKey = hostUpper + "|" + pkgId;
            if (!bypassCooldown) {
                lock (_policyScheduleLock) {
                    DateTime lastTry;
                    if (_policyAutoAttemptUtc.TryGetValue(cooldownKey, out lastTry) && (nowUtc - lastTry).TotalMinutes < 180.0) {
                        continue;
                    }
                }
            }

            bool skipDueToExistingJob = false;
            try {
                using (var chkJ = new SQLiteCommand("SELECT Status, CompletedAt, CreatedAt, PackageId FROM Jobs WHERE UPPER(Host) = @h AND (LOWER(PackageId) = @p OR LOWER(PackageId) = 'all') ORDER BY rowid DESC LIMIT 6", conn)) {
                    chkJ.Parameters.AddWithValue("@h", hostUpper);
                    chkJ.Parameters.AddWithValue("@p", pkgId);
                    using (var rJ = chkJ.ExecuteReader()) {
                        while (rJ.Read()) {
                            string st = (rJ["Status"] as string ?? "").Trim().ToLowerInvariant();
                            string jp = (rJ["PackageId"] as string ?? "").Trim().ToLowerInvariant();
                            if (st == "pending" || st == "in_progress") {
                                skipDueToExistingJob = true;
                                break;
                            }
                            if (!bypassCooldown && jp == pkgId && st == "failed") {
                                string dtRef = (rJ["CompletedAt"] as string ?? "").Trim();
                                if (string.IsNullOrEmpty(dtRef)) dtRef = (rJ["CreatedAt"] as string ?? "").Trim();
                                DateTime parsedFailDt;
                                if (DateTime.TryParseExact(dtRef, jobParseFmts, CultureInfo.InvariantCulture, DateTimeStyles.None, out parsedFailDt) ||
                                    DateTime.TryParse(dtRef, out parsedFailDt)) {
                                    if ((nowLocal - parsedFailDt).TotalMinutes < 180.0) {
                                        skipDueToExistingJob = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            } catch {}

            if (skipDueToExistingJob) continue;

            lock (_policyScheduleLock) {
                _policyAutoAttemptUtc[cooldownKey] = nowUtc;
            }

            string jobId = Guid.NewGuid().ToString("N").Substring(0, 8);
            string actorVal = string.IsNullOrWhiteSpace(triggerActor) ? "auto-policy" : triggerActor;
            using (var insJob = new SQLiteCommand("INSERT INTO Jobs (Id, Host, PackageId, Version, Action, Status, CreatedAt, CompletedAt, OutputLog, TriggeredBy) VALUES (@id, @h, @pkg, @ver, @act, 'pending', @dt, '', '', @by)", conn)) {
                insJob.Parameters.AddWithValue("@id", jobId);
                insJob.Parameters.AddWithValue("@h", hostUpper);
                insJob.Parameters.AddWithValue("@pkg", pkgId);
                insJob.Parameters.AddWithValue("@ver", neededVer ?? "");
                insJob.Parameters.AddWithValue("@act", neededAction);
                insJob.Parameters.AddWithValue("@dt", nowLocalStr);
                insJob.Parameters.AddWithValue("@by", actorVal);
                insJob.ExecuteNonQuery();
            }

            string verHint = !string.IsNullOrEmpty(neededVer) ? (" v" + neededVer) : "";
            AppendNotificationHistoryLine(
                conn,
                hostUpper,
                string.Format("\uD83D\uDCCC Standort-Abhängigkeit ({0}): Pflicht-Paket '{1}'{2} automatisch eingereiht ({3}, Job #{4})", sk, pkgId, verHint, neededAction, jobId),
                actorVal
            );
            queuedCount++;
        }

        return queuedCount;
    }

    private static int EnforceLocationPoliciesForSiteOnlineHosts(
        SQLiteConnection conn,
        string targetSiteKey,
        string onlyPkgFilter,
        string triggerActor,
        out int matchedOnlineHosts) {

        matchedOnlineHosts = 0;
        if (conn == null || string.IsNullOrWhiteSpace(targetSiteKey)) return 0;
        InvalidateLocationCache();
        EnsureLocationCacheLoaded(conn);

        EnsureClientsApprovalSchema(conn);
        var candidates = new List<Tuple<string, string, string>>();
        using (var cmd = new SQLiteCommand("SELECT Host, Ip, Timestamp, SysInfo FROM Clients WHERE IFNULL(Approved, 1) != 0", conn))
        using (var r = cmd.ExecuteReader()) {
            while (r.Read()) {
                string h = (r["Host"] as string ?? "").Trim().ToUpperInvariant();
                if (string.IsNullOrEmpty(h) || h.Contains("$") || h.IndexOf("COMPUTERNAME", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                if (IsHostBlacklisted(h, conn)) continue;
                string ts = r["Timestamp"] as string ?? "";
                if (!IsClientTimestampOnline(ts, 20.0)) continue;
                string ip = (r["Ip"] as string ?? "").Trim();
                string resolvedSk, locName;
                double lat, lon;
                ResolveClientLocationWithKeyConn(conn, h, ip, "", out resolvedSk, out locName, out lat, out lon);
                if (!string.Equals(resolvedSk, targetSiteKey.Trim(), StringComparison.OrdinalIgnoreCase)) continue;
                string sys = r["SysInfo"] as string ?? "";
                candidates.Add(Tuple.Create(h, ip, sys));
            }
        }

        matchedOnlineHosts = candidates.Count;
        int totalQueued = 0;
        for (int i = 0; i < candidates.Count; i++) {
            var c = candidates[i];
            totalQueued += EnforcePoliciesForSingleHost(conn, c.Item1, c.Item2, c.Item3, null, triggerActor, true, onlyPkgFilter);
        }
        return totalQueued;
    }

    private static void MaybeEnqueueLocationPackagePolicies(
        SQLiteConnection conn,
        string hostName,
        string clientIp,
        string sysInfoRaw,
        List<PackageEntry> incomingPackages) {

        if (conn == null || string.IsNullOrWhiteSpace(hostName)) return;
        string hostUpper = hostName.Trim().ToUpperInvariant();
        EnsureLocationCacheLoaded(conn);
        var bySite = _cachedLocationPoliciesBySite;
        if (bySite == null || bySite.Count == 0) return;

        DateTime nowUtc = DateTime.UtcNow;
        lock (_policyScheduleLock) {
            DateTime lastChk;
            if (_policyLastHostCheckUtc.TryGetValue(hostUpper, out lastChk) && (nowUtc - lastChk).TotalMinutes < 5.0) {
                return;
            }
            _policyLastHostCheckUtc[hostUpper] = nowUtc;
        }

        try {
            Dictionary<string, string> pkgMap = null;
            if (incomingPackages != null && incomingPackages.Count > 0) {
                pkgMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < incomingPackages.Count; i++) {
                    var p = incomingPackages[i];
                    if (p != null && !string.IsNullOrWhiteSpace(p.id)) {
                        pkgMap[p.id.Trim().ToLowerInvariant()] = (p.version ?? "installiert").Trim();
                    }
                }
            }
            EnforcePoliciesForSingleHost(conn, hostUpper, clientIp, sysInfoRaw, pkgMap, "auto-policy", false, "");
        } catch {}
    }

    private static string BuildUniqueSiteKey(SQLiteConnection conn, string requestedKey, string wanIpsRaw, string prefixesRaw, string name) {
        if (!string.IsNullOrWhiteSpace(requestedKey)) {
            return requestedKey.Trim();
        }
        var ips = SplitCsvTokens(wanIpsRaw, false);
        for (int i = 0; i < ips.Count; i++) {
            if (!ips[i].Contains("*")) {
                bool exists = false;
                using (var chk = new SQLiteCommand("SELECT 1 FROM Locations WHERE LOWER(SiteKey) = LOWER(@sk) LIMIT 1", conn)) {
                    chk.Parameters.AddWithValue("@sk", ips[i]);
                    exists = (chk.ExecuteScalar() != null);
                }
                if (!exists) return ips[i];
            }
        }
        var prefs = SplitCsvTokens(prefixesRaw, true);
        string slugBase = prefs.Count > 0 ? prefs[0] : Regex.Replace((name ?? "STANDORT").ToUpperInvariant(), @"[^A-Z0-9]+", "-").Trim('-');
        if (string.IsNullOrEmpty(slugBase)) slugBase = "STANDORT";
        string candidate = "SITE-" + slugBase;
        int suffix = 1;
        while (true) {
            using (var chk = new SQLiteCommand("SELECT 1 FROM Locations WHERE LOWER(SiteKey) = LOWER(@sk) LIMIT 1", conn)) {
                chk.Parameters.AddWithValue("@sk", candidate);
                if (chk.ExecuteScalar() == null) return candidate;
            }
            suffix++;
            candidate = "SITE-" + slugBase + "-" + suffix;
        }
    }

    /// <summary>Sets or lifts an update hold. Returns the reason if the input is not valid, otherwise null.</summary>
    private static string SaveUpdateHold(SQLiteConnection conn, Dictionary<string, object> payload, string now, string user) {
        string scope = GetDictString(payload, "scope").Trim().ToLowerInvariant();
        string target = GetDictString(payload, "target").Trim();
        string mode = GetDictString(payload, "mode").Trim().ToLowerInvariant();
        string until = GetDictString(payload, "until").Trim();
        // Square brackets separate time and user in the history of a device
        string reason = Regex.Replace(GetDictString(payload, "reason"), @"[\s\p{Cc}\p{Cf}]+", " ").Replace('[', '(').Replace(']', ')').Trim();

        bool isSite = scope == "site";
        if (!isSite && scope != "host") return "Ungültiger Bereich.";
        if (mode != "hold" && mode != "inherit" && (isSite || mode != "free")) return "Ungültiger Modus.";

        string label = target;
        using (var chk = new SQLiteCommand(isSite ? "SELECT SiteKey, Name FROM Locations WHERE LOWER(SiteKey) = LOWER(@t)" : "SELECT UPPER(Host), UPPER(Host) FROM Clients WHERE UPPER(Host) = UPPER(@t)", conn)) {
            chk.Parameters.AddWithValue("@t", target);
            using (var r = chk.ExecuteReader()) {
                if (!r.Read()) return isSite ? "Standort nicht gefunden." : "Host nicht gefunden.";
                target = r.GetString(0);
                label = r.GetString(1);
            }
        }

        string historyText;
        if (mode == "inherit") {
            using (var del = new SQLiteCommand("DELETE FROM UpdateHolds WHERE Scope = @s AND Target = @t", conn)) {
                del.Parameters.AddWithValue("@s", scope);
                del.Parameters.AddWithValue("@t", target);
                if (del.ExecuteNonQuery() == 0) return null;
            }
            historyText = isSite ? "\uD83D\uDD13 Updatesperre des Standorts '" + label + "' aufgehoben" : "\uD83D\uDD13 Updatesperre am Host entfernt, es gilt der Standort";
        } else {
            if (reason.Length < 3 || reason.Length > 200) return "Bitte einen Grund angeben (3 bis 200 Zeichen).";
            if (until.Length > 0) {
                DateTime day;
                if (!DateTime.TryParseExact(until, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out day)) return "Ungültiges Ablaufdatum.";
                if (day < DateTime.Today) return "Das Ablaufdatum liegt in der Vergangenheit.";
            }
            using (var up = new SQLiteCommand("INSERT OR REPLACE INTO UpdateHolds (Scope, Target, Mode, Reason, Until, SetAt, SetBy) VALUES (@s, @t, @m, @r, @u, @now, @by)", conn)) {
                up.Parameters.AddWithValue("@s", scope);
                up.Parameters.AddWithValue("@t", target);
                up.Parameters.AddWithValue("@m", mode);
                up.Parameters.AddWithValue("@r", reason);
                up.Parameters.AddWithValue("@u", until);
                up.Parameters.AddWithValue("@now", now);
                up.Parameters.AddWithValue("@by", user);
                up.ExecuteNonQuery();
            }
            historyText = (mode == "free" ? "\uD83D\uDD13 Updates am Host ausdrücklich freigegeben" : (isSite ? "\uD83D\uDD12 Updates am Standort '" + label + "' gesperrt" : "\uD83D\uDD12 Updates am Host gesperrt"))
                + ": " + reason + (until.Length > 0 ? " (bis " + UpdateHolds.FormatDate(until) + ")" : "");
        }

        var affected = new List<string>();
        if (!isSite) affected.Add(target);
        else {
            var all = new List<KeyValuePair<string, string>>();
            using (var cmd = new SQLiteCommand("SELECT Host, Ip FROM Clients", conn))
            using (var r = cmd.ExecuteReader()) {
                while (r.Read()) all.Add(new KeyValuePair<string, string>(r["Host"] as string ?? "", r["Ip"] as string ?? ""));
            }
            foreach (var c in all)
                if (string.Equals(ResolveSiteKey(conn, c.Key, c.Value), target, StringComparison.OrdinalIgnoreCase)) affected.Add(c.Key);
        }
        foreach (string h in affected) AppendNotificationHistoryLine(conn, h, historyText, user);
        ArchiveAuditEntryToDailyFile(System.Web.HttpContext.Current.Server, new Dictionary<string, object> {
            { "id", "hold_" + Guid.NewGuid().ToString("N").Substring(0, 8) }, { "host", label }, { "packageId", "-" }, { "version", "" },
            { "action", "updatehold" }, { "status", "completed" }, { "createdAt", now }, { "completedAt", now },
            { "outputLog", historyText }, { "triggeredBy", user }
        });
        return null;
    }

    private static void EnsureZabbixSchema(SQLiteConnection conn) {
        if (_zabbixSchemaInitialized) return;
        lock (_zabbixSchemaLock) {
            if (_zabbixSchemaInitialized) return;
            using (var cmd = new SQLiteCommand(@"
CREATE TABLE IF NOT EXISTS ZabbixAlerts (
    AlertKey TEXT PRIMARY KEY,
    SiteKey TEXT,
    Location TEXT,
    Lat REAL,
    Lon REAL,
    SenderIp TEXT,
    EventId TEXT,
    HostName TEXT,
    HostIp TEXT,
    Severity INTEGER,
    SeverityLabel TEXT,
    TriggerName TEXT,
    Status TEXT,
    EventTime TEXT,
    UpdatedAt TEXT,
    UpdatedAtUtc INTEGER NOT NULL DEFAULT 0,
    ResolvedAt TEXT,
    AcknowledgedBy TEXT
);
CREATE INDEX IF NOT EXISTS IX_ZabbixAlerts_Status ON ZabbixAlerts(Status);
", conn)) {
                cmd.ExecuteNonQuery();
            }

            bool hasUpdatedAtUtc = false;
            using (var tiCmd = new SQLiteCommand("PRAGMA table_info(ZabbixAlerts)", conn))
            using (var tiRdr = tiCmd.ExecuteReader()) {
                while (tiRdr.Read()) {
                    string cName = tiRdr["name"] as string ?? "";
                    if (string.Equals(cName, "UpdatedAtUtc", StringComparison.OrdinalIgnoreCase)) {
                        hasUpdatedAtUtc = true;
                        break;
                    }
                }
            }
            if (!hasUpdatedAtUtc) {
                try {
                    using (var altCmd = new SQLiteCommand("ALTER TABLE ZabbixAlerts ADD COLUMN UpdatedAtUtc INTEGER NOT NULL DEFAULT 0", conn)) {
                        altCmd.ExecuteNonQuery();
                    }
                } catch {}
            }

            try {
                using (var idxCmd = new SQLiteCommand("CREATE INDEX IF NOT EXISTS IX_ZabbixAlerts_ProblemSort ON ZabbixAlerts(Status, Severity DESC, UpdatedAtUtc DESC)", conn)) {
                    idxCmd.ExecuteNonQuery();
                }
            } catch {}

            try {
                var toBackfill = new List<Tuple<string, long>>();
                string[] parseFmts = new string[] { "dd.MM.yyyy HH:mm:ss", "dd.MM.yyyy HH:mm", "yyyy-MM-dd HH:mm:ss" };
                DateTime unixEpoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
                using (var bfSel = new SQLiteCommand("SELECT AlertKey, UpdatedAt, EventTime FROM ZabbixAlerts WHERE IFNULL(UpdatedAtUtc, 0) = 0", conn))
                using (var bfRdr = bfSel.ExecuteReader()) {
                    while (bfRdr.Read()) {
                        string ak = bfRdr["AlertKey"] as string ?? "";
                        if (string.IsNullOrEmpty(ak)) continue;
                        string rawTs = (bfRdr["UpdatedAt"] as string ?? "").Trim();
                        if (string.IsNullOrEmpty(rawTs)) rawTs = (bfRdr["EventTime"] as string ?? "").Trim();
                        DateTime parsedLocal;
                        long epochSec = 0L;
                        if (!string.IsNullOrEmpty(rawTs) &&
                            (DateTime.TryParseExact(rawTs, parseFmts, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out parsedLocal) ||
                             DateTime.TryParse(rawTs, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out parsedLocal))) {
                            epochSec = (long)(parsedLocal.ToUniversalTime() - unixEpoch).TotalSeconds;
                        }
                        if (epochSec > 0L) {
                            toBackfill.Add(Tuple.Create(ak, epochSec));
                        }
                    }
                }
                if (toBackfill.Count > 0) {
                    using (var bfTran = conn.BeginTransaction()) {
                        for (int i = 0; i < toBackfill.Count; i++) {
                            using (var bfUpd = new SQLiteCommand("UPDATE ZabbixAlerts SET UpdatedAtUtc = @utc WHERE AlertKey = @key", conn, bfTran)) {
                                bfUpd.Parameters.AddWithValue("@utc", toBackfill[i].Item2);
                                bfUpd.Parameters.AddWithValue("@key", toBackfill[i].Item1);
                                bfUpd.ExecuteNonQuery();
                            }
                        }
                        bfTran.Commit();
                    }
                }
            } catch {}

            _zabbixSchemaInitialized = true;
        }
    }

    private static string GetSeverityLabel(int sev, string rawLabel) {
        if (!string.IsNullOrWhiteSpace(rawLabel) && !rawLabel.StartsWith("{", StringComparison.Ordinal)) {
            return rawLabel.Trim();
        }
        switch (sev) {
            case 5: return "Disaster";
            case 4: return "High";
            case 3: return "Average";
            case 2: return "Warning";
            case 1: return "Information";
            default: return "Not classified";
        }
    }

    private static string GetDictString(Dictionary<string, object> dict, params string[] keys) {
        if (dict == null || keys == null) return "";
        foreach (string k in keys) {
            object val;
            if (dict.TryGetValue(k, out val) && val != null) {
                string s = val.ToString().Trim();
                if (!string.IsNullOrEmpty(s)) return s;
            }
        }
        return "";
    }

    private static string GetDictStringCaseInsensitive(Dictionary<string, object> dict, params string[] keys) {
        if (dict == null || keys == null) return "";
        foreach (string want in keys) {
            foreach (var kv in dict) {
                if (string.Equals(kv.Key, want, StringComparison.OrdinalIgnoreCase) && kv.Value != null) {
                    string s = kv.Value.ToString().Trim();
                    if (!string.IsNullOrEmpty(s)) return s;
                }
            }
        }
        return "";
    }

    private static object GetDictObjectCaseInsensitive(Dictionary<string, object> dict, params string[] keys) {
        if (dict == null || keys == null) return null;
        foreach (string want in keys) {
            foreach (var kv in dict) {
                if (string.Equals(kv.Key, want, StringComparison.OrdinalIgnoreCase) && kv.Value != null) {
                    return kv.Value;
                }
            }
        }
        return null;
    }

    private static void EnsureHardwareWarrantySchema(SQLiteConnection conn) {
        if (_hwSchemaInitialized) return;
        lock (_hwSchemaLock) {
            if (_hwSchemaInitialized) return;
            if (!SqliteTableExists(conn, "HardwareWarranty")) {
                using (var cmd = new SQLiteCommand(@"
CREATE TABLE IF NOT EXISTS HardwareWarranty (
    Host TEXT PRIMARY KEY COLLATE NOCASE,
    SerialNumber TEXT DEFAULT '',
    Vendor TEXT DEFAULT '',
    Model TEXT DEFAULT '',
    Sku TEXT DEFAULT '',
    IsVirtual INTEGER DEFAULT 0,
    ReleaseYear TEXT DEFAULT '',
    WarrantyStatus TEXT DEFAULT '',
    WarrantyType TEXT DEFAULT '',
    WarrantyStart TEXT DEFAULT '',
    WarrantyEnd TEXT DEFAULT '',
    LookupSource TEXT DEFAULT '',
    VendorCheckUrl TEXT DEFAULT '',
    Notes TEXT DEFAULT '',
    CheckedAt TEXT DEFAULT '',
    UpdatedBy TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS IX_HardwareWarranty_Serial ON HardwareWarranty(SerialNumber);
", conn)) {
                    cmd.ExecuteNonQuery();
                }
            }
            _hwSchemaInitialized = true;
        }
    }

    private static string NormalizeIsoDateOnly(string raw) {
        if (string.IsNullOrWhiteSpace(raw)) return "";
        string s = raw.Trim();
        var mIso = Regex.Match(s, @"^(\d{4})-(\d{2})-(\d{2})");
        if (mIso.Success) return mIso.Groups[1].Value + "-" + mIso.Groups[2].Value + "-" + mIso.Groups[3].Value;
        var mCh = Regex.Match(s, @"^(\d{2})\.(\d{2})\.(\d{4})");
        if (mCh.Success) return mCh.Groups[3].Value + "-" + mCh.Groups[2].Value + "-" + mCh.Groups[1].Value;
        DateTime dt;
        if (DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.None, out dt)) {
            if (dt.Year >= 2000 && dt.Year <= 2050) return dt.ToString("yyyy-MM-dd");
        }
        return "";
    }

    private static string ComputeLiveWarrantyStatus(bool isVirtual, string warrantyEndIso, out int daysRemaining) {
        daysRemaining = 0;
        if (isVirtual) return "virtual";
        string normEnd = NormalizeIsoDateOnly(warrantyEndIso);
        if (string.IsNullOrEmpty(normEnd)) return "unknown";
        DateTime endDt;
        if (!DateTime.TryParseExact(normEnd, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out endDt)) {
            return "unknown";
        }
        daysRemaining = (int)Math.Floor((endDt.Date - DateTime.Today).TotalDays);
        if (daysRemaining < 0) return "expired";
        if (daysRemaining <= 90) return "expiring";
        return "active";
    }

    private static string BuildVendorWarrantyUrl(string vendor, string serial, string sku, string model) {
        string v = (vendor ?? "").Trim().ToUpperInvariant();
        string sn = (serial ?? "").Trim();
        string m = (model ?? "").Trim().ToUpperInvariant();

        if (v.Contains("LENOVO")) {
            return "https://pcsupport.lenovo.com/ch/de/warranty-lookup#/";
        }
        if (v == "HPE" || v.Contains("ENTERPRISE") || m.Contains("PROLIANT")) {
            return !string.IsNullOrEmpty(sn)
                ? ("https://support.hpe.com/connect/s/warrantyresult?language=de&serialNumber=" + Uri.EscapeDataString(sn))
                : "https://support.hpe.com/connect/s/warrantycheck?language=de";
        }
        if (v == "HP" || v.Contains("HEWLETT")) {
            return "https://support.hp.com/ch-de/check-warranty";
        }
        if (v.Contains("DELL")) {
            return !string.IsNullOrEmpty(sn)
                ? ("https://www.dell.com/support/home/de-ch/product-support/servicetag/" + Uri.EscapeDataString(sn) + "/overview")
                : "https://www.dell.com/support/home/de-ch";
        }
        if (v.Contains("TERRA") || v.Contains("WORTMANN") || m.Contains("TERRA")) {
            return !string.IsNullOrEmpty(sn)
                ? ("https://www.wortmann.de/de-de/profile/snsearch.aspx?SN=" + Uri.EscapeDataString(sn))
                : "https://www.wortmann.de/de-de/profile/snsearch.aspx";
        }
        if (v.Contains("MICROSOFT") || m.Contains("SURFACE")) {
            return "https://mybusinessservice.surface.com/";
        }
        if (v.Contains("NUC") || v.Contains("ASUS")) {
            return "https://www.asus.com/ch-de/support/warranty-status-inquiry/";
        }
        if (v.Contains("SUPERMICRO")) {
            return "https://www.supermicro.com/support/resources/rma";
        }
        if (v.Contains("FUJITSU")) {
            return "https://support.ts.fujitsu.com/IndexWarranty.asp?lng=de";
        }
        if (v.Contains("ACER")) {
            return "https://www.acer.com/ch-de/support/warranty";
        }
        return "";
    }

    private static Dictionary<string, object> BuildWarrantyDtoFromReader(SQLiteDataReader r) {
        bool isVirt = false;
        try { isVirt = Convert.ToInt32(r["IsVirtual"] ?? 0) != 0; } catch {}
        string wEnd = NormalizeIsoDateOnly(r["WarrantyEnd"] as string ?? "");
        string wStart = NormalizeIsoDateOnly(r["WarrantyStart"] as string ?? "");
        int daysLeft;
        string liveStatus = ComputeLiveWarrantyStatus(isVirt, wEnd, out daysLeft);
        string vendor = r["Vendor"] as string ?? "";
        string serial = r["SerialNumber"] as string ?? "";
        string sku = r["Sku"] as string ?? "";
        string model = r["Model"] as string ?? "";
        string storedUrl = r["VendorCheckUrl"] as string ?? "";
        if (string.IsNullOrEmpty(storedUrl) && !isVirt) {
            storedUrl = BuildVendorWarrantyUrl(vendor, serial, sku, model);
        }

        return new Dictionary<string, object> {
            { "host", (r["Host"] as string ?? "").Trim().ToUpperInvariant() },
            { "serialNumber", serial },
            { "vendor", vendor },
            { "model", model },
            { "sku", sku },
            { "isVirtual", isVirt },
            { "releaseYear", r["ReleaseYear"] as string ?? "" },
            { "status", liveStatus },
            { "daysRemaining", (!string.IsNullOrEmpty(wEnd) && !isVirt) ? (object)daysLeft : null },
            { "warrantyType", r["WarrantyType"] as string ?? "" },
            { "warrantyStart", wStart },
            { "warrantyEnd", wEnd },
            { "lookupSource", r["LookupSource"] as string ?? "" },
            { "vendorCheckUrl", storedUrl },
            { "notes", r["Notes"] as string ?? "" },
            { "checkedAt", r["CheckedAt"] as string ?? "" },
            { "updatedBy", r["UpdatedBy"] as string ?? "" }
        };
    }

    private static Dictionary<string, Dictionary<string, object>> ReadAllHardwareWarranties(SQLiteConnection conn) {
        var map = new Dictionary<string, Dictionary<string, object>>(StringComparer.OrdinalIgnoreCase);
        try {
            EnsureHardwareWarrantySchema(conn);
            using (var cmd = new SQLiteCommand("SELECT Host, SerialNumber, Vendor, Model, Sku, IsVirtual, ReleaseYear, WarrantyStatus, WarrantyType, WarrantyStart, WarrantyEnd, LookupSource, VendorCheckUrl, Notes, CheckedAt, UpdatedBy FROM HardwareWarranty", conn)) {
                using (var r = cmd.ExecuteReader()) {
                    while (r.Read()) {
                        string h = (r["Host"] as string ?? "").Trim().ToUpperInvariant();
                        if (!string.IsNullOrEmpty(h)) {
                            map[h] = BuildWarrantyDtoFromReader(r);
                        }
                    }
                }
            }
        } catch {}
        return map;
    }

    private static void SyncPassiveHardwareMetadataInDb(SQLiteConnection conn, SQLiteTransaction tran, string hostName, Dictionary<string, object> sysInfo) {
        if (sysInfo == null || string.IsNullOrEmpty(hostName)) return;
        string hwVendor = GetDictString(sysInfo, "hwVendor");
        string hwModel  = GetDictString(sysInfo, "hwModel");
        string hwSku    = GetDictString(sysInfo, "hwSku");
        string hwSerial = GetDictString(sysInfo, "hwSerial");
        string hwYear   = GetDictString(sysInfo, "hwReleaseYear");
        bool hwVirt = false;
        if (sysInfo.ContainsKey("hwVirtual") && sysInfo["hwVirtual"] != null) {
            string vStr = sysInfo["hwVirtual"].ToString().Trim().ToLowerInvariant();
            hwVirt = (vStr == "true" || vStr == "1");
        }
        if (string.IsNullOrEmpty(hwVendor) && string.IsNullOrEmpty(hwModel) && string.IsNullOrEmpty(hwSerial) && !hwVirt) {
            return;
        }

        try {
            EnsureHardwareWarrantySchema(conn);
            string existingSource = null;
            string existingEnd = "";
            using (var chk = new SQLiteCommand("SELECT LookupSource, WarrantyEnd FROM HardwareWarranty WHERE UPPER(Host) = @h LIMIT 1", conn, tran)) {
                chk.Parameters.AddWithValue("@h", hostName);
                using (var r = chk.ExecuteReader()) {
                    if (r.Read()) {
                        existingSource = r["LookupSource"] as string ?? "";
                        existingEnd = r["WarrantyEnd"] as string ?? "";
                    }
                }
            }

            string inheritedType = "";
            string inheritedStart = "";
            string inheritedEnd = "";
            string inheritedSource = "";
            string inheritedUrl = "";
            string inheritedYear = "";
            if (existingSource == null && !hwVirt && !string.IsNullOrEmpty(hwSerial)) {
                using (var snChk = new SQLiteCommand("SELECT WarrantyType, WarrantyStart, WarrantyEnd, LookupSource, VendorCheckUrl, ReleaseYear FROM HardwareWarranty WHERE UPPER(SerialNumber) = UPPER(@sn) AND WarrantyEnd <> '' LIMIT 1", conn, tran)) {
                    snChk.Parameters.AddWithValue("@sn", hwSerial);
                    using (var rSn = snChk.ExecuteReader()) {
                        if (rSn.Read()) {
                            inheritedType = rSn["WarrantyType"] as string ?? "";
                            inheritedStart = rSn["WarrantyStart"] as string ?? "";
                            inheritedEnd = rSn["WarrantyEnd"] as string ?? "";
                            inheritedSource = rSn["LookupSource"] as string ?? "";
                            inheritedUrl = rSn["VendorCheckUrl"] as string ?? "";
                            inheritedYear = rSn["ReleaseYear"] as string ?? "";
                        }
                    }
                }
            }

            string vendorUrl = hwVirt ? "" : BuildVendorWarrantyUrl(hwVendor, hwSerial, hwSku, hwModel);
            if (!string.IsNullOrEmpty(inheritedUrl)) vendorUrl = inheritedUrl;

            // Offline-Seriennummer-Decodierung (ohne Netzwerkaufruf) fuer HP, HPE & Supermicro
            if (!hwVirt && string.IsNullOrEmpty(inheritedEnd) && !string.IsNullOrEmpty(hwSerial) && (existingSource == null || (string.IsNullOrEmpty(existingSource) && string.IsNullOrEmpty(existingEnd)))) {
                string vCheck = (hwVendor ?? "").ToUpperInvariant();
                string mCheck = (hwModel ?? "").ToUpperInvariant();
                string decStart;
                string decEnd;
                string decType;
                string decYr;
                string decMsg;
                if (vCheck == "HP" || vCheck == "HPE" || vCheck.Contains("HEWLETT") || mCheck.Contains("PROLIANT") || mCheck.Contains("ELITEBOOK") || mCheck.Contains("PROBOOK") || mCheck.Contains("ELITEDESK") || mCheck.Contains("PRODESK") || mCheck.Contains("ZBOOK")) {
                    if (TryDecodeHpSerialWarrantyBaseline(hwSerial, hwVendor, hwModel, hwSku, hwYear, out decStart, out decEnd, out decType, out decYr, out decMsg)) {
                        inheritedStart = decStart;
                        inheritedEnd = decEnd;
                        inheritedType = decType;
                        inheritedYear = decYr;
                        inheritedSource = "sn_estimated";
                    }
                } else if (vCheck.Contains("SUPERMICRO") || Regex.IsMatch(hwSerial.Trim(), @"^(?:ZM|VM|NM|OM|SM|MM)\d{2}", RegexOptions.IgnoreCase)) {
                    if (TryDecodeSupermicroSerialWarrantyBaseline(hwSerial, hwYear, out decStart, out decEnd, out decType, out decYr, out decMsg)) {
                        inheritedStart = decStart;
                        inheritedEnd = decEnd;
                        inheritedType = decType;
                        inheritedYear = decYr;
                        inheritedSource = "sn_estimated";
                    }
                }
            }

            string nowStr = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss");
            if (existingSource == null) {
                int dummyDays;
                string initEnd = hwVirt ? "" : inheritedEnd;
                string initStatus = ComputeLiveWarrantyStatus(hwVirt, initEnd, out dummyDays);
                string initSource = hwVirt ? "virtual" : (!string.IsNullOrEmpty(inheritedSource) ? inheritedSource : "");
                string initType = hwVirt ? "Virtuelle Maschine (keine Hardware-Garantie)" : inheritedType;
                string initYear = !string.IsNullOrEmpty(inheritedYear) ? inheritedYear : hwYear;

                using (var ins = new SQLiteCommand(@"
INSERT OR IGNORE INTO HardwareWarranty (Host, SerialNumber, Vendor, Model, Sku, IsVirtual, ReleaseYear, WarrantyStatus, WarrantyType, WarrantyStart, WarrantyEnd, LookupSource, VendorCheckUrl, Notes, CheckedAt, UpdatedBy)
VALUES (@h, @sn, @v, @m, @sku, @virt, @yr, @st, @wt, @ws, @we, @src, @url, '', @now, 'agent')
", conn, tran)) {
                    ins.Parameters.AddWithValue("@h", hostName);
                    ins.Parameters.AddWithValue("@sn", hwSerial);
                    ins.Parameters.AddWithValue("@v", hwVendor);
                    ins.Parameters.AddWithValue("@m", hwModel);
                    ins.Parameters.AddWithValue("@sku", hwSku);
                    ins.Parameters.AddWithValue("@virt", hwVirt ? 1 : 0);
                    ins.Parameters.AddWithValue("@yr", initYear);
                    ins.Parameters.AddWithValue("@st", initStatus);
                    ins.Parameters.AddWithValue("@wt", initType);
                    ins.Parameters.AddWithValue("@ws", inheritedStart);
                    ins.Parameters.AddWithValue("@we", initEnd);
                    ins.Parameters.AddWithValue("@src", initSource);
                    ins.Parameters.AddWithValue("@url", vendorUrl);
                    ins.Parameters.AddWithValue("@now", nowStr);
                    ins.ExecuteNonQuery();
                }
            } else if (!string.Equals(existingSource, "manual", StringComparison.OrdinalIgnoreCase)) {
                int updDays;
                string updStatus = ComputeLiveWarrantyStatus(hwVirt, inheritedEnd, out updDays);
                using (var upd = new SQLiteCommand(@"
UPDATE HardwareWarranty
SET SerialNumber = CASE WHEN @sn <> '' THEN @sn ELSE SerialNumber END,
    Vendor = CASE WHEN @v <> '' THEN @v ELSE Vendor END,
    Model = CASE WHEN @m <> '' AND @m <> '-' THEN @m ELSE Model END,
    Sku = CASE WHEN @sku <> '' THEN @sku ELSE Sku END,
    IsVirtual = @virt,
    ReleaseYear = CASE WHEN ReleaseYear = '' AND @yr <> '' THEN @yr ELSE ReleaseYear END,
    WarrantyStatus = CASE WHEN WarrantyEnd = '' AND @we <> '' THEN @st ELSE WarrantyStatus END,
    WarrantyType = CASE WHEN WarrantyType = '' AND @wt <> '' THEN @wt ELSE WarrantyType END,
    WarrantyStart = CASE WHEN WarrantyStart = '' AND @ws <> '' THEN @ws ELSE WarrantyStart END,
    WarrantyEnd = CASE WHEN WarrantyEnd = '' AND @we <> '' THEN @we ELSE WarrantyEnd END,
    VendorCheckUrl = CASE WHEN VendorCheckUrl = '' AND @url <> '' THEN @url ELSE VendorCheckUrl END,
    LookupSource = CASE WHEN @virt = 1 THEN 'virtual' WHEN LookupSource = '' AND @src <> '' THEN @src ELSE LookupSource END
WHERE UPPER(Host) = @h
", conn, tran)) {
                    upd.Parameters.AddWithValue("@sn", hwSerial);
                    upd.Parameters.AddWithValue("@v", hwVendor);
                    upd.Parameters.AddWithValue("@m", hwModel);
                    upd.Parameters.AddWithValue("@sku", hwSku);
                    upd.Parameters.AddWithValue("@virt", hwVirt ? 1 : 0);
                    upd.Parameters.AddWithValue("@yr", !string.IsNullOrEmpty(inheritedYear) ? inheritedYear : hwYear);
                    upd.Parameters.AddWithValue("@st", updStatus);
                    upd.Parameters.AddWithValue("@wt", inheritedType);
                    upd.Parameters.AddWithValue("@ws", inheritedStart);
                    upd.Parameters.AddWithValue("@we", inheritedEnd);
                    upd.Parameters.AddWithValue("@url", vendorUrl);
                    upd.Parameters.AddWithValue("@src", inheritedSource);
                    upd.Parameters.AddWithValue("@h", hostName);
                    upd.ExecuteNonQuery();
                }
            }
        } catch {}
    }

    private static void CollectLenovoWarrantyDates(object listObj, ref string bestStart, ref string bestEnd, ref string bestType) {
        if (listObj == null) return;
        object[] arr = listObj as object[];
        if (arr == null) {
            var aList = listObj as System.Collections.ArrayList;
            if (aList != null) arr = aList.ToArray();
        }
        if (arr == null) return;

        foreach (object item in arr) {
            var d = item as Dictionary<string, object>;
            if (d == null) continue;
            string sDate = NormalizeIsoDateOnly(GetDictStringCaseInsensitive(d, "startDate", "Start", "start"));
            string eDate = NormalizeIsoDateOnly(GetDictStringCaseInsensitive(d, "endDate", "End", "end"));
            string wName = GetDictStringCaseInsensitive(d, "name", "Name", "serviceLevel", "deliveryTypeName", "type", "description");

            if (!string.IsNullOrEmpty(sDate) && (string.IsNullOrEmpty(bestStart) || string.CompareOrdinal(sDate, bestStart) < 0)) {
                bestStart = sDate;
            }
            if (!string.IsNullOrEmpty(eDate) && (string.IsNullOrEmpty(bestEnd) || string.CompareOrdinal(eDate, bestEnd) > 0)) {
                bestEnd = eDate;
                if (!string.IsNullOrEmpty(wName)) bestType = wName;
            }
        }
    }

    private static bool TryQueryLenovoWarrantyOnline(string serial, string sku, string model, JavaScriptSerializer js, out string wStart, out string wEnd, out string wType, out string shipYear, out string productUrl, out string diagMsg) {
        wStart = "";
        wEnd = "";
        wType = "";
        shipYear = "";
        diagMsg = "";
        productUrl = "https://pcsupport.lenovo.com/ch/de/warranty-lookup#/";
        if (string.IsNullOrWhiteSpace(serial)) return false;

        try {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        } catch {}

        string cleanSn = serial.Trim().ToUpperInvariant();
        string machineType = "";
        string mtmProbe = ((sku ?? "") + " " + (model ?? "")).ToUpperInvariant();
        var mMtm = Regex.Match(mtmProbe, @"\b([0-9A-Z]{4})[0-9A-Z]{6}\b");
        if (mMtm.Success) {
            machineType = mMtm.Groups[1].Value;
        } else if (!string.IsNullOrEmpty(sku) && sku.Trim().Length >= 4 && Regex.IsMatch(sku.Trim().Substring(0, 4), @"^[0-9A-Z]{4}$")) {
            machineType = sku.Trim().Substring(0, 4).ToUpperInvariant();
        }

        try {
            string prodApi = "https://pcsupport.lenovo.com/us/en/api/v4/mse/getproducts?productId=" + Uri.EscapeDataString(cleanSn);
            var reqProd = (HttpWebRequest)WebRequest.Create(prodApi);
            reqProd.Method = "GET";
            reqProd.Accept = "application/json, text/plain, */*";
            reqProd.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36";
            reqProd.Timeout = 6500;
            reqProd.ReadWriteTimeout = 6500;
            using (var respProd = (HttpWebResponse)reqProd.GetResponse())
            using (var srProd = new StreamReader(respProd.GetResponseStream(), Encoding.UTF8)) {
                string rawProd = srProd.ReadToEnd();
                if (!string.IsNullOrWhiteSpace(rawProd)) {
                    object parsedProd = js.DeserializeObject(rawProd);
                    Dictionary<string, object> firstProd = null;
                    if (parsedProd is object[] && ((object[])parsedProd).Length > 0) {
                        firstProd = ((object[])parsedProd)[0] as Dictionary<string, object>;
                    } else if (parsedProd is Dictionary<string, object>) {
                        firstProd = (Dictionary<string, object>)parsedProd;
                    }
                    if (firstProd != null) {
                        string prodIdSlug = GetDictStringCaseInsensitive(firstProd, "Id", "id");
                        if (!string.IsNullOrEmpty(prodIdSlug)) {
                            productUrl = "https://pcsupport.lenovo.com/ch/de/products/" + prodIdSlug.Trim('/') + "/warranty";
                            if (string.IsNullOrEmpty(machineType)) {
                                var mSlugMt = Regex.Match(prodIdSlug, @"/([0-9a-z]{4})(?:-[0-9a-z]+)?/" + Regex.Escape(cleanSn.ToLowerInvariant()), RegexOptions.IgnoreCase);
                                if (mSlugMt.Success) machineType = mSlugMt.Groups[1].Value.ToUpperInvariant();
                            }
                        }
                    }
                }
            }
        } catch (Exception exProd) {
            diagMsg = exProd.Message;
        }

        string[] mtAttempts = !string.IsNullOrEmpty(machineType) ? new string[] { machineType, "" } : new string[] { "" };
        for (int attempt = 0; attempt < mtAttempts.Length; attempt++) {
            string curMt = mtAttempts[attempt];
            try {
                var reqIbase = (HttpWebRequest)WebRequest.Create("https://pcsupport.lenovo.com/us/en/api/v4/upsell/redport/getIbaseInfo");
                reqIbase.Method = "POST";
                reqIbase.ContentType = "application/json";
                reqIbase.Accept = "application/json, text/plain, */*";
                reqIbase.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36";
                reqIbase.Referer = "https://pcsupport.lenovo.com/us/en/warranty-lookup";
                reqIbase.Timeout = 7000;
                reqIbase.ReadWriteTimeout = 7000;

                var payloadDict = new Dictionary<string, string> {
                    { "serialNumber", cleanSn },
                    { "country", "us" },
                    { "language", "en" }
                };
                if (!string.IsNullOrEmpty(curMt)) {
                    payloadDict["machineType"] = curMt;
                }

                byte[] postBytes = Encoding.UTF8.GetBytes(js.Serialize(payloadDict));
                reqIbase.ContentLength = postBytes.Length;
                using (var reqStream = reqIbase.GetRequestStream()) {
                    reqStream.Write(postBytes, 0, postBytes.Length);
                }

                using (var resp = (HttpWebResponse)reqIbase.GetResponse())
                using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) {
                    string raw = sr.ReadToEnd();
                    if (!string.IsNullOrWhiteSpace(raw)) {
                        var root = js.Deserialize<Dictionary<string, object>>(raw);
                        var dataNode = (GetDictObjectCaseInsensitive(root, "data") as Dictionary<string, object>) ?? root;
                        if (dataNode != null) {
                            var mInfo = GetDictObjectCaseInsensitive(dataNode, "machineInfo") as Dictionary<string, object>;
                            if (mInfo != null) {
                                string shipDt = NormalizeIsoDateOnly(GetDictStringCaseInsensitive(mInfo, "shipDate", "buildDate", "manufactureDate"));
                                if (!string.IsNullOrEmpty(shipDt) && shipDt.Length >= 4) {
                                    shipYear = shipDt.Substring(0, 4);
                                    wStart = shipDt;
                                }
                            }
                            CollectLenovoWarrantyDates(GetDictObjectCaseInsensitive(dataNode, "baseWarranties"), ref wStart, ref wEnd, ref wType);
                            CollectLenovoWarrantyDates(GetDictObjectCaseInsensitive(dataNode, "upgradedWarranties"), ref wStart, ref wEnd, ref wType);
                            CollectLenovoWarrantyDates(GetDictObjectCaseInsensitive(dataNode, "contractWarranties"), ref wStart, ref wEnd, ref wType);
                            CollectLenovoWarrantyDates(GetDictObjectCaseInsensitive(dataNode, "aooWarranties"), ref wStart, ref wEnd, ref wType);

                            var curWar = GetDictObjectCaseInsensitive(dataNode, "currentWarranty") as Dictionary<string, object>;
                            if (curWar != null) {
                                CollectLenovoWarrantyDates(new object[] { curWar }, ref wStart, ref wEnd, ref wType);
                            }
                            if (string.IsNullOrEmpty(shipYear) && !string.IsNullOrEmpty(wStart) && wStart.Length >= 4) {
                                shipYear = wStart.Substring(0, 4);
                            }
                            if (!string.IsNullOrEmpty(wEnd)) {
                                if (string.IsNullOrEmpty(wType)) wType = "Lenovo Herstellergarantie";
                                diagMsg = "Lenovo Garantieabdeckung erfolgreich online via Lenovo-API aufgelöst.";
                                return true;
                            }
                        }
                    }
                }
            } catch (Exception exIb) {
                diagMsg = exIb.Message;
            }
        }

        if (string.IsNullOrEmpty(diagMsg)) {
            diagMsg = "Lenovo-API lieferte für Seriennummer '" + cleanSn + "' keine aktiven Garantie-Einträge zurück. Bitte per Hersteller-Link gegenprüfen.";
        } else {
            diagMsg = "Lenovo-API nicht erreichbar oder Antwort unvollständig (" + diagMsg + "). Bitte per Hersteller-Link prüfen.";
        }
        return false;
    }

    private static bool TryQueryDellWarrantyOnline(string serial, JavaScriptSerializer js, out string wStart, out string wEnd, out string wType, out string shipYear, out bool apiConfigured, out string diagMsg) {
        wStart = "";
        wEnd = "";
        wType = "";
        shipYear = "";
        apiConfigured = false;
        diagMsg = "";
        if (string.IsNullOrWhiteSpace(serial)) return false;

        try {
            string cfgPath = System.Web.HttpContext.Current.Server.MapPath("~/App_Data/warranty_api.json");
            if (!File.Exists(cfgPath)) {
                diagMsg = "Dell blockiert anonyme Garantieabfragen ohne OAuth2-Schlüssel. Für vollautomatische Dell-Abfragen kann optional 'App_Data/warranty_api.json' (dellClientId / dellClientSecret aus Dell TechDirect) hinterlegt werden – oder nutze direkt den 1-Klick-Button zum Dell Service-Tag '" + serial.Trim() + "'.";
                return false;
            }
            var cfg = js.Deserialize<Dictionary<string, object>>(File.ReadAllText(cfgPath, Encoding.UTF8));
            string clientId = GetDictStringCaseInsensitive(cfg, "dellClientId");
            string clientSecret = GetDictStringCaseInsensitive(cfg, "dellClientSecret");
            if (string.IsNullOrEmpty(clientId) || string.IsNullOrEmpty(clientSecret)) {
                diagMsg = "In 'App_Data/warranty_api.json' sind noch keine Dell TechDirect API-Zugangsdaten ('dellClientId' / 'dellClientSecret') eingetragen. Nutze den Direkt-Button unten zur Service-Tag-Prüfung.";
                return false;
            }
            apiConfigured = true;

            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            var tokReq = (HttpWebRequest)WebRequest.Create("https://apigtwb2c.us.dell.com/auth/oauth/v2/token");
            tokReq.Method = "POST";
            tokReq.ContentType = "application/x-www-form-urlencoded";
            tokReq.Timeout = 6500;
            byte[] tokBody = Encoding.UTF8.GetBytes("grant_type=client_credentials&client_id=" + Uri.EscapeDataString(clientId) + "&client_secret=" + Uri.EscapeDataString(clientSecret));
            tokReq.ContentLength = tokBody.Length;
            using (var ts = tokReq.GetRequestStream()) { ts.Write(tokBody, 0, tokBody.Length); }

            string accessToken = "";
            using (var tr = (HttpWebResponse)tokReq.GetResponse())
            using (var tsr = new StreamReader(tr.GetResponseStream(), Encoding.UTF8)) {
                var tokObj = js.Deserialize<Dictionary<string, object>>(tsr.ReadToEnd());
                accessToken = GetDictStringCaseInsensitive(tokObj, "access_token");
            }
            if (string.IsNullOrEmpty(accessToken)) {
                diagMsg = "Dell TechDirect OAuth2-Token konnte nicht bezogen werden. Bitte ClientId/Secret prüfen.";
                return false;
            }

            var wReq = (HttpWebRequest)WebRequest.Create("https://apigtwb2c.us.dell.com/PROD/sbil/eapi/v5/asset-entitlements?servicetags=" + Uri.EscapeDataString(serial.Trim()));
            wReq.Method = "GET";
            wReq.Accept = "application/json";
            wReq.Headers.Add("Authorization", "Bearer " + accessToken);
            wReq.Timeout = 7000;
            using (var wr = (HttpWebResponse)wReq.GetResponse())
            using (var wsr = new StreamReader(wr.GetResponseStream(), Encoding.UTF8)) {
                object parsed = js.DeserializeObject(wsr.ReadToEnd());
                object[] assets = parsed as object[];
                if (assets != null && assets.Length > 0) {
                    var asset = assets[0] as Dictionary<string, object>;
                    if (asset != null) {
                        string shipDt = NormalizeIsoDateOnly(GetDictStringCaseInsensitive(asset, "shipDate"));
                        if (!string.IsNullOrEmpty(shipDt) && shipDt.Length >= 4) {
                            shipYear = shipDt.Substring(0, 4);
                            wStart = shipDt;
                        }
                        object[] ents = GetDictObjectCaseInsensitive(asset, "entitlements") as object[];
                        if (ents != null) {
                            foreach (object eo in ents) {
                                var ed = eo as Dictionary<string, object>;
                                if (ed == null) continue;
                                string eEnd = NormalizeIsoDateOnly(GetDictStringCaseInsensitive(ed, "endDate"));
                                string eStart = NormalizeIsoDateOnly(GetDictStringCaseInsensitive(ed, "startDate"));
                                string eDesc = GetDictStringCaseInsensitive(ed, "serviceLevelDescription", "entitlementType");
                                if (!string.IsNullOrEmpty(eStart) && (string.IsNullOrEmpty(wStart) || string.CompareOrdinal(eStart, wStart) < 0)) wStart = eStart;
                                if (!string.IsNullOrEmpty(eEnd) && (string.IsNullOrEmpty(wEnd) || string.CompareOrdinal(eEnd, wEnd) > 0)) {
                                    wEnd = eEnd;
                                    if (!string.IsNullOrEmpty(eDesc)) wType = eDesc;
                                }
                            }
                        }
                        if (!string.IsNullOrEmpty(wEnd)) {
                            if (string.IsNullOrEmpty(wType)) wType = "Dell Service Entitlement";
                            diagMsg = "Dell Service-Tag erfolgreich über Dell TechDirect API abgefragt.";
                            return true;
                        }
                    }
                }
            }
            diagMsg = "Dell TechDirect lieferte keine Entitlements für Service-Tag '" + serial.Trim() + "'.";
        } catch (Exception exDell) {
            diagMsg = "Dell TechDirect API-Fehler: " + exDell.Message;
        }
        return false;
    }

    private static DateTime GetMondayOfWorkWeek(int year, int week) {
        if (week < 1) week = 1;
        if (week > 53) week = 53;
        DateTime jan4 = new DateTime(year, 1, 4);
        int dow = (int)jan4.DayOfWeek;
        int isoDow = (dow == 0) ? 7 : dow;
        DateTime week1Mon = jan4.AddDays(1 - isoDow);
        return week1Mon.AddDays((week - 1) * 7);
    }

    private static bool TryDecodeHpSerialWarrantyBaseline(string serial, string vendor, string model, string sku, string hintYearStr, out string wStart, out string wEnd, out string wType, out string mfgYear, out string detailMsg) {
        wStart = "";
        wEnd = "";
        wType = "";
        mfgYear = "";
        detailMsg = "";
        if (string.IsNullOrWhiteSpace(serial)) return false;

        string sn = Regex.Replace(serial.Trim().ToUpperInvariant(), @"[\s\-]+", "");
        if (sn.Length != 10 || sn == "0123456789" || sn == "1234567890" || sn == "0000000000") return false;

        var mHp = Regex.Match(sn, @"^[A-Z0-9]{3}(\d)(0[1-9]|[1-4]\d|5[0-3])[A-Z0-9]{4}$");
        if (!mHp.Success) return false;

        int yDigit = mHp.Groups[1].Value[0] - '0';
        int week = 1;
        int.TryParse(mHp.Groups[2].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out week);

        int curDecade = (DateTime.Today.Year / 10) * 10;
        int candYear = curDecade + yDigit;
        if (GetMondayOfWorkWeek(candYear, week) > DateTime.Today.AddDays(14)) {
            candYear -= 10;
        }

        int hintYr = 0;
        if (!string.IsNullOrEmpty(hintYearStr) && int.TryParse(hintYearStr.Trim(), out hintYr) && hintYr >= 2010 && hintYr <= DateTime.Today.Year + 1) {
            int altPrev = candYear - 10;
            int altNext = candYear + 10;
            if (altPrev >= 2010 && Math.Abs(altPrev - hintYr) + 1 < Math.Abs(candYear - hintYr)) {
                candYear = altPrev;
            } else if (GetMondayOfWorkWeek(altNext, week) <= DateTime.Today.AddDays(14) && Math.Abs(altNext - hintYr) < Math.Abs(candYear - hintYr)) {
                candYear = altNext;
            }
        }

        if (candYear < 2010 || candYear > DateTime.Today.Year + 1) return false;

        DateTime startDt = GetMondayOfWorkWeek(candYear, week);
        string uAll = ((vendor ?? "") + " " + (model ?? "") + " " + (sku ?? "")).ToUpperInvariant();
        bool isHpe = (vendor ?? "").ToUpperInvariant().Contains("HPE") || uAll.Contains("ENTERPRISE") || uAll.Contains("PROLIANT") || uAll.Contains("SYNERGY") || uAll.Contains("ALLETRA") || uAll.Contains("NIMBLE") || uAll.Contains("MSA ");

        int baseYears = 1;
        if (isHpe ||
            uAll.Contains("ELITEBOOK") ||
            uAll.Contains("ELITEDESK") ||
            uAll.Contains("ELITE MINI") ||
            uAll.Contains("ELITE SFF") ||
            uAll.Contains("ELITE TOWER") ||
            uAll.Contains("ELITEONE") ||
            uAll.Contains("ZBOOK") ||
            uAll.Contains("DRAGONFLY") ||
            uAll.Contains("FIREFLY") ||
            uAll.Contains("FURY") ||
            uAll.Contains("WORKSTATION") ||
            Regex.IsMatch(uAll, @"\bZ[12468]\b")) {
            baseYears = 3;
        }

        DateTime endDt = startDt.AddYears(baseYears);
        wStart = startDt.ToString("yyyy-MM-dd");
        wEnd = endDt.ToString("yyyy-MM-dd");
        mfgYear = candYear.ToString(CultureInfo.InvariantCulture);
        wType = string.Format("{0} Werks-Richtwert aus SN (KW {1:D2}/{2}, {3}J. Basis)", isHpe ? "HPE" : "HP", week, candYear, baseYears);
        detailMsg = string.Format("Fertigungswoche aus {0}-Seriennummer '{1}' ermittelt: KW {2:D2}/{3} ({4}). Da {0} öffentliche Abfragen per reCAPTCHA schützt, wurde die {5}-jährige Werks-Basisgarantie berechnet (bei CarePacks bitte kurz per Hersteller-Link abgleichen).",
            isHpe ? "HPE" : "HP", sn, week, candYear, startDt.ToString("dd.MM.yyyy"), baseYears);
        return true;
    }

    private static bool TryDecodeSupermicroSerialWarrantyBaseline(string serial, string hintYearStr, out string wStart, out string wEnd, out string wType, out string mfgYear, out string detailMsg) {
        wStart = "";
        wEnd = "";
        wType = "";
        mfgYear = "";
        detailMsg = "";
        if (string.IsNullOrWhiteSpace(serial)) return false;

        string sn = Regex.Replace(serial.Trim().ToUpperInvariant(), @"[\s\-]+", "");
        if (sn.Length < 8 || sn == "0123456789" || sn == "123456789" || sn == "1234567890") return false;

        var mBoard = Regex.Match(sn, @"^(?:ZM|VM|NM|OM|SM|MM)(\d{2})([1-9ONDABC])[A-Z0-9]{3,}$");
        if (mBoard.Success) {
            int yy = 0;
            int.TryParse(mBoard.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out yy);
            int fullYr = 2000 + yy;
            char mCh = mBoard.Groups[2].Value[0];
            int month = 1;
            if (mCh >= '1' && mCh <= '9') month = mCh - '0';
            else if (mCh == 'O' || mCh == 'A') month = 10;
            else if (mCh == 'N' || mCh == 'B') month = 11;
            else if (mCh == 'D' || mCh == 'C') month = 12;

            if (fullYr >= 2011 && fullYr <= DateTime.Today.Year + 1) {
                DateTime startDt = new DateTime(fullYr, month, 1);
                if (startDt <= DateTime.Today.AddDays(31)) {
                    DateTime endDt = startDt.AddYears(3);
                    wStart = startDt.ToString("yyyy-MM-dd");
                    wEnd = endDt.ToString("yyyy-MM-dd");
                    mfgYear = fullYr.ToString(CultureInfo.InvariantCulture);
                    wType = string.Format("Supermicro Werks-Richtwert aus Board-SN ({0:D2}/{1}, 3J. Hardware)", month, fullYr);
                    detailMsg = string.Format("Fertigungsmonat aus Supermicro Mainboard-Seriennummer '{0}' decodiert: {1:D2}/{2}. Da Supermicro keine öffentliche Garantie-API anbietet, wurde die 3-jährige Werksgarantie ab Fertigung berechnet.", sn, month, fullYr);
                    return true;
                }
            }
        }

        var mSys = Regex.Match(sn, @"^[CS][A-Z0-9]{3,6}([A-HJ-NP-T])(0[1-9]|[1-4]\d|5[0-3])[A-Z0-9]{4,}$");
        if (mSys.Success) {
            const string smYearLetters = "ABCDEFGHJKLMNPQRST";
            char yLet = mSys.Groups[1].Value[0];
            int idx = smYearLetters.IndexOf(yLet);
            int week = 1;
            int.TryParse(mSys.Groups[2].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out week);
            if (idx >= 0) {
                int fullYr = 2011 + idx;
                DateTime startDt = GetMondayOfWorkWeek(fullYr, week);
                int hintYr = 0;
                bool hintOk = true;
                if (!string.IsNullOrEmpty(hintYearStr) && int.TryParse(hintYearStr.Trim(), out hintYr) && hintYr >= 2011) {
                    hintOk = Math.Abs(fullYr - hintYr) <= 4;
                }
                if (hintOk && startDt <= DateTime.Today.AddDays(14)) {
                    DateTime endDt = startDt.AddYears(3);
                    wStart = startDt.ToString("yyyy-MM-dd");
                    wEnd = endDt.ToString("yyyy-MM-dd");
                    mfgYear = fullYr.ToString(CultureInfo.InvariantCulture);
                    wType = string.Format("Supermicro Werks-Richtwert aus System-SN (KW {0:D2}/{1}, 3J. Hardware)", week, fullYr);
                    detailMsg = string.Format("Fertigungswoche aus Supermicro System-Seriennummer '{0}' decodiert: KW {1:D2}/{2}. 3-jährige Supermicro Hardware-Werksgarantie berechnet.", sn, week, fullYr);
                    return true;
                }
            }
        }

        return false;
    }

    void Page_Load(object sender, EventArgs e) {
        Response.ContentType = "application/json; charset=utf-8";
        Response.TrySkipIisCustomErrors = true;
        Response.AddHeader("Cache-Control", "no-store, no-cache, must-revalidate");
        if (Request.ContentLength > 4 * 1024 * 1024) {
            Response.StatusCode = 413;
            Response.Write("{\"status\":\"error\",\"message\":\"Request payload too large\"}");
            return;
        }
        var js = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
        string connStr = GetConnectionString();

        // =========================================================================
        // TÜR 0d: Docker-Stack-Policies (Kritisch / Gesperrt) (STRENG AUTHELIA-2FA GESCHÜTZT)
        // =========================================================================
        if (Request.QueryString["docker_policies_api"] == "1" ||
            Request.QueryString["docker_policy_save"] == "1") {

            if (Request.QueryString["docker_policy_save"] == "1" && !IsAllowedStateMutationRequest(Request)) {
                Response.StatusCode = 405;
                Response.Write("{\"status\":\"error\",\"message\":\"POST required (same-origin)\"}");
                return;
            }

            string dkUser = ResolveAutheliaUsername(Request);
            if (string.IsNullOrEmpty(dkUser)) {
                Response.StatusCode = 401;
                Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Authelia 2FA login required\"}");
                return;
            }

            Dictionary<string, object> dkPayload = null;
            try {
                Request.InputStream.Position = 0;
                using (var dkSr = new StreamReader(Request.InputStream, Encoding.UTF8)) {
                    string dkRaw = dkSr.ReadToEnd();
                    if (!string.IsNullOrWhiteSpace(dkRaw) && dkRaw.TrimStart().StartsWith("{")) {
                        dkPayload = js.Deserialize<Dictionary<string, object>>(dkRaw);
                    }
                }
            } catch {}

            try {
                using (var dkConn = new SQLiteConnection(connStr)) {
                    dkConn.Open();
                    EnsureDockerStackPoliciesSchema(dkConn);

                    string reqHost = (Request["host"] ?? GetDictString(dkPayload, "host")).Trim().ToUpperInvariant();
                    if (Request.QueryString["docker_policies_api"] == "1") {
                        var allPolicies = ReadAllDockerStackPoliciesByHost(dkConn);
                        if (!string.IsNullOrEmpty(reqHost)) {
                            Dictionary<string, Dictionary<string, object>> hostMap;
                            if (!allPolicies.TryGetValue(reqHost, out hostMap)) {
                                hostMap = new Dictionary<string, Dictionary<string, object>>(StringComparer.OrdinalIgnoreCase);
                            }
                            Response.Write(js.Serialize(new Dictionary<string, object> {
                                { "status", "ok" },
                                { "host", reqHost },
                                { "policies", hostMap }
                            }));
                        } else {
                            Response.Write(js.Serialize(new Dictionary<string, object> {
                                { "status", "ok" },
                                { "policiesByHost", allPolicies }
                            }));
                        }
                        return;
                    }

                    // docker_policy_save == "1"
                    string reqStackId = (Request["stackId"] ?? GetDictString(dkPayload, "stackId")).Trim().ToLowerInvariant();
                    string reqStackName = (Request["stackName"] ?? GetDictString(dkPayload, "stackName")).Trim();
                    if (reqStackName.Length > 80) reqStackName = reqStackName.Substring(0, 80);

                    if (string.IsNullOrEmpty(reqHost) || !Regex.IsMatch(reqHost, @"^[A-Z0-9][A-Z0-9\-_\.]{0,62}$") ||
                        string.IsNullOrEmpty(reqStackId) || !Regex.IsMatch(reqStackId, @"^(?:[0-9a-f]{16}|(?:ct|vm)app_\d{1,9}|(?:ct|vm)_\d{1,9}_[0-9a-f]{16})$")) {
                        Response.StatusCode = 400;
                        Response.Write("{\"status\":\"error\",\"message\":\"Ungueltiger Host oder StackId.\"}");
                        return;
                    }

                    string critRaw = (Request["isCritical"] ?? GetDictString(dkPayload, "isCritical")).Trim().ToLowerInvariant();
                    string lockRaw = (Request["isLocked"] ?? GetDictString(dkPayload, "isLocked")).Trim().ToLowerInvariant();
                    int isCritVal = (critRaw == "1" || critRaw == "true") ? 1 : 0;
                    int isLockVal = (lockRaw == "1" || lockRaw == "true") ? 1 : 0;
                    string dkNow = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.InvariantCulture);

                    using (var upPol = new SQLiteCommand(@"
INSERT INTO DockerStackPolicies (Host, StackId, StackName, IsCritical, IsLocked, UpdatedAt, UpdatedBy)
VALUES (@h, @sid, @sname, @crit, @lck, @now, @by)
ON CONFLICT(Host, StackId) DO UPDATE SET
    StackName = CASE WHEN @sname <> '' THEN @sname ELSE StackName END,
    IsCritical = @crit,
    IsLocked = @lck,
    UpdatedAt = @now,
    UpdatedBy = @by", dkConn)) {
                        upPol.Parameters.AddWithValue("@h", reqHost);
                        upPol.Parameters.AddWithValue("@sid", reqStackId);
                        upPol.Parameters.AddWithValue("@sname", reqStackName);
                        upPol.Parameters.AddWithValue("@crit", isCritVal);
                        upPol.Parameters.AddWithValue("@lck", isLockVal);
                        upPol.Parameters.AddWithValue("@now", dkNow);
                        upPol.Parameters.AddWithValue("@by", dkUser);
                        upPol.ExecuteNonQuery();
                    }

                    string dispName = !string.IsNullOrEmpty(reqStackName) ? reqStackName : (reqStackId.Length > 8 ? reqStackId.Substring(0, 8) : reqStackId);
                    string flagsDesc = (isLockVal != 0 && isCritVal != 0)
                        ? "gesperrt + kritisch"
                        : (isLockVal != 0 ? "gesperrt" : (isCritVal != 0 ? "als kritisch markiert" : "Freigabe normal (nicht gesperrt/nicht kritisch)"));
                    try {
                        AppendNotificationHistoryLine(dkConn, reqHost, "\uD83D\uDC33 Docker-Stack-Policy '" + dispName + "': " + flagsDesc, dkUser);
                    } catch {}

                    var refreshedAll = ReadAllDockerStackPoliciesByHost(dkConn);
                    Dictionary<string, Dictionary<string, object>> refreshedHost;
                    if (!refreshedAll.TryGetValue(reqHost, out refreshedHost)) {
                        refreshedHost = new Dictionary<string, Dictionary<string, object>>(StringComparer.OrdinalIgnoreCase);
                    }
                    Response.Write(js.Serialize(new Dictionary<string, object> {
                        { "status", "ok" },
                        { "host", reqHost },
                        { "stackId", reqStackId },
                        { "isCritical", isCritVal != 0 },
                        { "isLocked", isLockVal != 0 },
                        { "policies", refreshedHost }
                    }));
                    return;
                }
            } catch {
                Response.StatusCode = 500;
                Response.Write("{\"status\":\"error\",\"message\":\"Interner Fehler beim Speichern der Docker-Policy.\"}");
                return;
            }
        }

        // =========================================================================
        // TÜR 0s: Hardware-Spezifikationen & Garantie-Verwaltung (STRENG AUTHELIA-2FA GESCHÜTZT)
        // =========================================================================
        if (Request.QueryString["specs_api"] == "1" ||
            Request.QueryString["specs_lookup"] == "1" ||
            Request.QueryString["specs_save"] == "1") {

            if ((Request.QueryString["specs_save"] == "1" || Request.QueryString["specs_lookup"] == "1") && !IsAllowedStateMutationRequest(Request)) {
                Response.StatusCode = 405;
                Response.Write("{\"status\":\"error\",\"message\":\"POST required (same-origin)\"}");
                return;
            }

            string spUser = ResolveAutheliaUsername(Request);
            if (string.IsNullOrEmpty(spUser)) {
                Response.StatusCode = 401;
                Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Authelia 2FA login required\"}");
                return;
            }

            Dictionary<string, object> spPayload = null;
            try {
                Request.InputStream.Position = 0;
                using (var spSr = new StreamReader(Request.InputStream, Encoding.UTF8)) {
                    string spRaw = spSr.ReadToEnd();
                    if (!string.IsNullOrWhiteSpace(spRaw)) {
                        spPayload = js.Deserialize<Dictionary<string, object>>(spRaw);
                    }
                }
            } catch {}

            try {
                using (var spConn = new SQLiteConnection(connStr)) {
                    spConn.Open();
                    EnsureHardwareWarrantySchema(spConn);

                    string reqHost = (Request["host"] ?? GetDictString(spPayload, "host")).Trim().ToUpperInvariant();
                    string spNow = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss");

                    if (Request.QueryString["specs_api"] == "1") {
                        var allMap = ReadAllHardwareWarranties(spConn);
                        if (!string.IsNullOrEmpty(reqHost)) {
                            Dictionary<string, object> single;
                            allMap.TryGetValue(reqHost, out single);
                            Response.Write(js.Serialize(new Dictionary<string, object> {
                                { "status", "ok" },
                                { "host", reqHost },
                                { "warranty", single }
                            }));
                        } else {
                            Response.Write(js.Serialize(new Dictionary<string, object> {
                                { "status", "ok" },
                                { "warranties", allMap }
                            }));
                        }
                        return;
                    }

                    if (Request.QueryString["specs_save"] == "1") {
                        if (string.IsNullOrEmpty(reqHost) || reqHost.Contains("$")) {
                            Response.StatusCode = 400;
                            Response.Write("{\"status\":\"error\",\"message\":\"Ungültiger Hostname.\"}");
                            return;
                        }

                        string inSerial  = (Request["serialNumber"] ?? GetDictString(spPayload, "serialNumber")).Trim();
                        string inVendor  = (Request["vendor"] ?? GetDictString(spPayload, "vendor")).Trim();
                        string inModel   = (Request["model"] ?? GetDictString(spPayload, "model")).Trim();
                        string inSku     = (Request["sku"] ?? GetDictString(spPayload, "sku")).Trim();
                        string inYear    = (Request["releaseYear"] ?? GetDictString(spPayload, "releaseYear")).Trim();
                        string inWType   = (Request["warrantyType"] ?? GetDictString(spPayload, "warrantyType")).Trim();
                        string inWStart  = NormalizeIsoDateOnly(Request["warrantyStart"] ?? GetDictString(spPayload, "warrantyStart"));
                        string inWEnd    = NormalizeIsoDateOnly(Request["warrantyEnd"] ?? GetDictString(spPayload, "warrantyEnd"));
                        string inNotes   = (Request["notes"] ?? GetDictString(spPayload, "notes")).Trim();
                        string inVirtRaw = (Request["isVirtual"] ?? GetDictString(spPayload, "isVirtual")).Trim().ToLowerInvariant();
                        bool inVirt = (inVirtRaw == "true" || inVirtRaw == "1");

                        if (!string.IsNullOrEmpty(inYear) && !Regex.IsMatch(inYear, @"^\d{4}$")) {
                            var mYr = Regex.Match(inYear, @"\b(20\d{2}|199\d)\b");
                            inYear = mYr.Success ? mYr.Groups[1].Value : "";
                        }

                        int daysRem;
                        string calcStatus = ComputeLiveWarrantyStatus(inVirt, inWEnd, out daysRem);
                        string vendorUrl = inVirt ? "" : BuildVendorWarrantyUrl(inVendor, inSerial, inSku, inModel);

                        using (var upCmd = new SQLiteCommand(@"
INSERT INTO HardwareWarranty (Host, SerialNumber, Vendor, Model, Sku, IsVirtual, ReleaseYear, WarrantyStatus, WarrantyType, WarrantyStart, WarrantyEnd, LookupSource, VendorCheckUrl, Notes, CheckedAt, UpdatedBy)
VALUES (@h, @sn, @v, @m, @sku, @virt, @yr, @st, @wt, @ws, @we, 'manual', @url, @notes, @now, @by)
ON CONFLICT(Host) DO UPDATE SET
    SerialNumber = CASE WHEN @sn <> '' THEN @sn ELSE SerialNumber END,
    Vendor = CASE WHEN @v <> '' THEN @v ELSE Vendor END,
    Model = CASE WHEN @m <> '' THEN @m ELSE Model END,
    Sku = CASE WHEN @sku <> '' THEN @sku ELSE Sku END,
    IsVirtual = @virt,
    ReleaseYear = @yr,
    WarrantyStatus = @st,
    WarrantyType = @wt,
    WarrantyStart = @ws,
    WarrantyEnd = @we,
    LookupSource = 'manual',
    VendorCheckUrl = CASE WHEN @url <> '' THEN @url ELSE VendorCheckUrl END,
    Notes = @notes,
    CheckedAt = @now,
    UpdatedBy = @by
", spConn)) {
                            upCmd.Parameters.AddWithValue("@h", reqHost);
                            upCmd.Parameters.AddWithValue("@sn", inSerial);
                            upCmd.Parameters.AddWithValue("@v", inVendor);
                            upCmd.Parameters.AddWithValue("@m", inModel);
                            upCmd.Parameters.AddWithValue("@sku", inSku);
                            upCmd.Parameters.AddWithValue("@virt", inVirt ? 1 : 0);
                            upCmd.Parameters.AddWithValue("@yr", inYear);
                            upCmd.Parameters.AddWithValue("@st", calcStatus);
                            upCmd.Parameters.AddWithValue("@wt", inWType);
                            upCmd.Parameters.AddWithValue("@ws", inWStart);
                            upCmd.Parameters.AddWithValue("@we", inWEnd);
                            upCmd.Parameters.AddWithValue("@url", vendorUrl);
                            upCmd.Parameters.AddWithValue("@notes", inNotes);
                            upCmd.Parameters.AddWithValue("@now", spNow);
                            upCmd.Parameters.AddWithValue("@by", spUser);
                            upCmd.ExecuteNonQuery();
                        }

                        var updatedMap = ReadAllHardwareWarranties(spConn);
                        Dictionary<string, object> savedEntry;
                        updatedMap.TryGetValue(reqHost, out savedEntry);
                        Response.Write(js.Serialize(new Dictionary<string, object> {
                            { "status", "ok" },
                            { "host", reqHost },
                            { "warranty", savedEntry }
                        }));
                        return;
                    }

                    if (Request.QueryString["specs_lookup"] == "1") {
                        if (string.IsNullOrEmpty(reqHost) || reqHost.Contains("$")) {
                            Response.StatusCode = 400;
                            Response.Write("{\"status\":\"error\",\"message\":\"Ungültiger Hostname.\"}");
                            return;
                        }

                        bool forceRefresh = (Request["force"] == "1") || (GetDictString(spPayload, "force") == "1");
                        var existingMap = ReadAllHardwareWarranties(spConn);
                        Dictionary<string, object> curEntry;
                        existingMap.TryGetValue(reqHost, out curEntry);

                        if (!forceRefresh && curEntry != null) {
                            string curSrc = GetDictString(curEntry, "lookupSource");
                            if (!string.IsNullOrEmpty(curSrc)) {
                                Response.Write(js.Serialize(new Dictionary<string, object> {
                                    { "status", "ok" },
                                    { "cached", true },
                                    { "lookupMode", "cached" },
                                    { "lookupMessage", "Bereits gespeicherte Garantiedaten aus rmm.db geladen." },
                                    { "warranty", curEntry }
                                }));
                                return;
                            }
                        }

                        Dictionary<string, object> hostSys = null;
                        using (var sysCmd = new SQLiteCommand("SELECT SysInfo FROM Clients WHERE UPPER(Host) = @h LIMIT 1", spConn)) {
                            sysCmd.Parameters.AddWithValue("@h", reqHost);
                            string rawSys = sysCmd.ExecuteScalar() as string;
                            if (!string.IsNullOrEmpty(rawSys)) {
                                try { hostSys = js.Deserialize<Dictionary<string, object>>(rawSys); } catch {}
                            }
                        }

                        string reqSerialOverride = (Request["serialNumber"] ?? GetDictString(spPayload, "serialNumber")).Trim();
                        string reqVendorOverride = (Request["vendor"] ?? GetDictString(spPayload, "vendor")).Trim();
                        string reqModelOverride  = (Request["model"] ?? GetDictString(spPayload, "model")).Trim();
                        string reqSkuOverride    = (Request["sku"] ?? GetDictString(spPayload, "sku")).Trim();
                        string reqYearOverride   = (Request["releaseYear"] ?? GetDictString(spPayload, "releaseYear")).Trim();

                        string vendor = !string.IsNullOrEmpty(reqVendorOverride) ? reqVendorOverride : GetDictString(hostSys, "hwVendor");
                        string model  = !string.IsNullOrEmpty(reqModelOverride)  ? reqModelOverride  : GetDictString(hostSys, "hwModel");
                        string sku    = !string.IsNullOrEmpty(reqSkuOverride)    ? reqSkuOverride    : GetDictString(hostSys, "hwSku");
                        string serial = !string.IsNullOrEmpty(reqSerialOverride) ? reqSerialOverride : GetDictString(hostSys, "hwSerial");
                        string yr     = !string.IsNullOrEmpty(reqYearOverride)   ? reqYearOverride   : GetDictString(hostSys, "hwReleaseYear");
                        bool isVirt = false;
                        if (hostSys != null && hostSys.ContainsKey("hwVirtual") && hostSys["hwVirtual"] != null) {
                            string vRaw = hostSys["hwVirtual"].ToString().Trim().ToLowerInvariant();
                            isVirt = (vRaw == "true" || vRaw == "1");
                        }
                        if (curEntry != null) {
                            if (string.IsNullOrEmpty(vendor)) vendor = GetDictString(curEntry, "vendor");
                            if (string.IsNullOrEmpty(model))  model  = GetDictString(curEntry, "model");
                            if (string.IsNullOrEmpty(sku))    sku    = GetDictString(curEntry, "sku");
                            if (string.IsNullOrEmpty(serial)) serial = GetDictString(curEntry, "serialNumber");
                            if (string.IsNullOrEmpty(yr))     yr     = GetDictString(curEntry, "releaseYear");
                            if (!isVirt && curEntry.ContainsKey("isVirtual") && curEntry["isVirtual"] is bool && (bool)curEntry["isVirtual"]) {
                                isVirt = true;
                            }
                        }

                        if (isVirt) {
                            using (var vUp = new SQLiteCommand(@"
INSERT INTO HardwareWarranty (Host, SerialNumber, Vendor, Model, Sku, IsVirtual, ReleaseYear, WarrantyStatus, WarrantyType, WarrantyStart, WarrantyEnd, LookupSource, VendorCheckUrl, Notes, CheckedAt, UpdatedBy)
VALUES (@h, '', @v, @m, '', 1, '', 'virtual', 'Virtuelle Maschine (keine Hardware-Garantie)', '', '', 'virtual', '', '', @now, 'system')
ON CONFLICT(Host) DO UPDATE SET IsVirtual = 1, WarrantyStatus = 'virtual', LookupSource = 'virtual', CheckedAt = @now
", spConn)) {
                                vUp.Parameters.AddWithValue("@h", reqHost);
                                vUp.Parameters.AddWithValue("@v", vendor);
                                vUp.Parameters.AddWithValue("@m", model);
                                vUp.Parameters.AddWithValue("@now", spNow);
                                vUp.ExecuteNonQuery();
                            }
                            var vMap = ReadAllHardwareWarranties(spConn);
                            Dictionary<string, object> vDto;
                            vMap.TryGetValue(reqHost, out vDto);
                            Response.Write(js.Serialize(new Dictionary<string, object> {
                                { "status", "ok" },
                                { "virtualSkipped", true },
                                { "lookupMode", "virtual" },
                                { "lookupMessage", "Virtuelle Maschine erkannt – es wird keine Hardware-Herstellergarantie abgefragt." },
                                { "warranty", vDto }
                            }));
                            return;
                        }

                        if (string.IsNullOrWhiteSpace(serial)) {
                            var curOutMap = ReadAllHardwareWarranties(spConn);
                            Dictionary<string, object> curOutDto;
                            curOutMap.TryGetValue(reqHost, out curOutDto);
                            Response.Write(js.Serialize(new Dictionary<string, object> {
                                { "status", "ok" },
                                { "autoResolved", false },
                                { "snEstimated", false },
                                { "lookupMode", "missing_serial" },
                                { "lookupMessage", "Für diesen Host liegt noch keine Seriennummer vor (erfordert crmm-agent v3.0.4.5+ oder manuelle Eingabe im Feld 'Seriennummer' unten)." },
                                { "warranty", curOutDto }
                            }));
                            return;
                        }

                        string foundStart = "";
                        string foundEnd = "";
                        string foundType = "";
                        string foundShipYear = "";
                        string foundUrl = BuildVendorWarrantyUrl(vendor, serial, sku, model);
                        string newLookupSource = "vendor_portal";
                        string lookupMode = "portal_required";
                        string lookupMessage = "";
                        bool autoResolved = false;
                        bool snEstimated = false;

                        if (!forceRefresh) {
                            using (var snCmd = new SQLiteCommand("SELECT WarrantyStart, WarrantyEnd, WarrantyType, ReleaseYear, VendorCheckUrl, LookupSource FROM HardwareWarranty WHERE UPPER(SerialNumber) = UPPER(@sn) AND WarrantyEnd <> '' LIMIT 1", spConn)) {
                                snCmd.Parameters.AddWithValue("@sn", serial);
                                using (var rSn = snCmd.ExecuteReader()) {
                                    if (rSn.Read()) {
                                        foundStart = rSn["WarrantyStart"] as string ?? "";
                                        foundEnd = rSn["WarrantyEnd"] as string ?? "";
                                        foundType = rSn["WarrantyType"] as string ?? "";
                                        foundShipYear = rSn["ReleaseYear"] as string ?? "";
                                        string cachedUrl = rSn["VendorCheckUrl"] as string ?? "";
                                        if (!string.IsNullOrEmpty(cachedUrl)) foundUrl = cachedUrl;
                                        string prevSrc = rSn["LookupSource"] as string ?? "";
                                        newLookupSource = (prevSrc == "sn_estimated") ? "sn_estimated" : "cached_serial";
                                        snEstimated = (prevSrc == "sn_estimated");
                                        autoResolved = !snEstimated;
                                        lookupMode = snEstimated ? "sn_estimated" : "cached";
                                        lookupMessage = "Garantiedaten zu Seriennummer '" + serial + "' aus lokaler Datenbank übernommen.";
                                    }
                                }
                            }
                        }

                        if (!autoResolved && !snEstimated) {
                            string vUpStr = (vendor ?? "").ToUpperInvariant();
                            string mUpStr = (model ?? "").ToUpperInvariant();

                            if (vUpStr.Contains("LENOVO")) {
                                string lenUrl;
                                string lenDiag;
                                if (TryQueryLenovoWarrantyOnline(serial, sku, model, js, out foundStart, out foundEnd, out foundType, out foundShipYear, out lenUrl, out lenDiag)) {
                                    if (!string.IsNullOrEmpty(lenUrl)) foundUrl = lenUrl;
                                    newLookupSource = "auto_lenovo";
                                    autoResolved = true;
                                    lookupMode = "api";
                                    lookupMessage = lenDiag;
                                } else {
                                    if (!string.IsNullOrEmpty(lenUrl)) foundUrl = lenUrl;
                                    lookupMode = "portal_required";
                                    lookupMessage = lenDiag;
                                }
                            } else if (vUpStr.Contains("DELL")) {
                                bool dellApiCfg;
                                string dellDiag;
                                if (TryQueryDellWarrantyOnline(serial, js, out foundStart, out foundEnd, out foundType, out foundShipYear, out dellApiCfg, out dellDiag)) {
                                    newLookupSource = "auto_dell";
                                    autoResolved = true;
                                    lookupMode = "api";
                                    lookupMessage = dellDiag;
                                } else {
                                    lookupMode = "portal_required";
                                    lookupMessage = dellDiag;
                                }
                            } else if (vUpStr == "HP" || vUpStr == "HPE" || vUpStr.Contains("HEWLETT") || mUpStr.Contains("PROLIANT") || mUpStr.Contains("ELITEBOOK") || mUpStr.Contains("PROBOOK") || mUpStr.Contains("ELITEDESK") || mUpStr.Contains("PRODESK") || mUpStr.Contains("ZBOOK")) {
                                string hpDiag;
                                if (TryDecodeHpSerialWarrantyBaseline(serial, vendor, model, sku, yr, out foundStart, out foundEnd, out foundType, out foundShipYear, out hpDiag)) {
                                    newLookupSource = "sn_estimated";
                                    snEstimated = true;
                                    lookupMode = "sn_estimated";
                                    lookupMessage = hpDiag;
                                } else {
                                    lookupMode = "portal_required";
                                    lookupMessage = "HP schützt öffentliche Online-Garantieabfragen durch reCAPTCHA, und die Seriennummer '" + serial + "' entspricht keinem 10-stelligen HP-Standardcode. Bitte per 1-Klick-Button beim Hersteller prüfen.";
                                }
                            } else if (vUpStr.Contains("SUPERMICRO") || Regex.IsMatch(serial.Trim(), @"^(?:ZM|VM|NM|OM|SM|MM)\d{2}", RegexOptions.IgnoreCase)) {
                                if (string.IsNullOrEmpty(vendor) || vendor == "Unbekannt") vendor = "Supermicro";
                                if (string.IsNullOrEmpty(foundUrl)) foundUrl = BuildVendorWarrantyUrl(vendor, serial, sku, model);
                                string smDiag;
                                if (TryDecodeSupermicroSerialWarrantyBaseline(serial, yr, out foundStart, out foundEnd, out foundType, out foundShipYear, out smDiag)) {
                                    newLookupSource = "sn_estimated";
                                    snEstimated = true;
                                    lookupMode = "sn_estimated";
                                    lookupMessage = smDiag;
                                } else {
                                    lookupMode = "portal_required";
                                    lookupMessage = "Supermicro stellt keine öffentliche Garantie-API bereit und die Seriennummer '" + serial + "' enthielt keinen decodierbaren Fertigungscode (z.B. Board-SN ZM/VM... oder System-SN). Bitte im RMA-Portal oder auf dem Lieferschein prüfen und unten einmalig speichern.";
                                }
                            } else if (vUpStr.Contains("WORTMANN") || vUpStr.Contains("TERRA") || mUpStr.Contains("TERRA")) {
                                lookupMode = "portal_required";
                                lookupMessage = "Wortmann TERRA stellt keine öffentliche JSON-API bereit. Über den Direkt-Button unten öffnest du direkt die vorausgefüllte TERRA-Seriennummernsuche für '" + serial + "'.";
                            } else {
                                lookupMode = "portal_required";
                                lookupMessage = "Für Hersteller '" + (!string.IsNullOrEmpty(vendor) ? vendor : "Unbekannt") + "' existiert keine offene Online-Garantie-API ohne Login/CAPTCHA. Bitte den Direkt-Link zum Herstellerportal nutzen und das Ablaufdatum unten einmalig speichern.";
                            }
                        }

                        bool preserveManual = false;
                        if (curEntry != null && !autoResolved) {
                            string prevSrc = GetDictString(curEntry, "lookupSource");
                            string prevEnd = GetDictString(curEntry, "warrantyEnd");
                            if (string.Equals(prevSrc, "manual", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(prevEnd)) {
                                preserveManual = true;
                                if (snEstimated) {
                                    lookupMessage = lookupMessage + " (Dein manuell gepflegtes Ablaufdatum " + prevEnd + " blieb geschützt erhalten.)";
                                }
                            }
                        }

                        string finalYear = !string.IsNullOrEmpty(foundShipYear) ? foundShipYear : yr;
                        int remDays;
                        string liveSt = ComputeLiveWarrantyStatus(false, foundEnd, out remDays);

                        using (var lUp = new SQLiteCommand(@"
INSERT INTO HardwareWarranty (Host, SerialNumber, Vendor, Model, Sku, IsVirtual, ReleaseYear, WarrantyStatus, WarrantyType, WarrantyStart, WarrantyEnd, LookupSource, VendorCheckUrl, Notes, CheckedAt, UpdatedBy)
VALUES (@h, @sn, @v, @m, @sku, 0, @yr, @st, @wt, @ws, @we, @src, @url, '', @now, @by)
ON CONFLICT(Host) DO UPDATE SET
    SerialNumber = CASE WHEN @sn <> '' THEN @sn ELSE SerialNumber END,
    Vendor = CASE WHEN @v <> '' THEN @v ELSE Vendor END,
    Model = CASE WHEN @m <> '' THEN @m ELSE Model END,
    Sku = CASE WHEN @sku <> '' THEN @sku ELSE Sku END,
    IsVirtual = 0,
    ReleaseYear = CASE WHEN @yr <> '' AND (@preserveManual = 0 OR ReleaseYear = '') THEN @yr ELSE ReleaseYear END,
    WarrantyStatus = CASE WHEN @preserveManual = 0 AND @we <> '' THEN @st ELSE WarrantyStatus END,
    WarrantyType = CASE WHEN @preserveManual = 0 AND @wt <> '' THEN @wt ELSE WarrantyType END,
    WarrantyStart = CASE WHEN @preserveManual = 0 AND @ws <> '' THEN @ws ELSE WarrantyStart END,
    WarrantyEnd = CASE WHEN @preserveManual = 0 AND @we <> '' THEN @we ELSE WarrantyEnd END,
    LookupSource = CASE WHEN @preserveManual = 1 THEN 'manual' ELSE @src END,
    VendorCheckUrl = CASE WHEN @url <> '' THEN @url ELSE VendorCheckUrl END,
    CheckedAt = @now,
    UpdatedBy = CASE WHEN @preserveManual = 1 THEN UpdatedBy ELSE @by END
", spConn)) {
                            lUp.Parameters.AddWithValue("@h", reqHost);
                            lUp.Parameters.AddWithValue("@sn", serial);
                            lUp.Parameters.AddWithValue("@v", vendor);
                            lUp.Parameters.AddWithValue("@m", model);
                            lUp.Parameters.AddWithValue("@sku", sku);
                            lUp.Parameters.AddWithValue("@yr", finalYear);
                            lUp.Parameters.AddWithValue("@st", liveSt);
                            lUp.Parameters.AddWithValue("@wt", foundType);
                            lUp.Parameters.AddWithValue("@ws", foundStart);
                            lUp.Parameters.AddWithValue("@we", foundEnd);
                            lUp.Parameters.AddWithValue("@src", newLookupSource);
                            lUp.Parameters.AddWithValue("@url", foundUrl);
                            lUp.Parameters.AddWithValue("@now", spNow);
                            lUp.Parameters.AddWithValue("@by", spUser);
                            lUp.Parameters.AddWithValue("@preserveManual", preserveManual ? 1 : 0);
                            lUp.ExecuteNonQuery();
                        }

                        var outMap = ReadAllHardwareWarranties(spConn);
                        Dictionary<string, object> outEntry;
                        outMap.TryGetValue(reqHost, out outEntry);
                        Response.Write(js.Serialize(new Dictionary<string, object> {
                            { "status", "ok" },
                            { "autoResolved", autoResolved },
                            { "snEstimated", snEstimated },
                            { "lookupMode", lookupMode },
                            { "lookupMessage", lookupMessage },
                            { "warranty", outEntry }
                        }));
                        return;
                    }
                }
            } catch (Exception ex) {
                Response.StatusCode = 500;
                Response.Write("{\"status\":\"error\",\"message\":\"" + ex.Message.Replace("\"", "'") + "\"}");
                return;
            }
        }

        // =========================================================================
        // TÜR 0: Standort-, Host-Zuordnungs- & RustDesk-Mail-Verwaltung (STRENG AUTHELIA-2FA GESCHÜTZT)
        // =========================================================================
        if (Request.QueryString["locations_api"] == "1" ||
            Request.QueryString["locations_save"] == "1" ||
            Request.QueryString["locations_delete"] == "1" ||
            Request.QueryString["host_location"] == "1" ||
            Request.QueryString["update_hold_save"] == "1" ||
            Request.QueryString["smtp_save"] == "1" ||
            Request.QueryString["smtp_test"] == "1" ||
            Request.QueryString["cve_config_save"] == "1" ||
            Request.QueryString["cve_config_test"] == "1" ||
            Request.QueryString["site_deps_save"] == "1" ||
            Request.QueryString["site_deps_delete"] == "1" ||
            Request.QueryString["site_deps_enforce"] == "1" ||
            Request.QueryString["repo_pkg_queue"] == "1" ||
            Request.QueryString["rd_notify_send"] == "1" ||
            Request.QueryString["security_status"] == "1" ||
            Request.QueryString["security_action"] == "1" ||
            Request.QueryString["repo_import_status"] == "1" ||
            Request.QueryString["repo_import_settings"] == "1" ||
            Request.QueryString["own_pkg_upload"] == "1" ||
            Request.QueryString["repo_community_search"] == "1") {

            bool lmReadOnly = Request.QueryString["locations_api"] == "1" || Request.QueryString["security_status"] == "1" ||
                              Request.QueryString["repo_import_status"] == "1" || Request.QueryString["repo_community_search"] == "1";
            if (!lmReadOnly && !IsAllowedStateMutationRequest(Request)) {
                Response.StatusCode = 405;
                Response.Write("{\"status\":\"error\",\"message\":\"POST required (same-origin)\"}");
                return;
            }

            string lmUser = ResolveAutheliaUsername(Request);
            if (string.IsNullOrEmpty(lmUser)) {
                Response.StatusCode = 401;
                Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Authelia 2FA login required\"}");
                return;
            }

            if (Request.QueryString["repo_import_status"] == "1") {
                Response.Write(js.Serialize(BuildRepoImportStatusResponse(js, connStr)));
                return;
            }

            if (Request.QueryString["repo_community_search"] == "1") {
                int searchStatus;
                var searchResult = SearchCommunityPackages(Request.QueryString["q"], out searchStatus);
                Response.StatusCode = searchStatus;
                Response.Write(js.Serialize(searchResult));
                return;
            }

            if (Request.QueryString["own_pkg_upload"] == "1") {
                Response.Write(js.Serialize(ReceiveOwnPackageChunk(Request, js, lmUser)));
                return;
            }

            Dictionary<string, object> lmPayload = null;
            try {
                Request.InputStream.Position = 0;
                using (var lmSr = new StreamReader(Request.InputStream, Encoding.UTF8)) {
                    string lmRaw = lmSr.ReadToEnd();
                    if (!string.IsNullOrWhiteSpace(lmRaw)) {
                        lmPayload = js.Deserialize<Dictionary<string, object>>(lmRaw);
                    }
                }
            } catch {}

            if (Request.QueryString["repo_import_settings"] == "1") {
                Response.Write(js.Serialize(SaveRepoImportSettings(lmPayload, js, lmUser)));
                return;
            }

            try {
                using (var lmConn = new SQLiteConnection(connStr)) {
                    lmConn.Open();
                    EnsureLocationsSchemaAndSeed(lmConn);

                    if (Request.QueryString["locations_api"] == "1") {
                        Response.Write(js.Serialize(BuildLocationsApiResponse(lmConn, 0)));
                        return;
                    }

                    if (Request.QueryString["security_status"] == "1") {
                        Response.Write(js.Serialize(BuildSecurityStatusResponse(lmConn, js)));
                        return;
                    }

                    string lmNow = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss");

                    if (Request.QueryString["security_action"] == "1") {
                        EnsureClientsApprovalSchema(lmConn);
                        string secOp = (Request["op"] ?? Request["action"] ?? GetDictString(lmPayload, "op", "action")).Trim().ToLowerInvariant();

                        if (secOp == "approve_host") {
                            string targetH = (Request["host"] ?? GetDictString(lmPayload, "host")).Trim().ToUpperInvariant();
                            if (string.IsNullOrEmpty(targetH) || !Regex.IsMatch(targetH, @"^[A-Z0-9][A-Z0-9\-_\.]{0,62}$")) {
                                Response.StatusCode = 400;
                                Response.Write("{\"status\":\"error\",\"message\":\"Ungültiger Hostname.\"}");
                                return;
                            }
                            using (var aCmd = new SQLiteCommand("UPDATE Clients SET Approved = 1 WHERE UPPER(Host) = @h AND IFNULL(Secret, '') <> ''", lmConn)) {
                                aCmd.Parameters.AddWithValue("@h", targetH);
                                if (aCmd.ExecuteNonQuery() == 0) {
                                    Response.StatusCode = 409;
                                    Response.Write(js.Serialize(new Dictionary<string, object> {
                                        { "status", "error" },
                                        { "message", "Host '" + targetH + "' hat sich noch nicht (neu) gemeldet. Bitte nach dem nächsten Heartbeat freigeben." }
                                    }));
                                    return;
                                }
                            }
                            try { AppendNotificationHistoryLine(lmConn, targetH, "🛡️ Neues Gerät im RMM freigegeben", lmUser); } catch {}
                            var resAppr = BuildSecurityStatusResponse(lmConn, js);
                            resAppr["message"] = "Host '" + targetH + "' wurde freigegeben.";
                            Response.Write(js.Serialize(resAppr));
                            return;
                        }

                        if (secOp == "approve_all") {
                            int approvedCnt = 0;
                            using (var aaCmd = new SQLiteCommand("UPDATE Clients SET Approved = 1 WHERE Approved = 0 AND IFNULL(Secret, '') <> ''", lmConn)) {
                                approvedCnt = aaCmd.ExecuteNonQuery();
                            }
                            var resAll = BuildSecurityStatusResponse(lmConn, js);
                            resAll["approvedCount"] = approvedCnt;
                            resAll["message"] = approvedCnt + " neue(s) Gerät(e) freigegeben.";
                            Response.Write(js.Serialize(resAll));
                            return;
                        }

                        if (secOp == "reject_host") {
                            string rejH = (Request["host"] ?? GetDictString(lmPayload, "host")).Trim().ToUpperInvariant();
                            if (string.IsNullOrEmpty(rejH) || !Regex.IsMatch(rejH, @"^[A-Z0-9][A-Z0-9\-_\.]{0,62}$")) {
                                Response.StatusCode = 400;
                                Response.Write("{\"status\":\"error\",\"message\":\"Ungültiger Hostname.\"}");
                                return;
                            }
                            using (var rTran = lmConn.BeginTransaction()) {
                                foreach (string delSql in new string[] {
                                    "DELETE FROM Clients WHERE UPPER(Host) = @h AND Approved = 0",
                                    "DELETE FROM ClientPackages WHERE UPPER(Host) = @h",
                                    "DELETE FROM ClientUpdates WHERE UPPER(Host) = @h",
                                    "DELETE FROM Jobs WHERE UPPER(Host) = @h"
                                }) {
                                    try {
                                        using (var dCmd = new SQLiteCommand(delSql, lmConn, rTran)) {
                                            dCmd.Parameters.AddWithValue("@h", rejH);
                                            dCmd.ExecuteNonQuery();
                                        }
                                    } catch {}
                                }
                                using (var blCmd = new SQLiteCommand("INSERT OR REPLACE INTO HostLocationOverrides (Host, SiteKey, UpdatedAt, UpdatedBy) VALUES (@h, '__BLACKLIST__', @now, @by)", lmConn, rTran)) {
                                    blCmd.Parameters.AddWithValue("@h", rejH);
                                    blCmd.Parameters.AddWithValue("@now", lmNow);
                                    blCmd.Parameters.AddWithValue("@by", lmUser);
                                    blCmd.ExecuteNonQuery();
                                }
                                rTran.Commit();
                            }
                            InvalidateLocationCache();
                            var resRej = BuildSecurityStatusResponse(lmConn, js);
                            resRej["message"] = "Host '" + rejH + "' abgelehnt und auf die Blacklist gesetzt.";
                            Response.Write(js.Serialize(resRej));
                            return;
                        }

                        if (secOp == "set_kiosk_password") {
                            string newKioskPwd = (Request["newPassword"] ?? Request["password"] ?? GetDictString(lmPayload, "newPassword", "password") ?? "").Trim();
                            if (newKioskPwd.Length < 6 || newKioskPwd.Length > 128) {
                                Response.StatusCode = 400;
                                Response.Write("{\"status\":\"error\",\"message\":\"Das Kiosk-Passwort muss zwischen 6 und 128 Zeichen lang sein.\"}");
                                return;
                            }
                            string spec = BuildSaltedKioskVerifierSpec(newKioskPwd);
                            using (var kUpd = new SQLiteCommand(@"
INSERT INTO RmmSettings (SettingKey, SettingValue, UpdatedAt, UpdatedBy)
VALUES ('kiosk_auth_verifier', @v, @now, @by)
ON CONFLICT(SettingKey) DO UPDATE SET SettingValue = @v, UpdatedAt = @now, UpdatedBy = @by", lmConn)) {
                                kUpd.Parameters.AddWithValue("@v", spec);
                                kUpd.Parameters.AddWithValue("@now", lmNow);
                                kUpd.Parameters.AddWithValue("@by", lmUser);
                                kUpd.ExecuteNonQuery();
                            }
                            InvalidateKioskAuthCache();
                            var resKp = BuildSecurityStatusResponse(lmConn, js);
                            resKp["message"] = "Neues Kiosk-Passwort gespeichert (wird beim nächsten 45s-Heartbeat flottenweit an alle Clients ab v3.0.14 verteilt).";
                            Response.Write(js.Serialize(resKp));
                            return;
                        }

                        if (secOp == "reset_kiosk_password") {
                            using (var kRst = new SQLiteCommand(@"
INSERT INTO RmmSettings (SettingKey, SettingValue, UpdatedAt, UpdatedBy)
VALUES ('kiosk_auth_verifier', 'DEFAULT', @now, @by)
ON CONFLICT(SettingKey) DO UPDATE SET SettingValue = 'DEFAULT', UpdatedAt = @now, UpdatedBy = @by", lmConn)) {
                                kRst.Parameters.AddWithValue("@now", lmNow);
                                kRst.Parameters.AddWithValue("@by", lmUser);
                                kRst.ExecuteNonQuery();
                            }
                            InvalidateKioskAuthCache();
                            var resRst = BuildSecurityStatusResponse(lmConn, js);
                            resRst["message"] = "Kiosk-Passwort auf initialen Standard-Verifier zurückgesetzt.";
                            Response.Write(js.Serialize(resRst));
                            return;
                        }

                        Response.StatusCode = 400;
                        Response.Write("{\"status\":\"error\",\"message\":\"Unbekannte Aktion (op).\"}");
                        return;
                    }

                    if (Request.QueryString["repo_pkg_queue"] == "1") {
                        EnsureCveSchema(lmConn);
                        var rawCandidates = new List<string>();
                        string singlePkg = GetDictString(lmPayload, "packageId");
                        if (!string.IsNullOrWhiteSpace(singlePkg)) rawCandidates.Add(singlePkg);
                        object arrObj;
                        if (lmPayload != null && lmPayload.TryGetValue("packages", out arrObj) && arrObj is System.Collections.IEnumerable && !(arrObj is string)) {
                            foreach (object item in (System.Collections.IEnumerable)arrObj) {
                                if (item != null) rawCandidates.Add(item.ToString());
                            }
                        }

                        var blSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
                            "crmm-agent", "rustdesk-managed",
                            "chocolatey", "cve_scan", "cve-scan", "winupdate_install"
                        };
                        try {
                            string blPath = Server.MapPath("~/App_Data/blacklist.txt");
                            if (File.Exists(blPath)) {
                                foreach (string blLn in File.ReadAllLines(blPath, Encoding.UTF8)) {
                                    int hashIdx = blLn.IndexOf('#');
                                    string cleanBl = (hashIdx >= 0 ? blLn.Substring(0, hashIdx) : blLn).Trim().ToLowerInvariant();
                                    if (!string.IsNullOrEmpty(cleanBl)) blSet.Add(cleanBl);
                                }
                            }
                        } catch {}

                        var autoHostsByPkg = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
                        var autoActionByPkg = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                        var validHostRx = new Regex(@"^[A-Z0-9][A-Z0-9\-_\.]{0,62}$");
                        string topAutoHost = (GetDictString(lmPayload, "host") ?? "").Trim().ToUpperInvariant();
                        string topAutoAct = (GetDictString(lmPayload, "autoDeployAction") ?? "install").Trim().ToLowerInvariant();
                        if (topAutoAct != "upgrade") topAutoAct = "install";

                        object autoArrObj;
                        if (lmPayload != null && lmPayload.TryGetValue("autoDeploy", out autoArrObj) && autoArrObj is System.Collections.IEnumerable && !(autoArrObj is string)) {
                            foreach (object adItem in (System.Collections.IEnumerable)autoArrObj) {
                                var adDict = adItem as Dictionary<string, object>;
                                if (adDict == null) continue;
                                string adPkg = (GetDictString(adDict, "packageId") ?? "").Trim().ToLowerInvariant();
                                string adHost = (GetDictString(adDict, "host") ?? "").Trim().ToUpperInvariant();
                                string adAct = (GetDictString(adDict, "action") ?? "install").Trim().ToLowerInvariant();
                                if (adAct != "upgrade") adAct = "install";
                                if (!string.IsNullOrEmpty(adPkg)) {
                                    if (!rawCandidates.Contains(adPkg)) rawCandidates.Add(adPkg);
                                    autoActionByPkg[adPkg] = adAct;
                                    if (!string.IsNullOrEmpty(adHost) && validHostRx.IsMatch(adHost)) {
                                        HashSet<string> hs;
                                        if (!autoHostsByPkg.TryGetValue(adPkg, out hs)) {
                                            hs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                                            autoHostsByPkg[adPkg] = hs;
                                        }
                                        hs.Add(adHost);
                                    }
                                }
                            }
                        }

                        var acceptedPkgs = new List<string>();
                        var rejectedBlacklisted = new List<string>();
                        var pkgRx = new Regex(@"^[a-z0-9][a-z0-9._\-]{0,99}$");
                        foreach (string cand in rawCandidates) {
                            string p = (cand ?? "").Trim().ToLowerInvariant();
                            if (string.IsNullOrEmpty(p) || !pkgRx.IsMatch(p) || p.StartsWith("kb") || p.EndsWith(".extension")) continue;
                            if (blSet.Contains(p)) {
                                if (!rejectedBlacklisted.Contains(p)) rejectedBlacklisted.Add(p);
                                continue;
                            }
                            if (!acceptedPkgs.Contains(p)) acceptedPkgs.Add(p);
                            if (!string.IsNullOrEmpty(topAutoHost) && validHostRx.IsMatch(topAutoHost)) {
                                HashSet<string> hsTop;
                                if (!autoHostsByPkg.TryGetValue(p, out hsTop)) {
                                    hsTop = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                                    autoHostsByPkg[p] = hsTop;
                                }
                                hsTop.Add(topAutoHost);
                                if (!autoActionByPkg.ContainsKey(p)) autoActionByPkg[p] = topAutoAct;
                            }
                        }

                        if (acceptedPkgs.Count == 0) {
                            Response.StatusCode = 400;
                            string msgRej = rejectedBlacklisted.Count > 0
                                ? ("Paket ist in blacklist.txt gesperrt (toter Download-Link): " + string.Join(", ", rejectedBlacklisted.ToArray()))
                                : "Kein gültiger Chocolatey-Paketname übergeben.";
                            Response.Write(js.Serialize(new Dictionary<string, object> { { "status", "error" }, { "message", msgRej } }));
                            return;
                        }

                        int totalAutoHosts = 0;
                        var notifiedPairSet = new List<KeyValuePair<string, string>>();
                        using (var qTran = lmConn.BeginTransaction()) {
                            foreach (string ap in acceptedPkgs) {
                                var mergedHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                                string effAct = "install";
                                if (autoActionByPkg.ContainsKey(ap)) effAct = autoActionByPkg[ap];

                                using (var prevCmd = new SQLiteCommand("SELECT Status, AutoDeployHosts, AutoDeployAction FROM RepoPackageQueue WHERE LOWER(PackageId) = @p LIMIT 1", lmConn, qTran)) {
                                    prevCmd.Parameters.AddWithValue("@p", ap);
                                    using (var pr = prevCmd.ExecuteReader()) {
                                        if (pr.Read()) {
                                            string prevSt = (pr["Status"] as string ?? "").Trim().ToLowerInvariant();
                                            if (prevSt == "pending" || prevSt == "downloading") {
                                                string prevCsv = pr["AutoDeployHosts"] as string ?? "";
                                                foreach (string ph in prevCsv.Split(new char[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries)) {
                                                    string cleanPh = ph.Trim().ToUpperInvariant();
                                                    if (validHostRx.IsMatch(cleanPh)) mergedHosts.Add(cleanPh);
                                                }
                                                string prevAct = (pr["AutoDeployAction"] as string ?? "").Trim().ToLowerInvariant();
                                                if (!autoActionByPkg.ContainsKey(ap) && (prevAct == "install" || prevAct == "upgrade")) {
                                                    effAct = prevAct;
                                                }
                                            }
                                        }
                                    }
                                }

                                HashSet<string> reqHs;
                                if (autoHostsByPkg.TryGetValue(ap, out reqHs)) {
                                    foreach (string rh in reqHs) {
                                        mergedHosts.Add(rh);
                                        notifiedPairSet.Add(new KeyValuePair<string, string>(rh, ap));
                                    }
                                }
                                totalAutoHosts += mergedHosts.Count;
                                var sortedMerged = new List<string>(mergedHosts);
                                sortedMerged.Sort(StringComparer.OrdinalIgnoreCase);
                                string hostsCsv = string.Join(",", sortedMerged.ToArray());

                                using (var qCmd = new SQLiteCommand(@"
INSERT INTO RepoPackageQueue (PackageId, Source, RequestedBy, RequestedAt, Status, AutoDeployHosts, AutoDeployAction, LastError)
VALUES (@p, 'cve-ui', @by, @at, 'pending', @hosts, @act, '')
ON CONFLICT(PackageId) DO UPDATE SET
    RequestedBy = @by,
    RequestedAt = @at,
    Status = CASE WHEN Status = 'downloading' THEN 'downloading' ELSE 'pending' END,
    AutoDeployHosts = @hosts,
    AutoDeployAction = @act,
    LastError = ''", lmConn, qTran)) {
                                    qCmd.Parameters.AddWithValue("@p", ap);
                                    qCmd.Parameters.AddWithValue("@by", lmUser);
                                    qCmd.Parameters.AddWithValue("@at", lmNow);
                                    qCmd.Parameters.AddWithValue("@hosts", hostsCsv);
                                    qCmd.Parameters.AddWithValue("@act", effAct);
                                    qCmd.ExecuteNonQuery();
                                }
                            }
                            qTran.Commit();
                        }

                        foreach (var kvp in notifiedPairSet) {
                            try {
                                AppendNotificationHistoryLine(lmConn, kvp.Key, "\uD83D\uDCE5\u26A1 Repo-Sync gestartet: Paket '" + kvp.Value + "' wird ins Repo geladen & danach automatisch installiert", lmUser);
                            } catch {}
                        }

                        try {
                            string triggerFile = Server.MapPath("~/App_Data/repo_queue.trigger");
                            File.WriteAllText(triggerFile, DateTime.UtcNow.ToString("o"), new UTF8Encoding(false));
                        } catch {}

                        bool wroteDirect = false;
                        try {
                            string pkgListPath = Server.MapPath("~/App_Data/package-list.txt");
                            if (File.Exists(pkgListPath)) {
                                var existingSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                                foreach (string ln in File.ReadAllLines(pkgListPath, Encoding.UTF8)) {
                                    string t = ln.Trim().ToLowerInvariant();
                                    if (!string.IsNullOrEmpty(t)) existingSet.Add(t);
                                }
                                bool changedFile = false;
                                foreach (string ap in acceptedPkgs) {
                                    if (existingSet.Add(ap)) changedFile = true;
                                }
                                if (changedFile) {
                                    var sortedAll = new List<string>(existingSet);
                                    sortedAll.Sort(StringComparer.OrdinalIgnoreCase);
                                    File.WriteAllLines(pkgListPath, sortedAll.ToArray(), new UTF8Encoding(true));
                                }
                                wroteDirect = true;
                            }
                        } catch {}

                        string okMsg = totalAutoHosts > 0
                            ? ("⚡ Sofort-Sync ausgelöst: " + string.Join(", ", acceptedPkgs.ToArray()) + " wird jetzt auf dem Server ins Repo gepackt und anschliessend vollautomatisch ausgerollt (+ CVE-Nachscan)!")
                            : ("⚡ Sofort-Sync ausgelöst: " + string.Join(", ", acceptedPkgs.ToArray()) + " wird jetzt im Hintergrund auf dem Server heruntergeladen, internalisiert und im Dashboard freigeschaltet!");

                        Response.Write(js.Serialize(new Dictionary<string, object> {
                            { "status", "ok" },
                            { "queued", acceptedPkgs },
                            { "autoDeployCount", totalAutoHosts },
                            { "queuedRepoPackages", ReadPendingRepoPackageQueue(lmConn) },
                            { "writtenDirectToFile", wroteDirect },
                            { "message", okMsg }
                        }));
                        return;
                    }

                    if (Request.QueryString["cve_config_save"] == "1") {
                        string enIn = (GetDictString(lmPayload, "enabled") ?? "true").Trim().ToLowerInvariant();
                        bool cveEn = !(enIn == "0" || enIn == "false");
                        string srvRaw = GetDictString(lmPayload, "serverUrl").Trim();
                        string tokRaw = GetDictString(lmPayload, "apiToken").Trim();
                        string nvdRaw = GetDictString(lmPayload, "nvdApiKey").Trim();
                        string clrNvd = GetDictString(lmPayload, "clearNvdKey").Trim();

                        string normUrl = "";
                        if (!string.IsNullOrEmpty(srvRaw)) {
                            string urlErr;
                            if (!ValidateCveServerUrl(srvRaw, out normUrl, out urlErr)) {
                                Response.StatusCode = 400;
                                Response.Write(js.Serialize(new Dictionary<string, object> {
                                    { "status", "error" },
                                    { "message", urlErr }
                                }));
                                return;
                            }
                        } else if (cveEn) {
                            Response.StatusCode = 400;
                            Response.Write("{\"status\":\"error\",\"message\":\"Bitte die URL des CVE-Docker-Containers angeben (z.B. http://10.x.x.x:8443).\"}");
                            return;
                        }

                        using (var cTran = lmConn.BeginTransaction()) {
                            UpsertRmmSetting(lmConn, cTran, "cve_enabled", cveEn ? "1" : "0", lmNow, lmUser);
                            UpsertRmmSetting(lmConn, cTran, "cve_server_url", normUrl, lmNow, lmUser);
                            if (!string.IsNullOrEmpty(tokRaw)) {
                                UpsertRmmSetting(lmConn, cTran, "cve_api_token_enc", EncryptField(tokRaw), lmNow, lmUser);
                            }
                            if (clrNvd == "1" || clrNvd == "true") {
                                UpsertRmmSetting(lmConn, cTran, "cve_nvd_key_enc", "", lmNow, lmUser);
                            } else if (!string.IsNullOrEmpty(nvdRaw)) {
                                UpsertRmmSetting(lmConn, cTran, "cve_nvd_key_enc", EncryptField(nvdRaw), lmNow, lmUser);
                            }
                            cTran.Commit();
                        }

                        lock (_cveScheduleLock) {
                            _cveLastCheckCacheUtc.Clear();
                        }

                        var outResp = BuildLocationsApiResponse(lmConn, 0);
                        outResp["message"] = "CVE-Server-Einstellungen erfolgreich gespeichert.";
                        Response.Write(js.Serialize(outResp));
                        return;
                    }

                    if (Request.QueryString["cve_config_test"] == "1") {
                        var cfg = LoadCveRuntimeConfig(lmConn);
                        string formUrl = GetDictString(lmPayload, "serverUrl").Trim();
                        string formTok = GetDictString(lmPayload, "apiToken").Trim();
                        string formNvd = GetDictString(lmPayload, "nvdApiKey").Trim();
                        if (!string.IsNullOrEmpty(formUrl)) {
                            string normUrl, urlErr;
                            if (!ValidateCveServerUrl(formUrl, out normUrl, out urlErr)) {
                                Response.StatusCode = 400;
                                Response.Write(js.Serialize(new Dictionary<string, object> { { "status", "error" }, { "message", urlErr } }));
                                return;
                            }
                            cfg.ServerUrl = normUrl;
                        }
                        if (!string.IsNullOrEmpty(formTok)) cfg.ApiToken = formTok;
                        if (!string.IsNullOrEmpty(formNvd)) cfg.NvdApiKey = formNvd;

                        if (string.IsNullOrEmpty(cfg.ServerUrl) || string.IsNullOrEmpty(cfg.ApiToken)) {
                            Response.StatusCode = 400;
                            Response.Write("{\"status\":\"error\",\"message\":\"Server-URL und X-RMM-Token müssen angegeben sein.\"}");
                            return;
                        }

                        try {
                            try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; } catch {}
                            var tReq = (HttpWebRequest)WebRequest.Create(cfg.ServerUrl + "/api/v1/rmm/status");
                            tReq.Method = "GET";
                            tReq.Accept = "application/json";
                            tReq.Headers.Add("X-RMM-Token", cfg.ApiToken);
                            tReq.Timeout = 20000;
                            using (var tResp = (HttpWebResponse)tReq.GetResponse())
                            using (var tSr = new StreamReader(tResp.GetResponseStream(), Encoding.UTF8)) {
                                string rawSt = tSr.ReadToEnd();
                                var stObj = js.Deserialize<Dictionary<string, object>>(rawSt) ?? new Dictionary<string, object>();
                                string ver = GetDictString(stObj, "version");
                                string kevCnt = GetDictString(stObj, "kevCount");
                                string rmmCnt = GetDictString(stObj, "rmmAssetsCount");
                                bool remoteHasNvd = string.Equals(GetDictString(stObj, "hasNvdApiKey"), "true", StringComparison.OrdinalIgnoreCase);
                                bool effHasNvd = remoteHasNvd || !string.IsNullOrWhiteSpace(cfg.NvdApiKey);
                                stObj["hasNvdApiKey"] = effHasNvd;
                                Response.Write(js.Serialize(new Dictionary<string, object> {
                                    { "status", "ok" },
                                    { "message", "Verbindung erfolgreich! InfraCVE v" + ver + " bereit (" + (string.IsNullOrEmpty(kevCnt) ? "0" : kevCnt) + " CISA-KEV Einträge geladen, " + (string.IsNullOrEmpty(rmmCnt) ? "0" : rmmCnt) + " RMM-Hosts erfasst · " + (effHasNvd ? "NVD-API-Key aktiv ✓" : "NVD Public Rate-Limit") + ")." },
                                    { "serverInfo", stObj }
                                }));
                                return;
                            }
                        } catch (Exception exTest) {
                            Response.StatusCode = 502;
                            Response.Write(js.Serialize(new Dictionary<string, object> {
                                { "status", "error" },
                                { "message", "Verbindung zu " + cfg.ServerUrl + " fehlgeschlagen: " + exTest.Message }
                            }));
                            return;
                        }
                    }

                    if (Request.QueryString["smtp_save"] == "1") {
                        string enIn   = (GetDictString(lmPayload, "enabled") ?? "true").Trim().ToLowerInvariant();
                        bool smtpEn   = !(enIn == "0" || enIn == "false");
                        string sHost  = GetDictString(lmPayload, "host").Trim();
                        string sPortS = GetDictString(lmPayload, "port").Trim();
                        string tlsIn  = (GetDictString(lmPayload, "useTls") ?? "true").Trim().ToLowerInvariant();
                        bool smtpTls  = !(tlsIn == "0" || tlsIn == "false");
                        string fMail  = GetDictString(lmPayload, "fromEmail").Trim();
                        string fName  = GetDictString(lmPayload, "fromName").Trim();
                        string sUser  = GetDictString(lmPayload, "username").Trim();
                        string sPass  = GetDictString(lmPayload, "password");

                        if (string.IsNullOrEmpty(sHost)) {
                            Response.StatusCode = 400;
                            Response.Write("{\"status\":\"error\",\"message\":\"SMTP-Server darf nicht leer sein.\"}");
                            return;
                        }
                        int sPort = DefaultSmtpPort;
                        if (!string.IsNullOrEmpty(sPortS) && (!int.TryParse(sPortS, out sPort) || sPort < 1 || sPort > 65535)) {
                            Response.StatusCode = 400;
                            Response.Write("{\"status\":\"error\",\"message\":\"Ungültiger SMTP-Port.\"}");
                            return;
                        }
                        if (!string.IsNullOrEmpty(fMail)) {
                            string invFrom;
                            var chkFrom = NormalizeEmailAddressList(fMail, out invFrom);
                            if (chkFrom.Count != 1) {
                                Response.StatusCode = 400;
                                Response.Write("{\"status\":\"error\",\"message\":\"Ungültige Absender-E-Mail-Adresse.\"}");
                                return;
                            }
                            fMail = chkFrom[0];
                        }

                        using (var sTran = lmConn.BeginTransaction()) {
                            UpsertRmmSetting(lmConn, sTran, "smtp_enabled", smtpEn ? "1" : "0", lmNow, lmUser);
                            UpsertRmmSetting(lmConn, sTran, "smtp_host", sHost, lmNow, lmUser);
                            UpsertRmmSetting(lmConn, sTran, "smtp_port", sPort.ToString(CultureInfo.InvariantCulture), lmNow, lmUser);
                            UpsertRmmSetting(lmConn, sTran, "smtp_tls", smtpTls ? "1" : "0", lmNow, lmUser);
                            UpsertRmmSetting(lmConn, sTran, "smtp_from_email", fMail, lmNow, lmUser);
                            UpsertRmmSetting(lmConn, sTran, "smtp_from_name", fName, lmNow, lmUser);
                            UpsertRmmSetting(lmConn, sTran, "smtp_user", sUser, lmNow, lmUser);
                            if (!string.IsNullOrEmpty(sPass)) {
                                UpsertRmmSetting(lmConn, sTran, "smtp_pass_enc", EncryptField(sPass), lmNow, lmUser);
                            }
                            sTran.Commit();
                        }

                        Response.Write(js.Serialize(BuildLocationsApiResponse(lmConn, 0)));
                        return;
                    }

                    if (Request.QueryString["smtp_test"] == "1") {
                        string toIn = GetDictString(lmPayload, "toEmail").Trim();
                        string invTo;
                        var toList = NormalizeEmailAddressList(toIn, out invTo);
                        if (!string.IsNullOrEmpty(invTo) || toList.Count == 0) {
                            Response.StatusCode = 400;
                            Response.Write("{\"status\":\"error\",\"message\":\"Bitte eine gültige Ziel-E-Mail-Adresse für den Test eingeben.\"}");
                            return;
                        }

                        var cfg = LoadSmtpRuntimeConfig(lmConn);
                        string formHost = GetDictString(lmPayload, "host").Trim();
                        string formPort = GetDictString(lmPayload, "port").Trim();
                        string formFrom = GetDictString(lmPayload, "fromEmail").Trim();
                        string formName = GetDictString(lmPayload, "fromName").Trim();
                        string formUser = GetDictString(lmPayload, "username").Trim();
                        string formPass = GetDictString(lmPayload, "password");
                        string formTls  = GetDictString(lmPayload, "useTls").Trim().ToLowerInvariant();
                        if (!string.IsNullOrEmpty(formHost)) cfg.Host = formHost;
                        int fp;
                        if (!string.IsNullOrEmpty(formPort) && int.TryParse(formPort, out fp) && fp >= 1 && fp <= 65535) cfg.Port = fp;
                        if (!string.IsNullOrEmpty(formFrom)) cfg.FromEmail = formFrom;
                        if (!string.IsNullOrEmpty(formName)) cfg.FromName = formName;
                        if (!string.IsNullOrEmpty(formUser)) cfg.Username = formUser;
                        if (!string.IsNullOrEmpty(formPass)) cfg.Password = formPass;
                        if (!string.IsNullOrEmpty(formTls)) cfg.UseTls = !(formTls == "0" || formTls == "false");

                        string subj = "[" + TenantBrandName + "] " + AppConfig.Mail("RMM SMTP-Testmail erfolgreich (", "RMM SMTP test mail successful (") + lmNow + ")";
                        string plainTxt = AppConfig.Mail("Guten Tag,\r\n\r\ndies ist eine erfolgreiche Test-E-Mail aus Ihrem ", "Hello,\r\n\r\nthis is a successful test mail from your ") + TenantBrandName + AppConfig.Mail(" RMM-Dashboard.\r\nDer automatische Versand von RustDesk-Zugangsdaten über ", " RMM dashboard.\r\nAutomatic sending of RustDesk credentials through ") + cfg.Host + ":" + cfg.Port + AppConfig.Mail(" ist einsatzbereit.\r\n\r\nAusgelöst durch: ", " is ready.\r\n\r\nTriggered by: ") + lmUser;
                        string htmlTxt = "<div style='font-family:Segoe UI,Arial,sans-serif;padding:18px;background:#f8fafc;border:1px solid #cbd5e1;border-radius:10px;max-width:520px;'><h3 style='margin:0 0 10px 0;color:#008cc7;'>&#9989; " + HttpUtility.HtmlEncode(TenantBrandName) + AppConfig.Mail(" SMTP-Verbindung erfolgreich", " SMTP connection successful") + "</h3><p style='margin:0 0 8px 0;color:#334155;font-size:14px;'>" + AppConfig.Mail("Der E-Mail-Versand für automatische und manuelle <strong>RustDesk-Passwortbenachrichtigungen</strong> über ", "Sending mails for automatic and manual <strong>RustDesk password notifications</strong> through ") + "<code>" + HttpUtility.HtmlEncode(cfg.Host + ":" + cfg.Port) + "</code>" + AppConfig.Mail(" funktioniert einwandfrei.", " works.") + "</p><p style='margin:0;color:#64748b;font-size:12px;'>" + AppConfig.Mail("Zeitpunkt: ", "Time: ") + HttpUtility.HtmlEncode(lmNow) + " &bull; " + AppConfig.Mail("Techniker: ", "Technician: ") + HttpUtility.HtmlEncode(lmUser) + "</p></div>";

                        string smtpErr;
                        if (!SendSmtpMail(cfg, toList, subj, plainTxt, htmlTxt, out smtpErr)) {
                            Response.StatusCode = 502;
                            Response.Write(js.Serialize(new Dictionary<string, object> {
                                { "status", "error" },
                                { "message", "SMTP-Versand fehlgeschlagen: " + smtpErr }
                            }));
                            return;
                        }

                        Response.Write(js.Serialize(new Dictionary<string, object> {
                            { "status", "ok" },
                            { "message", "Test-Mail erfolgreich an " + string.Join(", ", toList.ToArray()) + " gesendet!" }
                        }));
                        return;
                    }

                    if (Request.QueryString["rd_notify_send"] == "1") {
                        string targetHost = GetDictString(lmPayload, "host").Trim().ToUpperInvariant();
                        string overrideEm = GetDictString(lmPayload, "email").Trim();
                        string saveFlag   = GetDictString(lmPayload, "saveToHost").Trim().ToLowerInvariant();
                        bool saveToHost   = (saveFlag == "1" || saveFlag == "true");

                        if (string.IsNullOrEmpty(targetHost) || targetHost.Contains("$")) {
                            Response.StatusCode = 400;
                            Response.Write("{\"status\":\"error\",\"message\":\"Ungültiger Hostname.\"}");
                            return;
                        }

                        if (saveToHost && !string.IsNullOrEmpty(overrideEm)) {
                            string invSave;
                            var saveList = NormalizeEmailAddressList(overrideEm, out invSave);
                            if (!string.IsNullOrEmpty(invSave) || saveList.Count == 0) {
                                Response.StatusCode = 400;
                                Response.Write(js.Serialize(new Dictionary<string, object> {
                                    { "status", "error" },
                                    { "message", "Ungültige E-Mail-Adresse: " + (invSave != "" ? invSave : overrideEm) }
                                }));
                                return;
                            }
                            string normSaved = string.Join(", ", saveList.ToArray());
                            using (var svCmd = new SQLiteCommand(@"
INSERT INTO HostNotifyEmails (Host, NotifyEmail, UpdatedAt, UpdatedBy)
VALUES (@h, @em, @now, @by)
ON CONFLICT(Host) DO UPDATE SET NotifyEmail = @em, UpdatedAt = @now, UpdatedBy = @by", lmConn)) {
                                svCmd.Parameters.AddWithValue("@h", targetHost);
                                svCmd.Parameters.AddWithValue("@em", normSaved);
                                svCmd.Parameters.AddWithValue("@now", lmNow);
                                svCmd.Parameters.AddWithValue("@by", lmUser);
                                svCmd.ExecuteNonQuery();
                            }
                            InvalidateLocationCache();
                        }

                        string dbIp = "", dbLoc = "", dbRdId = "", dbRdPwdEnc = "";
                        bool foundHost = false;
                        using (var hCmd = new SQLiteCommand("SELECT Ip, Location, RustDeskId, RustDeskPwd FROM Clients WHERE UPPER(Host) = @h LIMIT 1", lmConn)) {
                            hCmd.Parameters.AddWithValue("@h", targetHost);
                            using (var r = hCmd.ExecuteReader()) {
                                if (r.Read()) {
                                    foundHost = true;
                                    dbIp = r["Ip"] as string ?? "";
                                    dbLoc = r["Location"] as string ?? "";
                                    dbRdId = r["RustDeskId"] as string ?? "";
                                    dbRdPwdEnc = r["RustDeskPwd"] as string ?? "";
                                }
                            }
                        }

                        if (!foundHost) {
                            Response.StatusCode = 404;
                            Response.Write("{\"status\":\"error\",\"message\":\"Host wurde in rmm.db nicht gefunden.\"}");
                            return;
                        }

                        string plainRdPwd = DecryptField(dbRdPwdEnc);
                        if (string.IsNullOrWhiteSpace(plainRdPwd) || plainRdPwd == "-") {
                            Response.StatusCode = 400;
                            Response.Write("{\"status\":\"error\",\"message\":\"Für diesen Host ist aktuell noch kein RustDesk-Passwort in rmm.db hinterlegt.\"}");
                            return;
                        }

                        string sentTo, sendErr;
                        if (!SendRustDeskPasswordNotification(lmConn, targetHost, dbIp, dbLoc, dbRdId, plainRdPwd, overrideEm, true, lmUser, out sentTo, out sendErr)) {
                            Response.StatusCode = 400;
                            Response.Write(js.Serialize(new Dictionary<string, object> {
                                { "status", "error" },
                                { "message", sendErr }
                            }));
                            return;
                        }

                        ArchiveAuditEntryToDailyFile(Server, new Dictionary<string, object> {
                            { "id", "mail_" + Guid.NewGuid().ToString("N").Substring(0, 8) },
                            { "host", targetHost },
                            { "packageId", "rustdesk_mail" },
                            { "version", "" },
                            { "action", "rustdesk_mail" },
                            { "status", "completed" },
                            { "createdAt", lmNow },
                            { "completedAt", lmNow },
                            { "outputLog", "RustDesk-Zugangsdaten per E-Mail an " + sentTo + " gesendet" },
                            { "triggeredBy", lmUser }
                        });

                        var respPayload = BuildLocationsApiResponse(lmConn, 0);
                        respPayload["sentTo"] = sentTo;
                        respPayload["message"] = "RustDesk-Zugangsdaten für " + targetHost + " erfolgreich an " + sentTo + " gesendet!";
                        Response.Write(js.Serialize(respPayload));
                        return;
                    }

                    if (Request.QueryString["locations_save"] == "1") {
                        string origSk = (Request["origSiteKey"] ?? GetDictString(lmPayload, "origSiteKey")).Trim();
                        string reqSk  = (Request["siteKey"] ?? GetDictString(lmPayload, "siteKey")).Trim();
                        string lmName = (Request["name"] ?? GetDictString(lmPayload, "name")).Trim();
                        string prefIn = Request["prefixes"] ?? GetDictString(lmPayload, "prefixes");
                        string ipsIn  = Request["wanIps"] ?? GetDictString(lmPayload, "wanIps");
                        string contIn = Request["hostContains"] ?? GetDictString(lmPayload, "hostContains");
                        string mailIn = (Request["notifyEmail"] ?? GetDictString(lmPayload, "notifyEmail")).Trim();
                        string cveIntIn = (Request["cveScanIntervalDays"] ?? GetDictString(lmPayload, "cveScanIntervalDays")).Trim();
                        string latIn  = (Request["lat"] ?? GetDictString(lmPayload, "lat")).Trim().Replace(",", ".");
                        string lonIn  = (Request["lon"] ?? GetDictString(lmPayload, "lon")).Trim().Replace(",", ".");
                        int cveIntervalDays = 0;
                        if (!string.IsNullOrEmpty(cveIntIn)) {
                            int parsedCveInt;
                            if (int.TryParse(cveIntIn, NumberStyles.Integer, CultureInfo.InvariantCulture, out parsedCveInt) && parsedCveInt >= 0 && parsedCveInt <= 365) {
                                cveIntervalDays = parsedCveInt;
                            }
                        }

                        if (string.IsNullOrEmpty(lmName)) {
                            Response.StatusCode = 400;
                            Response.Write("{\"status\":\"error\",\"message\":\"Standortname darf nicht leer sein.\"}");
                            return;
                        }

                        string cleanLocEmail = "";
                        if (!string.IsNullOrEmpty(mailIn)) {
                            string invLocMail;
                            var locMailList = NormalizeEmailAddressList(mailIn, out invLocMail);
                            if (!string.IsNullOrEmpty(invLocMail) || locMailList.Count == 0) {
                                Response.StatusCode = 400;
                                Response.Write(js.Serialize(new Dictionary<string, object> {
                                    { "status", "error" },
                                    { "message", "Ungültige Kunden-E-Mail-Adresse: " + (invLocMail != "" ? invLocMail : mailIn) }
                                }));
                                return;
                            }
                            cleanLocEmail = string.Join(", ", locMailList.ToArray());
                        }

                        double lmLat = 47.376900;
                        double lmLon = 8.541700;
                        double parsedLat, parsedLon;
                        if (double.TryParse(latIn, NumberStyles.Float, CultureInfo.InvariantCulture, out parsedLat) && parsedLat >= -90 && parsedLat <= 90) {
                            lmLat = parsedLat;
                        }
                        if (double.TryParse(lonIn, NumberStyles.Float, CultureInfo.InvariantCulture, out parsedLon) && parsedLon >= -180 && parsedLon <= 180) {
                            lmLon = parsedLon;
                        }

                        var prefTokens = SplitCsvTokens(prefIn, true);
                        var ipTokens   = SplitCsvTokens(ipsIn, false);
                        var contTokens = SplitCsvTokens(contIn, true);

                        string finalSk = !string.IsNullOrEmpty(origSk)
                            ? (!string.IsNullOrEmpty(reqSk) ? reqSk : origSk)
                            : BuildUniqueSiteKey(lmConn, reqSk, JoinCsvTokens(ipTokens), JoinCsvTokens(prefTokens), lmName);

                        if (Regex.IsMatch(finalSk, @"^\d{1,3}(\.\d{1,3}){3}$")) {
                            bool hasPrimaryIp = false;
                            for (int i = 0; i < ipTokens.Count; i++) {
                                if (string.Equals(ipTokens[i], finalSk, StringComparison.OrdinalIgnoreCase)) {
                                    hasPrimaryIp = true;
                                    break;
                                }
                            }
                            if (!hasPrimaryIp) ipTokens.Insert(0, finalSk);
                        }

                        using (var lmTran = lmConn.BeginTransaction()) {
                            if (!string.IsNullOrEmpty(origSk) && !string.Equals(origSk, finalSk, StringComparison.OrdinalIgnoreCase)) {
                                using (var migOv = new SQLiteCommand("UPDATE HostLocationOverrides SET SiteKey = @newSk WHERE LOWER(SiteKey) = LOWER(@oldSk)", lmConn, lmTran)) {
                                    migOv.Parameters.AddWithValue("@newSk", finalSk);
                                    migOv.Parameters.AddWithValue("@oldSk", origSk);
                                    migOv.ExecuteNonQuery();
                                }
                                using (var migPol = new SQLiteCommand("UPDATE LocationPackagePolicies SET SiteKey = @newSk WHERE LOWER(SiteKey) = LOWER(@oldSk)", lmConn, lmTran)) {
                                    migPol.Parameters.AddWithValue("@newSk", finalSk);
                                    migPol.Parameters.AddWithValue("@oldSk", origSk);
                                    migPol.ExecuteNonQuery();
                                }
                                using (var migHold = new SQLiteCommand("UPDATE OR REPLACE UpdateHolds SET Target = @newSk WHERE Scope = 'site' AND Target = @oldSk", lmConn, lmTran)) {
                                    migHold.Parameters.AddWithValue("@newSk", finalSk);
                                    migHold.Parameters.AddWithValue("@oldSk", origSk);
                                    migHold.ExecuteNonQuery();
                                }
                                using (var delOld = new SQLiteCommand("DELETE FROM Locations WHERE LOWER(SiteKey) = LOWER(@oldSk)", lmConn, lmTran)) {
                                    delOld.Parameters.AddWithValue("@oldSk", origSk);
                                    delOld.ExecuteNonQuery();
                                }
                            }

                            using (var upLoc = new SQLiteCommand(@"
INSERT INTO Locations (SiteKey, Name, Lat, Lon, Prefixes, WanIps, HostContains, NotifyEmail, CveScanIntervalDays, UpdatedAt, UpdatedBy)
VALUES (@sk, @name, @lat, @lon, @pref, @ips, @cont, @mail, @cveInt, @now, @by)
ON CONFLICT(SiteKey) DO UPDATE SET
    Name = @name, Lat = @lat, Lon = @lon, Prefixes = @pref, WanIps = @ips, HostContains = @cont, NotifyEmail = @mail, CveScanIntervalDays = @cveInt, UpdatedAt = @now, UpdatedBy = @by
", lmConn, lmTran)) {
                                upLoc.Parameters.AddWithValue("@sk", finalSk);
                                upLoc.Parameters.AddWithValue("@name", lmName);
                                upLoc.Parameters.AddWithValue("@lat", lmLat);
                                upLoc.Parameters.AddWithValue("@lon", lmLon);
                                upLoc.Parameters.AddWithValue("@pref", JoinCsvTokens(prefTokens));
                                upLoc.Parameters.AddWithValue("@ips", JoinCsvTokens(ipTokens));
                                upLoc.Parameters.AddWithValue("@cont", JoinCsvTokens(contTokens));
                                upLoc.Parameters.AddWithValue("@mail", cleanLocEmail);
                                upLoc.Parameters.AddWithValue("@cveInt", cveIntervalDays);
                                upLoc.Parameters.AddWithValue("@now", lmNow);
                                upLoc.Parameters.AddWithValue("@by", lmUser);
                                upLoc.ExecuteNonQuery();
                            }
                            lmTran.Commit();
                        }

                        lock (_cveScheduleLock) {
                            _cveLastCheckCacheUtc.Clear();
                        }

                        InvalidateLocationCache();
                        int lmUpd = RecomputeAllClientLocationsInDb(lmConn);
                        var saveResp = BuildLocationsApiResponse(lmConn, lmUpd);
                        saveResp["savedSiteKey"] = finalSk;
                        Response.Write(js.Serialize(saveResp));
                        return;
                    }

                    if (Request.QueryString["update_hold_save"] == "1") {
                        string holdError = SaveUpdateHold(lmConn, lmPayload, lmNow, lmUser);
                        if (holdError != null) {
                            Response.StatusCode = 400;
                            Response.Write(js.Serialize(new Dictionary<string, object> { { "status", "error" }, { "message", holdError } }));
                            return;
                        }
                        Response.Write(js.Serialize(BuildLocationsApiResponse(lmConn, 0)));
                        return;
                    }

                    if (Request.QueryString["locations_delete"] == "1") {
                        string delSk = (Request["siteKey"] ?? GetDictString(lmPayload, "siteKey")).Trim();
                        if (string.IsNullOrEmpty(delSk)) {
                            Response.StatusCode = 400;
                            Response.Write("{\"status\":\"error\",\"message\":\"siteKey fehlt.\"}");
                            return;
                        }
                        using (var lmTran = lmConn.BeginTransaction()) {
                            using (var d1 = new SQLiteCommand("DELETE FROM Locations WHERE LOWER(SiteKey) = LOWER(@sk)", lmConn, lmTran)) {
                                d1.Parameters.AddWithValue("@sk", delSk);
                                d1.ExecuteNonQuery();
                            }
                            using (var d2 = new SQLiteCommand("DELETE FROM HostLocationOverrides WHERE LOWER(SiteKey) = LOWER(@sk) AND SiteKey <> '__BLACKLIST__'", lmConn, lmTran)) {
                                d2.Parameters.AddWithValue("@sk", delSk);
                                d2.ExecuteNonQuery();
                            }
                            using (var d3 = new SQLiteCommand("DELETE FROM LocationPackagePolicies WHERE LOWER(SiteKey) = LOWER(@sk)", lmConn, lmTran)) {
                                d3.Parameters.AddWithValue("@sk", delSk);
                                d3.ExecuteNonQuery();
                            }
                            using (var d4 = new SQLiteCommand("DELETE FROM UpdateHolds WHERE Scope = 'site' AND Target = @sk", lmConn, lmTran)) {
                                d4.Parameters.AddWithValue("@sk", delSk);
                                d4.ExecuteNonQuery();
                            }
                            lmTran.Commit();
                        }
                        InvalidateLocationCache();
                        int lmUpd = RecomputeAllClientLocationsInDb(lmConn);
                        Response.Write(js.Serialize(BuildLocationsApiResponse(lmConn, lmUpd)));
                        return;
                    }

                    if (Request.QueryString["host_location"] == "1") {
                        string targetHost = (Request["host"] ?? GetDictString(lmPayload, "host")).Trim().ToUpperInvariant();
                        string lmMode     = (Request["mode"] ?? GetDictString(lmPayload, "mode")).Trim().ToLowerInvariant();
                        string targetSk   = (Request["targetSiteKey"] ?? GetDictString(lmPayload, "targetSiteKey")).Trim();
                        string addPrefix  = (Request["addPrefix"] ?? GetDictString(lmPayload, "addPrefix")).Trim();
                        string addWanIp   = (Request["addWanIp"] ?? GetDictString(lmPayload, "addWanIp")).Trim();
                        bool hasHostEmailField = (lmPayload != null && lmPayload.ContainsKey("notifyEmail"));
                        string hostEmailIn = GetDictString(lmPayload, "notifyEmail").Trim();
                        string cleanHostEmail = "";
                        if (hasHostEmailField && !string.IsNullOrEmpty(hostEmailIn)) {
                            string invHostEm;
                            var hEmList = NormalizeEmailAddressList(hostEmailIn, out invHostEm);
                            if (!string.IsNullOrEmpty(invHostEm) || hEmList.Count == 0) {
                                Response.StatusCode = 400;
                                Response.Write(js.Serialize(new Dictionary<string, object> {
                                    { "status", "error" },
                                    { "message", "Ungültige Kunden-E-Mail-Adresse: " + (invHostEm != "" ? invHostEm : hostEmailIn) }
                                }));
                                return;
                            }
                            cleanHostEmail = string.Join(", ", hEmList.ToArray());
                        }

                        if (string.IsNullOrEmpty(targetHost) || targetHost.Contains("$")) {
                            Response.StatusCode = 400;
                            Response.Write("{\"status\":\"error\",\"message\":\"Ungültiger Hostname.\"}");
                            return;
                        }

                        string auditLineToAppend = "";

                        if (lmMode == "save_email") {
                            using (var emCmd = new SQLiteCommand(@"
INSERT INTO HostNotifyEmails (Host, NotifyEmail, UpdatedAt, UpdatedBy)
VALUES (@h, @em, @now, @by)
ON CONFLICT(Host) DO UPDATE SET NotifyEmail = @em, UpdatedAt = @now, UpdatedBy = @by", lmConn)) {
                                emCmd.Parameters.AddWithValue("@h", targetHost);
                                emCmd.Parameters.AddWithValue("@em", cleanHostEmail);
                                emCmd.Parameters.AddWithValue("@now", lmNow);
                                emCmd.Parameters.AddWithValue("@by", lmUser);
                                emCmd.ExecuteNonQuery();
                            }
                            InvalidateLocationCache();
                            auditLineToAppend = !string.IsNullOrEmpty(cleanHostEmail)
                                ? string.Format("[{0}] ✉️ Kunden-E-Mail für RustDesk-Passwörter hinterlegt: {1} [by:{2}]", lmNow, cleanHostEmail, lmUser)
                                : string.Format("[{0}] ✉️ Host-spezifische Kunden-E-Mail entfernt (Standort-Fallback aktiv) [by:{1}]", lmNow, lmUser);
                        } else if (lmMode == "blacklist") {
                            using (var lmTran = lmConn.BeginTransaction()) {
                                using (var blCmd = new SQLiteCommand("INSERT OR REPLACE INTO HostLocationOverrides (Host, SiteKey, UpdatedAt, UpdatedBy) VALUES (@h, '__BLACKLIST__', @now, @by)", lmConn, lmTran)) {
                                    blCmd.Parameters.AddWithValue("@h", targetHost);
                                    blCmd.Parameters.AddWithValue("@now", lmNow);
                                    blCmd.Parameters.AddWithValue("@by", lmUser);
                                    blCmd.ExecuteNonQuery();
                                }
                                string[] purgeSqls = new string[] {
                                    "DELETE FROM Clients WHERE UPPER(TRIM(Host)) = @h",
                                    "DELETE FROM ClientPackages WHERE UPPER(TRIM(Host)) = @h",
                                    "DELETE FROM ClientUpdates WHERE UPPER(TRIM(Host)) = @h",
                                    "DELETE FROM Jobs WHERE UPPER(TRIM(Host)) = @h",
                                    "DELETE FROM HardwareWarranty WHERE UPPER(TRIM(Host)) = @h",
                                    "DELETE FROM ClientCveStatus WHERE UPPER(TRIM(Host)) = @h",
                                    "DELETE FROM HostNotifyEmails WHERE UPPER(TRIM(Host)) = @h"
                                };
                                for (int i = 0; i < purgeSqls.Length; i++) {
                                    try {
                                        using (var pCmd = new SQLiteCommand(purgeSqls[i], lmConn, lmTran)) {
                                            pCmd.Parameters.AddWithValue("@h", targetHost);
                                            pCmd.ExecuteNonQuery();
                                        }
                                    } catch {}
                                }
                                lmTran.Commit();
                            }
                            InvalidateLocationCache();
                        } else if (lmMode == "unblacklist") {
                            using (var unblCmd = new SQLiteCommand("DELETE FROM HostLocationOverrides WHERE UPPER(Host) = @h AND SiteKey = '__BLACKLIST__'", lmConn)) {
                                unblCmd.Parameters.AddWithValue("@h", targetHost);
                                unblCmd.ExecuteNonQuery();
                            }
                            InvalidateLocationCache();
                        } else if (lmMode == "clear_override") {
                            using (var clrCmd = new SQLiteCommand("DELETE FROM HostLocationOverrides WHERE UPPER(Host) = @h AND SiteKey <> '__BLACKLIST__'", lmConn)) {
                                clrCmd.Parameters.AddWithValue("@h", targetHost);
                                clrCmd.ExecuteNonQuery();
                            }
                            InvalidateLocationCache();
                            auditLineToAppend = string.Format("[{0}] Manuelle Standort-Fixierung aufgehoben (Regel-Automatik aktiv) [by:{1}]", lmNow, lmUser);
                        } else if (lmMode == "reset_secret") {
                            // Without a secret anybody could take over the name of this host, so it needs a new approval
                            EnsureClientsApprovalSchema(lmConn);
                            using (var rsCmd = new SQLiteCommand("UPDATE Clients SET Secret = NULL, Approved = 0 WHERE UPPER(TRIM(Host)) = @h", lmConn)) {
                                rsCmd.Parameters.AddWithValue("@h", targetHost);
                                rsCmd.ExecuteNonQuery();
                            }
                            auditLineToAppend = string.Format("[{0}] 🔑 Host-Secret-Bindung zurückgesetzt (neue Freigabe nach dem nächsten Heartbeat nötig) [by:{1}]", lmNow, lmUser);
                        } else {
                            // Standard-Modus: assign
                            if (string.IsNullOrEmpty(targetSk)) {
                                Response.StatusCode = 400;
                                Response.Write("{\"status\":\"error\",\"message\":\"Ziel-Standort fehlt.\"}");
                                return;
                            }
                            string targetLocName = "";
                            string existingPrefs = "";
                            string existingIps = "";
                            using (var chkLoc = new SQLiteCommand("SELECT SiteKey, Name, Prefixes, WanIps FROM Locations WHERE LOWER(SiteKey) = LOWER(@sk) LIMIT 1", lmConn)) {
                                chkLoc.Parameters.AddWithValue("@sk", targetSk);
                                using (var rLoc = chkLoc.ExecuteReader()) {
                                    if (rLoc.Read()) {
                                        targetSk = (rLoc["SiteKey"] as string ?? targetSk).Trim();
                                        targetLocName = (rLoc["Name"] as string ?? "").Trim();
                                        existingPrefs = rLoc["Prefixes"] as string ?? "";
                                        existingIps = rLoc["WanIps"] as string ?? "";
                                    }
                                }
                            }
                            if (string.IsNullOrEmpty(targetLocName)) {
                                Response.StatusCode = 404;
                                Response.Write("{\"status\":\"error\",\"message\":\"Ziel-Standort nicht gefunden.\"}");
                                return;
                            }

                            using (var lmTran = lmConn.BeginTransaction()) {
                                using (var pinCmd = new SQLiteCommand("INSERT OR REPLACE INTO HostLocationOverrides (Host, SiteKey, UpdatedAt, UpdatedBy) VALUES (@h, @sk, @now, @by)", lmConn, lmTran)) {
                                    pinCmd.Parameters.AddWithValue("@h", targetHost);
                                    pinCmd.Parameters.AddWithValue("@sk", targetSk);
                                    pinCmd.Parameters.AddWithValue("@now", lmNow);
                                    pinCmd.Parameters.AddWithValue("@by", lmUser);
                                    pinCmd.ExecuteNonQuery();
                                }

                                if (hasHostEmailField) {
                                    using (var emCmd = new SQLiteCommand(@"
INSERT INTO HostNotifyEmails (Host, NotifyEmail, UpdatedAt, UpdatedBy)
VALUES (@h, @em, @now, @by)
ON CONFLICT(Host) DO UPDATE SET NotifyEmail = @em, UpdatedAt = @now, UpdatedBy = @by", lmConn, lmTran)) {
                                        emCmd.Parameters.AddWithValue("@h", targetHost);
                                        emCmd.Parameters.AddWithValue("@em", cleanHostEmail);
                                        emCmd.Parameters.AddWithValue("@now", lmNow);
                                        emCmd.Parameters.AddWithValue("@by", lmUser);
                                        emCmd.ExecuteNonQuery();
                                    }
                                }

                                bool ruleUpdated = false;
                                var pList = SplitCsvTokens(existingPrefs, true);
                                var wList = SplitCsvTokens(existingIps, false);

                                if (!string.IsNullOrEmpty(addPrefix)) {
                                    var newPrefs = SplitCsvTokens(addPrefix, true);
                                    for (int i = 0; i < newPrefs.Count; i++) {
                                        bool found = false;
                                        for (int j = 0; j < pList.Count; j++) {
                                            if (string.Equals(pList[j], newPrefs[i], StringComparison.OrdinalIgnoreCase)) { found = true; break; }
                                        }
                                        if (!found) { pList.Add(newPrefs[i]); ruleUpdated = true; }
                                    }
                                }
                                if (!string.IsNullOrEmpty(addWanIp)) {
                                    var newIps = SplitCsvTokens(addWanIp, false);
                                    for (int i = 0; i < newIps.Count; i++) {
                                        bool found = false;
                                        for (int j = 0; j < wList.Count; j++) {
                                            if (string.Equals(wList[j], newIps[i], StringComparison.OrdinalIgnoreCase)) { found = true; break; }
                                        }
                                        if (!found) { wList.Add(newIps[i]); ruleUpdated = true; }
                                    }
                                }

                                if (ruleUpdated) {
                                    using (var updRule = new SQLiteCommand("UPDATE Locations SET Prefixes = @pref, WanIps = @ips, UpdatedAt = @now, UpdatedBy = @by WHERE SiteKey = @sk", lmConn, lmTran)) {
                                        updRule.Parameters.AddWithValue("@pref", JoinCsvTokens(pList));
                                        updRule.Parameters.AddWithValue("@ips", JoinCsvTokens(wList));
                                        updRule.Parameters.AddWithValue("@now", lmNow);
                                        updRule.Parameters.AddWithValue("@by", lmUser);
                                        updRule.Parameters.AddWithValue("@sk", targetSk);
                                        updRule.ExecuteNonQuery();
                                    }
                                }
                                lmTran.Commit();
                            }
                            InvalidateLocationCache();

                            auditLineToAppend = string.Format("[{0}] Standort-Kategorie geändert auf '{1}' [by:{2}]", lmNow, targetLocName, lmUser);
                        }

                        if (!string.IsNullOrEmpty(auditLineToAppend)) {
                            try {
                                string curHistRaw = null;
                                using (var hSel = new SQLiteCommand("SELECT ActionHistory FROM Clients WHERE UPPER(Host) = @h LIMIT 1", lmConn)) {
                                    hSel.Parameters.AddWithValue("@h", targetHost);
                                    curHistRaw = hSel.ExecuteScalar() as string;
                                }
                                if (curHistRaw != null) {
                                    List<string> hList = new List<string>();
                                    if (!string.IsNullOrEmpty(curHistRaw)) {
                                        try { hList = js.Deserialize<List<string>>(curHistRaw); } catch {}
                                    }
                                    hList.Insert(0, auditLineToAppend);
                                    if (hList.Count > 25) hList = hList.GetRange(0, 25);
                                    using (var hUpd = new SQLiteCommand("UPDATE Clients SET ActionHistory = @ah, Actions = Actions + 1 WHERE UPPER(Host) = @h", lmConn)) {
                                        hUpd.Parameters.AddWithValue("@ah", js.Serialize(hList));
                                        hUpd.Parameters.AddWithValue("@h", targetHost);
                                        hUpd.ExecuteNonQuery();
                                    }
                                }
                            } catch {}
                        }

                        lock (_policyScheduleLock) {
                            _policyLastHostCheckUtc.Remove(targetHost);
                        }
                        int lmUpdHost = RecomputeAllClientLocationsInDb(lmConn);
                        Response.Write(js.Serialize(BuildLocationsApiResponse(lmConn, lmUpdHost)));
                        return;
                    }

                    if (Request.QueryString["site_deps_save"] == "1") {
                        string depSk = (Request["siteKey"] ?? GetDictString(lmPayload, "siteKey")).Trim();
                        string depPkg = (Request["packageId"] ?? GetDictString(lmPayload, "packageId")).Trim().ToLowerInvariant();
                        string depScope = NormalizePolicyTargetScope(Request["targetScope"] ?? GetDictString(lmPayload, "targetScope"));
                        string depKeepStr = (Request["keepUpdated"] ?? GetDictString(lmPayload, "keepUpdated")).Trim().ToLowerInvariant();
                        string depEnStr = (Request["enabled"] ?? GetDictString(lmPayload, "enabled")).Trim().ToLowerInvariant();
                        string depEnforceStr = (Request["enforceNow"] ?? GetDictString(lmPayload, "enforceNow")).Trim().ToLowerInvariant();
                        string depNote = (Request["note"] ?? GetDictString(lmPayload, "note")).Trim();
                        if (depNote.Length > 180) depNote = depNote.Substring(0, 180);
                        string depExtraHosts = NormalizePolicyExtraHosts(Request["extraHosts"] ?? GetDictString(lmPayload, "extraHosts"));

                        bool depKeep = (depKeepStr == "1" || depKeepStr == "true" || depKeepStr == "yes");
                        bool depEnabled = string.IsNullOrEmpty(depEnStr) ? true : (depEnStr == "1" || depEnStr == "true" || depEnStr == "yes");
                        bool depEnforceNow = string.IsNullOrEmpty(depEnforceStr) ? true : (depEnforceStr == "1" || depEnforceStr == "true" || depEnforceStr == "yes");

                        if (string.IsNullOrEmpty(depSk) || string.Equals(depSk, "__BLACKLIST__", StringComparison.OrdinalIgnoreCase)) {
                            Response.StatusCode = 400;
                            Response.Write("{\"status\":\"error\",\"message\":\"Ungültiger Standort-Schlüssel (siteKey).\"}");
                            return;
                        }
                        if (string.IsNullOrEmpty(depPkg) || !_validPolicyPkgRx.IsMatch(depPkg) || IsForbiddenPolicyMetaPackage(depPkg)) {
                            Response.StatusCode = 400;
                            Response.Write("{\"status\":\"error\",\"message\":\"Ungültiger oder gesperrter Paketname.\"}");
                            return;
                        }

                        string canonSk = depSk;
                        using (var chkLoc = new SQLiteCommand("SELECT SiteKey FROM Locations WHERE LOWER(SiteKey) = LOWER(@sk) LIMIT 1", lmConn)) {
                            chkLoc.Parameters.AddWithValue("@sk", depSk);
                            string foundSk = (chkLoc.ExecuteScalar() as string ?? "").Trim();
                            if (!string.IsNullOrEmpty(foundSk)) canonSk = foundSk;
                        }

                        using (var upPol = new SQLiteCommand(@"
INSERT INTO LocationPackagePolicies (SiteKey, PackageId, TargetScope, KeepUpdated, Enabled, Note, ExtraHosts, UpdatedAt, UpdatedBy)
VALUES (@sk, @pkg, @sc, @keep, @en, @nt, @eh, @now, @by)
ON CONFLICT(SiteKey, PackageId) DO UPDATE SET
    TargetScope = @sc, KeepUpdated = @keep, Enabled = @en, Note = @nt, ExtraHosts = @eh, UpdatedAt = @now, UpdatedBy = @by
", lmConn)) {
                            upPol.Parameters.AddWithValue("@sk", canonSk);
                            upPol.Parameters.AddWithValue("@pkg", depPkg);
                            upPol.Parameters.AddWithValue("@sc", depScope);
                            upPol.Parameters.AddWithValue("@keep", depKeep ? 1 : 0);
                            upPol.Parameters.AddWithValue("@en", depEnabled ? 1 : 0);
                            upPol.Parameters.AddWithValue("@nt", depNote);
                            upPol.Parameters.AddWithValue("@eh", depExtraHosts);
                            upPol.Parameters.AddWithValue("@now", lmNow);
                            upPol.Parameters.AddWithValue("@by", lmUser);
                            upPol.ExecuteNonQuery();
                        }

                        lock (_policyScheduleLock) {
                            _policyLastHostCheckUtc.Clear();
                        }
                        InvalidateLocationCache();

                        int matchedOnline = 0;
                        int queuedNow = 0;
                        if (depEnabled && depEnforceNow) {
                            queuedNow = EnforceLocationPoliciesForSiteOnlineHosts(lmConn, canonSk, depPkg, lmUser, out matchedOnline);
                        }

                        var respDep = BuildLocationsApiResponse(lmConn, 0);
                        respDep["savedSiteKey"] = canonSk;
                        respDep["savedPackageId"] = depPkg;
                        respDep["queuedJobs"] = queuedNow;
                        respDep["matchedOnlineHosts"] = matchedOnline;
                        Response.Write(js.Serialize(respDep));
                        return;
                    }

                    if (Request.QueryString["site_deps_delete"] == "1") {
                        string delSk = (Request["siteKey"] ?? GetDictString(lmPayload, "siteKey")).Trim();
                        string delPkg = (Request["packageId"] ?? GetDictString(lmPayload, "packageId")).Trim().ToLowerInvariant();
                        if (string.IsNullOrEmpty(delSk) || string.IsNullOrEmpty(delPkg)) {
                            Response.StatusCode = 400;
                            Response.Write("{\"status\":\"error\",\"message\":\"siteKey oder packageId fehlt.\"}");
                            return;
                        }
                        using (var delPol = new SQLiteCommand("DELETE FROM LocationPackagePolicies WHERE LOWER(SiteKey) = LOWER(@sk) AND LOWER(PackageId) = LOWER(@pkg)", lmConn)) {
                            delPol.Parameters.AddWithValue("@sk", delSk);
                            delPol.Parameters.AddWithValue("@pkg", delPkg);
                            delPol.ExecuteNonQuery();
                        }
                        lock (_policyScheduleLock) {
                            _policyLastHostCheckUtc.Clear();
                        }
                        InvalidateLocationCache();
                        var respDel = BuildLocationsApiResponse(lmConn, 0);
                        respDel["deletedPackageId"] = delPkg;
                        Response.Write(js.Serialize(respDel));
                        return;
                    }

                    if (Request.QueryString["site_deps_enforce"] == "1") {
                        string enfSk = (Request["siteKey"] ?? GetDictString(lmPayload, "siteKey")).Trim();
                        string enfPkg = (Request["packageId"] ?? GetDictString(lmPayload, "packageId")).Trim().ToLowerInvariant();
                        if (string.IsNullOrEmpty(enfSk)) {
                            Response.StatusCode = 400;
                            Response.Write("{\"status\":\"error\",\"message\":\"siteKey fehlt.\"}");
                            return;
                        }
                        lock (_policyScheduleLock) {
                            _policyLastHostCheckUtc.Clear();
                        }
                        int matchedOnline = 0;
                        int queuedNow = EnforceLocationPoliciesForSiteOnlineHosts(lmConn, enfSk, enfPkg, lmUser, out matchedOnline);
                        var respEnf = BuildLocationsApiResponse(lmConn, 0);
                        respEnf["queuedJobs"] = queuedNow;
                        respEnf["matchedOnlineHosts"] = matchedOnline;
                        Response.Write(js.Serialize(respEnf));
                        return;
                    }
                }
            } catch (Exception ex) {
                Response.StatusCode = 500;
                Response.Write("{\"status\":\"error\",\"message\":\"" + ex.Message.Replace("\"", "'") + "\"}");
                return;
            }
        }

        // =========================================================================
        // TÜR 0q: JSON-POST Auftrags- & Audit-Zentrale (Einzel- & Flotten-Batch, NPMplus/Coraza-sicher!)
        // =========================================================================
        if (Request.QueryString["rmm_queue"] == "1") {
            if (!IsAllowedStateMutationRequest(Request)) {
                Response.StatusCode = 405;
                Response.Write("{\"status\":\"error\",\"message\":\"POST required (same-origin)\"}");
                return;
            }
            string qActor = ResolveAutheliaUsername(Request);
            if (string.IsNullOrEmpty(qActor)) {
                Response.StatusCode = 401;
                Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Authelia 2FA login required\"}");
                return;
            }

            Dictionary<string, object> qBody = null;
            try {
                Request.InputStream.Position = 0;
                using (var qSr = new StreamReader(Request.InputStream, Encoding.UTF8)) {
                    string qRaw = qSr.ReadToEnd();
                    if (!string.IsNullOrWhiteSpace(qRaw) && qRaw.TrimStart().StartsWith("{")) {
                        qBody = js.Deserialize<Dictionary<string, object>>(qRaw);
                    }
                }
            } catch {}

            string qOp = GetDictString(qBody, "op").ToLowerInvariant();
            try {
                using (var qConn = new SQLiteConnection(connStr)) {
                    qConn.Open();
                    if (!_rmmQueueJobsSchemaReady) {
                        bool jCoreOk = false;
                        try {
                            using (var jSchema = new SQLiteCommand("PRAGMA journal_mode=DELETE; CREATE TABLE IF NOT EXISTS Jobs (Id TEXT PRIMARY KEY, Host TEXT, PackageId TEXT, Version TEXT, Action TEXT, Status TEXT, CreatedAt TEXT, StartedAt TEXT DEFAULT '', CompletedAt TEXT, OutputLog TEXT, TriggeredBy TEXT DEFAULT '', TimedOutByServer INTEGER DEFAULT 0); CREATE INDEX IF NOT EXISTS idx_jobs_host_status ON Jobs(Host, Status);", qConn)) {
                                jSchema.ExecuteNonQuery();
                                jCoreOk = true;
                            }
                        } catch {}
                        try {
                            using (var jCol = new SQLiteCommand("ALTER TABLE Jobs ADD COLUMN TriggeredBy TEXT DEFAULT ''", qConn)) {
                                jCol.ExecuteNonQuery();
                            }
                        } catch {}
                        try {
                            using (var jCol2 = new SQLiteCommand("ALTER TABLE Jobs ADD COLUMN StartedAt TEXT DEFAULT ''", qConn)) {
                                jCol2.ExecuteNonQuery();
                            }
                        } catch {}
                        try {
                            using (var jCol3 = new SQLiteCommand("ALTER TABLE Jobs ADD COLUMN TimedOutByServer INTEGER DEFAULT 0", qConn)) {
                                jCol3.ExecuteNonQuery();
                            }
                        } catch {}
                        if (jCoreOk) _rmmQueueJobsSchemaReady = true;
                    }

                    if (qOp == "audit") {
                        string aHost = GetDictString(qBody, "host").ToUpperInvariant();
                        string aAct = GetDictString(qBody, "action").ToLowerInvariant();
                        if (string.IsNullOrEmpty(aAct)) aAct = "rustdesk";
                        string aPkg = GetDictString(qBody, "packageId");
                        if (string.IsNullOrEmpty(aPkg)) aPkg = "-";

                        if (string.IsNullOrEmpty(aHost) || !Regex.IsMatch(aHost, @"^[A-Z0-9][A-Z0-9\-_\.]{0,62}$")) {
                            Response.StatusCode = 400;
                            Response.Write("{\"status\":\"error\",\"message\":\"Invalid host\"}");
                            return;
                        }

                        string nowStr = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.InvariantCulture);
                        string auditId = (aAct == "rustdesk" ? "rd_" : "sup_") + Guid.NewGuid().ToString("N").Substring(0, 8);
                        string liveMsg = aAct == "rustdesk"
                            ? ("RustDesk Web-Fernwartung gestartet (ID: " + aPkg + ")")
                            : "[HILFE-ERLEDIGT] Support-Anfrage abgeschlossen";

                        try {
                            List<string> hList = null;
                            int actCnt = 0;
                            using (var selH = new SQLiteCommand("SELECT Actions, ActionHistory FROM Clients WHERE UPPER(Host) = @host LIMIT 1", qConn)) {
                                selH.Parameters.AddWithValue("@host", aHost);
                                using (var rH = selH.ExecuteReader()) {
                                    if (rH.Read()) {
                                        try { actCnt = Convert.ToInt32(rH["Actions"]); } catch { actCnt = 0; }
                                        string rawH = rH["ActionHistory"] as string;
                                        if (!string.IsNullOrWhiteSpace(rawH)) {
                                            try { hList = js.Deserialize<List<string>>(rawH); } catch {}
                                        }
                                    }
                                }
                            }
                            if (hList != null) {
                                hList.Insert(0, "[" + nowStr + "] " + liveMsg + " [by:" + qActor + "]");
                                if (hList.Count > 25) hList = hList.GetRange(0, 25);
                                using (var updH = new SQLiteCommand("UPDATE Clients SET Actions = @act, ActionHistory = @hist WHERE UPPER(Host) = @host", qConn)) {
                                    updH.Parameters.AddWithValue("@act", actCnt + 1);
                                    updH.Parameters.AddWithValue("@hist", js.Serialize(hList));
                                    updH.Parameters.AddWithValue("@host", aHost);
                                    updH.ExecuteNonQuery();
                                }
                            }
                        } catch {}

                        ArchiveAuditEntryToDailyFile(Server, new Dictionary<string, object> {
                            { "id", auditId },
                            { "host", aHost },
                            { "packageId", aPkg },
                            { "version", "" },
                            { "action", aAct },
                            { "status", "completed" },
                            { "createdAt", nowStr },
                            { "completedAt", nowStr },
                            { "outputLog", aAct == "rustdesk" ? liveMsg : "Remote-Hilfe-Anfrage als erledigt abgeschlossen" },
                            { "triggeredBy", qActor }
                        });

                        Response.Write(js.Serialize(new Dictionary<string, object> {
                            { "status", "ok" },
                            { "mode", "audit" },
                            { "id", auditId },
                            { "triggeredBy", qActor }
                        }));
                        return;
                    }

                    // Withdraw a job that the device has not fetched yet
                    if (qOp == "cancel") {
                        string cId = GetDictString(qBody, "id");
                        Dictionary<string, object> cJob = null;
                        using (var cSel = new SQLiteCommand("SELECT Host, PackageId, Version, Action, CreatedAt, TriggeredBy FROM Jobs WHERE Id = @id AND Status = 'pending' LIMIT 1", qConn)) {
                            cSel.Parameters.AddWithValue("@id", cId);
                            using (var cR = cSel.ExecuteReader()) {
                                if (cR.Read()) {
                                    cJob = new Dictionary<string, object> { { "id", cId } };
                                    foreach (string col in new[] { "Host", "PackageId", "Version", "Action", "CreatedAt", "TriggeredBy" })
                                        cJob[char.ToLowerInvariant(col[0]) + col.Substring(1)] = cR[col] as string ?? "";
                                }
                            }
                        }
                        string cNow = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.InvariantCulture);
                        string cLog = "Abgebrochen von " + qActor + ", bevor das Gerät den Auftrag abgeholt hat.";
                        int cRows = 0;
                        if (cJob != null) {
                            using (var cUpd = new SQLiteCommand("UPDATE Jobs SET Status = 'failed', CompletedAt = @now, OutputLog = @log, TimedOutByServer = 0 WHERE Id = @id AND Status = 'pending'", qConn)) {
                                cUpd.Parameters.AddWithValue("@now", cNow);
                                cUpd.Parameters.AddWithValue("@log", cLog);
                                cUpd.Parameters.AddWithValue("@id", cId);
                                cRows = cUpd.ExecuteNonQuery();
                            }
                        }
                        if (cRows == 0) {
                            Response.StatusCode = 409;
                            Response.Write("{\"status\":\"error\",\"message\":\"The device has already fetched this job\"}");
                            return;
                        }
                        cJob["status"] = "failed"; cJob["completedAt"] = cNow; cJob["outputLog"] = cLog;
                        ArchiveAuditEntryToDailyFile(Server, cJob);
                        AppendNotificationHistoryLine(qConn, (string)cJob["host"], "\uD83D\uDEAB Auftrag abgebrochen: " + cJob["packageId"] + " (Job #" + cId + ")", qActor);
                        Response.Write("{\"status\":\"ok\"}");
                        return;
                    }

                    var rawJobs = new List<Dictionary<string, object>>();
                    object jobsObj;
                    if (qBody != null && qBody.TryGetValue("jobs", out jobsObj) && jobsObj is System.Collections.IEnumerable && !(jobsObj is string)) {
                        foreach (object elem in (System.Collections.IEnumerable)jobsObj) {
                            var d = elem as Dictionary<string, object>;
                            if (d != null) rawJobs.Add(d);
                        }
                    } else if (qBody != null && !string.IsNullOrEmpty(GetDictString(qBody, "host"))) {
                        rawJobs.Add(qBody);
                    }

                    if (rawJobs.Count == 0 || rawJobs.Count > 1000) {
                        Response.StatusCode = 400;
                        Response.Write("{\"status\":\"error\",\"message\":\"Invalid jobs payload\"}");
                        return;
                    }

                    int createdCount = 0;
                    int dupCount = 0;
                    int invalidCount = 0;
                    int lastRejectStatus = 400;
                    string lastRejectMessage = "";
                    int heldCount = 0;
                    string heldMessage = "";
                    var holds = UpdateHolds.Load(qConn);
                    string lastJobId = "";
                    string batchNow = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.InvariantCulture);

                    EnsureDockerStackPoliciesSchema(qConn);
                    using (var qTran = qConn.BeginTransaction()) {
                        foreach (var item in rawJobs) {
                            string tHost = GetDictString(item, "host").ToUpperInvariant();
                            string tPkg = GetDictString(item, "packageId");
                            string tAct = GetDictString(item, "action");
                            if (string.IsNullOrEmpty(tAct)) tAct = "install";
                            string tVer = GetDictString(item, "version");

                            if (string.IsNullOrEmpty(tHost) || string.IsNullOrEmpty(tPkg) ||
                                !Regex.IsMatch(tHost, @"^[A-Z0-9][A-Z0-9\-_\.]{0,62}$") ||
                                !Regex.IsMatch(tPkg, @"^[a-zA-Z0-9\._\-\s]{1,128}$") ||
                                !Regex.IsMatch(tAct, @"^(?i)(install|upgrade|uninstall|kbinstall)$") ||
                                (!string.IsNullOrEmpty(tVer) && !Regex.IsMatch(tVer, @"^[a-zA-Z0-9\.\-\+_]{1,64}$"))) {
                                invalidCount++;
                                continue;
                            }

                            string hold = holds.RefuseJob(tHost, tAct, tPkg);
                            if (hold != null) {
                                invalidCount++;
                                heldCount++;
                                heldMessage = hold;
                                lastRejectStatus = 403;
                                lastRejectMessage = heldMessage;
                                continue;
                            }

                            int dkRegSt;
                            string dkRegErr;
                            string dkRegDup;
                            if (!ValidateAndAuthorizeDockerJobInRegister(qConn, qTran, js, tHost, ref tPkg, ref tAct, tVer, out dkRegSt, out dkRegErr, out dkRegDup)) {
                                if (dkRegSt >= 500) {
                                    Response.StatusCode = dkRegSt;
                                    Response.Write(js.Serialize(new Dictionary<string, object> {
                                        { "status", "error" },
                                        { "message", dkRegErr }
                                    }));
                                    return;
                                }
                                invalidCount++;
                                lastRejectStatus = dkRegSt;
                                lastRejectMessage = dkRegErr;
                                continue;
                            }
                            if (!string.IsNullOrEmpty(dkRegDup)) {
                                dupCount++;
                                lastJobId = dkRegDup;
                                continue;
                            }

                            string existingJobId = null;
                            using (var dupCmd = new SQLiteCommand("SELECT Id FROM Jobs WHERE UPPER(Host) = @host AND LOWER(PackageId) = LOWER(@pkg) AND LOWER(Action) = LOWER(@act) AND Status IN ('pending', 'in_progress') LIMIT 1", qConn, qTran)) {
                                dupCmd.Parameters.AddWithValue("@host", tHost);
                                dupCmd.Parameters.AddWithValue("@pkg", tPkg);
                                dupCmd.Parameters.AddWithValue("@act", tAct);
                                existingJobId = dupCmd.ExecuteScalar() as string;
                            }
                            if (!string.IsNullOrEmpty(existingJobId)) {
                                dupCount++;
                                lastJobId = existingJobId;
                                continue;
                            }

                            string jobId = Guid.NewGuid().ToString("N").Substring(0, 8);
                            lastJobId = jobId;
                            using (var insCmd = new SQLiteCommand("INSERT INTO Jobs (Id, Host, PackageId, Version, Action, Status, CreatedAt, CompletedAt, OutputLog, TriggeredBy) VALUES (@id, @host, @pkg, @ver, @act, 'pending', @date, '', '', @by)", qConn, qTran)) {
                                insCmd.Parameters.AddWithValue("@id", jobId);
                                insCmd.Parameters.AddWithValue("@host", tHost);
                                insCmd.Parameters.AddWithValue("@pkg", tPkg);
                                insCmd.Parameters.AddWithValue("@ver", tVer);
                                insCmd.Parameters.AddWithValue("@act", tAct);
                                insCmd.Parameters.AddWithValue("@date", batchNow);
                                insCmd.Parameters.AddWithValue("@by", qActor);
                                insCmd.ExecuteNonQuery();
                            }

                            try {
                                List<string> hList = null;
                                int actCnt = 0;
                                using (var selH = new SQLiteCommand("SELECT Actions, ActionHistory FROM Clients WHERE UPPER(Host) = @host LIMIT 1", qConn, qTran)) {
                                    selH.Parameters.AddWithValue("@host", tHost);
                                    using (var rH = selH.ExecuteReader()) {
                                        if (rH.Read()) {
                                            try { actCnt = Convert.ToInt32(rH["Actions"]); } catch { actCnt = 0; }
                                            string rawH = rH["ActionHistory"] as string;
                                            if (!string.IsNullOrWhiteSpace(rawH)) {
                                                try { hList = js.Deserialize<List<string>>(rawH); } catch {}
                                            }
                                        }
                                    }
                                }
                                if (hList != null) {
                                    string qPveDisp = FormatPveQueueActionLabel(tPkg);
                                    hList.Insert(0, "[" + batchNow + "] Auftrag eingereiht: " + (!string.IsNullOrEmpty(qPveDisp) ? qPveDisp : (tAct + " " + tPkg)) + " (Job #" + jobId + ") [by:" + qActor + "]");
                                    if (hList.Count > 25) hList = hList.GetRange(0, 25);
                                    using (var updH = new SQLiteCommand("UPDATE Clients SET Actions = @act, ActionHistory = @hist WHERE UPPER(Host) = @host", qConn, qTran)) {
                                        updH.Parameters.AddWithValue("@act", actCnt + 1);
                                        updH.Parameters.AddWithValue("@hist", js.Serialize(hList));
                                        updH.Parameters.AddWithValue("@host", tHost);
                                        updH.ExecuteNonQuery();
                                    }
                                }
                            } catch {}

                            createdCount++;
                        }
                        qTran.Commit();
                    }

                    int acceptedTotal = createdCount + dupCount;
                    if (acceptedTotal == 0 && invalidCount > 0) {
                        Response.StatusCode = lastRejectStatus >= 400 ? lastRejectStatus : 400;
                        Response.Write(js.Serialize(new Dictionary<string, object> {
                            { "status", "error" },
                            { "message", !string.IsNullOrEmpty(lastRejectMessage) ? lastRejectMessage : "All job entries were invalid" },
                            { "held", heldCount },
                            { "heldMessage", heldMessage }
                        }));
                        return;
                    }

                    Response.Write(js.Serialize(new Dictionary<string, object> {
                        { "status", "ok" },
                        { "queued", createdCount },
                        { "alreadyQueued", dupCount },
                        { "accepted", acceptedTotal },
                        { "invalid", invalidCount },
                        { "held", heldCount },
                        { "heldMessage", heldMessage },
                        { "jobId", lastJobId },
                        { "triggeredBy", qActor }
                    }));
                    return;
                }
            } catch (Exception ex) {
                Response.StatusCode = 500;
                Response.Write("{\"status\":\"error\",\"message\":\"" + ex.Message.Replace("\"", "'") + "\"}");
                return;
            }
        }

        // =========================================================================
        // TÜR 0p: Persistentes 24/7 Read-Only Pikett-Token & Kompakter Alarm-Poll (Android-App)
        //         Darf AUSSCHLIESSLICH Alarm-Zusammenfassungen lesen (keine Passwörter, kein Bootstrap-Token, keine Schreibrechte!)
        // =========================================================================
        if (Request.QueryString["pikett_token"] == "1") {
            string pktLiveUser = ResolveAutheliaUsername(Request);
            if (string.IsNullOrEmpty(pktLiveUser)) {
                Response.StatusCode = 401;
                Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Authelia 2FA login required\"}");
                return;
            }
            long pktExp;
            string issuedTok = IssuePikettReadOnlyToken(pktLiveUser, out pktExp);
            Response.AddHeader("Cache-Control", "no-store, no-cache, must-revalidate");
            Response.Write(js.Serialize(new Dictionary<string, object> {
                { "status", "ok" },
                { "user", pktLiveUser },
                { "pikettToken", issuedTok },
                { "expiresAt", pktExp }
            }));
            return;
        }

        if (Request.QueryString["pikett_poll"] == "1") {
            string liveSessionUser = ResolveAutheliaUsername(Request);
            string hdrPikettTok = (Request.Headers["X-Pikett-Token"] ?? "").Trim();
            string pktTokUser = "";
            long pktTokExp = 0L;
            bool validPktTok = ValidatePikettReadOnlyToken(hdrPikettTok, out pktTokUser, out pktTokExp);

            if (string.IsNullOrEmpty(liveSessionUser) && !validPktTok) {
                Response.StatusCode = 401;
                Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Valid Pikett token or Authelia session required\"}");
                return;
            }

            var helpList = new List<Dictionary<string, object>>();
            var zbxList = new List<Dictionary<string, object>>();
            var quarList = new List<Dictionary<string, object>>();

            try {
                using (var conn = new SQLiteConnection(connStr)) {
                    conn.Open();
                    EnsureLocationsSchemaAndSeed(conn);
                    EnsureClientsApprovalSchema(conn);
                    EnsureZabbixSchema(conn);

                    // 1. Aktive Desktop-Hilfe-Anfragen (schneller SQL-Vorfilter auf ActionHistory)
                    if (SqliteTableExists(conn, "Clients")) {
                        using (var hCmd = new SQLiteCommand("SELECT Host, Ip, Location, ActionHistory FROM Clients WHERE Approved != 0 AND ActionHistory LIKE '%HILFE-ANFRAGE%' LIMIT 150", conn))
                        using (var hr = hCmd.ExecuteReader()) {
                            while (hr.Read()) {
                                string hh = (hr["Host"] as string ?? "").Trim();
                                if (string.IsNullOrEmpty(hh) || IsHostBlacklisted(hh, conn)) continue;
                                string rawHist = hr["ActionHistory"] as string ?? "";
                                if (string.IsNullOrEmpty(rawHist)) continue;
                                List<string> histArr = null;
                                try { histArr = js.Deserialize<List<string>>(rawHist); } catch {}
                                if (histArr == null || histArr.Count == 0) continue;
                                int idxResolved = -1;
                                int idxRequest = -1;
                                string reqEntry = "";
                                for (int hi = 0; hi < histArr.Count; hi++) {
                                    string entry = histArr[hi] ?? "";
                                    string up = entry.ToUpperInvariant();
                                    if (idxResolved < 0 && (up.Contains("HILFE-ERLEDIGT") || up.Contains("REMOTE-HILFE-ANFRAGE ABGESCHLOSSEN"))) {
                                        idxResolved = hi;
                                    }
                                    if (idxRequest < 0 && up.Contains("HILFE-ANFRAGE")) {
                                        idxRequest = hi;
                                        reqEntry = entry;
                                    }
                                }
                                if (idxRequest >= 0 && (idxResolved < 0 || idxRequest < idxResolved)) {
                                    string skTmp, pktHelpLoc;
                                    double latTmp, lonTmp;
                                    ResolveClientLocationWithKey(hh, hr["Ip"] as string ?? "", hr["Location"] as string ?? "", out skTmp, out pktHelpLoc, out latTmp, out lonTmp);
                                    helpList.Add(new Dictionary<string, object> {
                                        { "host", hh },
                                        { "location", pktHelpLoc },
                                        { "entry", reqEntry }
                                    });
                                }
                            }
                        }

                        // 2. Offene Onboarding-Quarantäne-Geräte (Approved = 0)
                        using (var qCmd = new SQLiteCommand("SELECT Host, Ip, SysInfo FROM Clients WHERE Approved = 0 ORDER BY rowid DESC LIMIT 60", conn))
                        using (var qr = qCmd.ExecuteReader()) {
                            while (qr.Read()) {
                                string qh = (qr["Host"] as string ?? "").Trim();
                                if (string.IsNullOrEmpty(qh) || IsHostBlacklisted(qh, conn)) continue;
                                string osLbl = "";
                                string sRaw = qr["SysInfo"] as string ?? "";
                                if (!string.IsNullOrEmpty(sRaw)) {
                                    try {
                                        var sd = js.Deserialize<Dictionary<string, object>>(sRaw);
                                        if (sd != null && sd.ContainsKey("os") && sd["os"] != null) osLbl = Convert.ToString(sd["os"]).Trim();
                                    } catch {}
                                }
                                quarList.Add(new Dictionary<string, object> {
                                    { "host", qh },
                                    { "ip", (qr["Ip"] as string ?? "").Trim() },
                                    { "os", osLbl }
                                });
                            }
                        }
                    }

                    // 3. Aktive Zabbix-Infrastruktur-Alarme (Severity >= 3)
                    using (var zCmd = new SQLiteCommand("SELECT AlertKey, SiteKey, Location, SenderIp, HostName, Severity, SeverityLabel, TriggerName FROM ZabbixAlerts WHERE Status = 'PROBLEM' AND Severity >= 3 ORDER BY Severity DESC, UpdatedAtUtc DESC, rowid DESC LIMIT 300", conn))
                    using (var zr = zCmd.ExecuteReader()) {
                        while (zr.Read()) {
                            string zh = (zr["HostName"] as string ?? "").Trim();
                            string zIp = (zr["SenderIp"] as string ?? "").Trim();
                            string zSk, zLoc;
                            double zLat, zLon;
                            ResolveClientLocationWithKey(zh, zIp, zr["Location"] as string ?? "", out zSk, out zLoc, out zLat, out zLon);
                            zbxList.Add(new Dictionary<string, object> {
                                { "alertKey", zr["AlertKey"] as string ?? "" },
                                { "hostName", zh },
                                { "severity", Convert.ToInt32(zr["Severity"]) },
                                { "severityLabel", zr["SeverityLabel"] as string ?? "Average" },
                                { "triggerName", zr["TriggerName"] as string ?? "" },
                                { "location", zLoc }
                            });
                        }
                    }
                }
            } catch {}

            var pktResp = new Dictionary<string, object> {
                { "status", "ok" },
                { "helpRequests", helpList },
                { "zabbixAlerts", zbxList },
                { "pendingApprovals", quarList }
            };
            if (!string.IsNullOrEmpty(liveSessionUser) && (!validPktTok || (pktTokExp - GetUnixTimeSecondsNow()) < (45L * 86400L))) {
                long newExp;
                string newTok = IssuePikettReadOnlyToken(liveSessionUser, out newExp);
                if (!string.IsNullOrEmpty(newTok)) {
                    pktResp["pikettToken"] = newTok;
                    pktResp["pikettTokenExpiresAt"] = newExp;
                }
            }
            Response.AddHeader("Cache-Control", "no-store, no-cache, must-revalidate");
            Response.Write(js.Serialize(pktResp));
            return;
        }

        // =========================================================================
        // TÜR 0a: Zabbix Live-Abfrage für das Dashboard (STRENG AUTHELIA-2FA GESCHÜTZT)
        // =========================================================================
        if (Request.QueryString["zabbix_live"] == "1") {
            string autheliaUser = ResolveAutheliaUsername(Request);
            if (string.IsNullOrEmpty(autheliaUser)) {
                Response.StatusCode = 401;
                Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Authelia 2FA login required\"}");
                return;
            }

            var alerts = new List<Dictionary<string, object>>();
            try {
                using (var conn = new SQLiteConnection(connStr)) {
                    conn.Open();
                    EnsureZabbixSchema(conn);
                    using (var cmd = new SQLiteCommand("SELECT AlertKey, SiteKey, Location, Lat, Lon, SenderIp, EventId, HostName, HostIp, Severity, SeverityLabel, TriggerName, Status, EventTime, UpdatedAt FROM ZabbixAlerts WHERE Status = 'PROBLEM' AND Severity >= 3 ORDER BY Severity DESC, UpdatedAtUtc DESC, rowid DESC LIMIT 300", conn)) {
                        using (var r = cmd.ExecuteReader()) {
                            while (r.Read()) {
                                string rowHost = (r["HostName"] as string ?? "").Trim();
                                string rowSenderIp = (r["SenderIp"] as string ?? "").Trim();
                                string zlSiteKey, zlLocName;
                                double zlLat, zlLon;
                                ResolveClientLocationWithKeyConn(conn, rowHost, rowSenderIp, r["Location"] as string ?? "", out zlSiteKey, out zlLocName, out zlLat, out zlLon);

                                alerts.Add(new Dictionary<string, object> {
                                    { "alertKey", r["AlertKey"] as string ?? "" },
                                    { "siteKey", !string.IsNullOrEmpty(r["SiteKey"] as string) ? (r["SiteKey"] as string) : zlSiteKey },
                                    { "location", zlLocName },
                                    { "lat", zlLat },
                                    { "lon", zlLon },
                                    { "senderIp", rowSenderIp },
                                    { "eventId", r["EventId"] as string ?? "" },
                                    { "hostName", rowHost },
                                    { "hostIp", r["HostIp"] as string ?? "" },
                                    { "severity", Convert.ToInt32(r["Severity"]) },
                                    { "severityLabel", r["SeverityLabel"] as string ?? "Average" },
                                    { "triggerName", r["TriggerName"] as string ?? "" },
                                    { "eventTime", r["EventTime"] as string ?? "" },
                                    { "updatedAt", r["UpdatedAt"] as string ?? "" }
                                });
                            }
                        }
                    }
                }
            } catch {}

            Response.Write(js.Serialize(new Dictionary<string, object> {
                { "status", "ok" },
                { "alerts", alerts }
            }));
            return;
        }

        // =========================================================================
        // TÜR 0b: Zabbix Alarm im Dashboard quittieren (STRENG AUTHELIA-2FA + POST GESCHÜTZT)
        // =========================================================================
        if (Request.QueryString["zabbix_ack"] == "1") {
            if (!IsAllowedStateMutationRequest(Request)) {
                Response.StatusCode = 405;
                Response.Write("{\"status\":\"error\",\"message\":\"POST required (same-origin)\"}");
                return;
            }
            string autheliaUser = ResolveAutheliaUsername(Request);
            if (string.IsNullOrEmpty(autheliaUser)) {
                Response.StatusCode = 401;
                Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Authelia 2FA login required\"}");
                return;
            }

            Dictionary<string, object> ackBody = null;
            try {
                Request.InputStream.Position = 0;
                using (var ackSr = new StreamReader(Request.InputStream, Encoding.UTF8)) {
                    string ackRaw = ackSr.ReadToEnd();
                    if (!string.IsNullOrWhiteSpace(ackRaw) && ackRaw.TrimStart().StartsWith("{")) {
                        ackBody = js.Deserialize<Dictionary<string, object>>(ackRaw);
                    }
                }
            } catch {}

            string targetKey = (Request["key"] ?? GetDictString(ackBody, "key")).Trim();
            string allVal = (Request["all"] ?? GetDictString(ackBody, "all")).Trim().ToLowerInvariant();
            bool ackAll = allVal == "1" || allVal == "true";
            string nowStr = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss");
            long nowUtcSec = GetUnixTimeSecondsNow();
            int affected = 0;

            try {
                using (var conn = new SQLiteConnection(connStr)) {
                    conn.Open();
                    EnsureZabbixSchema(conn);
                    if (ackAll) {
                        using (var cmd = new SQLiteCommand("UPDATE ZabbixAlerts SET Status = 'ACKNOWLEDGED', ResolvedAt = @now, UpdatedAt = @now, UpdatedAtUtc = @nowUtc, AcknowledgedBy = @by WHERE Status = 'PROBLEM'", conn)) {
                            cmd.Parameters.AddWithValue("@now", nowStr);
                            cmd.Parameters.AddWithValue("@nowUtc", nowUtcSec);
                            cmd.Parameters.AddWithValue("@by", autheliaUser);
                            affected = cmd.ExecuteNonQuery();
                        }
                    } else if (!string.IsNullOrEmpty(targetKey)) {
                        using (var cmd = new SQLiteCommand("UPDATE ZabbixAlerts SET Status = 'ACKNOWLEDGED', ResolvedAt = @now, UpdatedAt = @now, UpdatedAtUtc = @nowUtc, AcknowledgedBy = @by WHERE AlertKey = @key", conn)) {
                            cmd.Parameters.AddWithValue("@now", nowStr);
                            cmd.Parameters.AddWithValue("@nowUtc", nowUtcSec);
                            cmd.Parameters.AddWithValue("@by", autheliaUser);
                            cmd.Parameters.AddWithValue("@key", targetKey);
                            affected = cmd.ExecuteNonQuery();
                        }
                    }
                }
                Response.Write(js.Serialize(new Dictionary<string, object> {
                    { "status", "ok" },
                    { "acknowledgedBy", autheliaUser },
                    { "affected", affected }
                }));
            } catch (Exception ex) {
                Response.StatusCode = 500;
                Response.Write("{\"status\":\"error\",\"message\":\"" + ex.Message.Replace("\"", "'") + "\"}");
            }
            return;
        }

        // =========================================================================
        // TÜR 0c: Zabbix 7.4 Webhook-Eingang (X-Zabbix-Token gesichert)
        // =========================================================================
        if (Request.QueryString["zabbix"] == "1") {
            if (Request.ContentLength > 262144) {
                Response.StatusCode = 413;
                Response.Write("{\"status\":\"error\",\"message\":\"Zabbix payload too large\"}");
                return;
            }
            string hdrToken = (Request.Headers["X-Zabbix-Token"] ?? "").Trim();
            if (!IsValidZabbixWebhookToken(hdrToken)) {
                Response.StatusCode = 401;
                Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Invalid or missing X-Zabbix-Token header\"}");
                return;
            }

            string bodyRaw = "";
            try {
                Request.InputStream.Position = 0;
                using (var sr = new StreamReader(Request.InputStream, Encoding.UTF8)) { bodyRaw = sr.ReadToEnd(); }
            } catch {}
            Dictionary<string, object> payload = null;
            if (!string.IsNullOrWhiteSpace(bodyRaw)) {
                try { payload = js.Deserialize<Dictionary<string, object>>(bodyRaw); } catch {}
            }

            string senderIp = ResolveTrustedClientIp(Request);

            string eventId = GetDictString(payload, "event_id", "eventId");
            if (string.IsNullOrEmpty(eventId) || eventId.StartsWith("{", StringComparison.Ordinal)) {
                eventId = "TEST-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss");
            }

            string rawStatus = GetDictString(payload, "event_value", "status", "operation_mode").ToUpperInvariant();
            bool isRecovery = (rawStatus == "0" || rawStatus == "OK" || rawStatus == "RESOLVED" || rawStatus == "RECOVERY");

            string sevRaw = GetDictString(payload, "event_nseverity", "nseverity", "severity");
            int nseverity = 4;
            if (!string.IsNullOrEmpty(sevRaw) && !sevRaw.StartsWith("{", StringComparison.Ordinal)) {
                if (!int.TryParse(sevRaw, out nseverity)) nseverity = 3;
            }
            string sevLabel = GetSeverityLabel(nseverity, GetDictString(payload, "event_severity", "severityLabel"));

            string zHost = GetDictString(payload, "host_name", "host", "hostName");
            if (string.IsNullOrEmpty(zHost) || zHost.StartsWith("{", StringComparison.Ordinal)) {
                zHost = "ZABBIX-TEST-HOST";
            }

            string zHostIp = GetDictString(payload, "host_ip", "hostIp");
            if (zHostIp.StartsWith("{", StringComparison.Ordinal)) zHostIp = "";

            string triggerName = GetDictString(payload, "event_name", "triggerName", "subject", "message");
            if (string.IsNullOrEmpty(triggerName) || triggerName.StartsWith("{", StringComparison.Ordinal)) {
                triggerName = "Zabbix Test-Alarm (Verbindung zum RMM-Server erfolgreich)";
            }

            string eventTime = GetDictString(payload, "event_time", "eventTime");
            string nowFormatted = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss");
            long nowUtcSec = GetUnixTimeSecondsNow();
            if (string.IsNullOrEmpty(eventTime) || eventTime.Contains("{")) {
                eventTime = nowFormatted;
            }

            string siteOverride = GetDictString(payload, "site_override", "site");
            string zSiteKey, zLocName;
            double zLat, zLon;
            ResolveClientLocationWithKey(zHost, senderIp, siteOverride, out zSiteKey, out zLocName, out zLat, out zLon);

            string alertKey = zSiteKey + "|" + eventId;

            try {
                using (var conn = new SQLiteConnection(connStr)) {
                    conn.Open();
                    EnsureZabbixSchema(conn);

                    if (isRecovery) {
                        int resolvedRows = 0;
                        using (var resCmd = new SQLiteCommand("UPDATE ZabbixAlerts SET Status = 'RESOLVED', ResolvedAt = @now, UpdatedAt = @now, UpdatedAtUtc = @nowUtc WHERE AlertKey = @key AND Status = 'PROBLEM'", conn)) {
                            resCmd.Parameters.AddWithValue("@now", nowFormatted);
                            resCmd.Parameters.AddWithValue("@nowUtc", nowUtcSec);
                            resCmd.Parameters.AddWithValue("@key", alertKey);
                            resolvedRows = resCmd.ExecuteNonQuery();
                        }
                        Response.Write(js.Serialize(new Dictionary<string, object> {
                            { "status", "resolved" },
                            { "alertKey", alertKey },
                            { "location", zLocName },
                            { "resolvedCount", resolvedRows }
                        }));
                        return;
                    }

                    // Filter: Nur Average (3), High (4) und Disaster (5) aufzeichnen
                    if (nseverity < 3) {
                        Response.Write(js.Serialize(new Dictionary<string, object> {
                            { "status", "ignored_below_threshold" },
                            { "severity", nseverity },
                            { "minSeverity", 3 }
                        }));
                        return;
                    }

                    using (var upCmd = new SQLiteCommand(@"
INSERT INTO ZabbixAlerts (AlertKey, SiteKey, Location, Lat, Lon, SenderIp, EventId, HostName, HostIp, Severity, SeverityLabel, TriggerName, Status, EventTime, UpdatedAt, UpdatedAtUtc, ResolvedAt, AcknowledgedBy)
VALUES (@key, @skey, @loc, @lat, @lon, @sip, @eid, @host, @hip, @sev, @sevLbl, @trig, 'PROBLEM', @etime, @now, @nowUtc, NULL, NULL)
ON CONFLICT(AlertKey) DO UPDATE SET
    SiteKey = @skey, Location = @loc, Lat = @lat, Lon = @lon, SenderIp = @sip,
    HostName = @host, HostIp = @hip, Severity = @sev, SeverityLabel = @sevLbl,
    TriggerName = @trig, Status = 'PROBLEM', UpdatedAt = @now, UpdatedAtUtc = @nowUtc, ResolvedAt = NULL, AcknowledgedBy = NULL
", conn)) {
                        upCmd.Parameters.AddWithValue("@key", alertKey);
                        upCmd.Parameters.AddWithValue("@skey", zSiteKey);
                        upCmd.Parameters.AddWithValue("@loc", zLocName);
                        upCmd.Parameters.AddWithValue("@lat", zLat);
                        upCmd.Parameters.AddWithValue("@lon", zLon);
                        upCmd.Parameters.AddWithValue("@sip", senderIp);
                        upCmd.Parameters.AddWithValue("@eid", eventId);
                        upCmd.Parameters.AddWithValue("@host", zHost);
                        upCmd.Parameters.AddWithValue("@hip", zHostIp);
                        upCmd.Parameters.AddWithValue("@sev", nseverity);
                        upCmd.Parameters.AddWithValue("@sevLbl", sevLabel);
                        upCmd.Parameters.AddWithValue("@trig", triggerName);
                        upCmd.Parameters.AddWithValue("@etime", eventTime);
                        upCmd.Parameters.AddWithValue("@now", nowFormatted);
                        upCmd.Parameters.AddWithValue("@nowUtc", nowUtcSec);
                        upCmd.ExecuteNonQuery();
                    }

                    try {
                        using (var pruneCmd = new SQLiteCommand("DELETE FROM ZabbixAlerts WHERE Status <> 'PROBLEM' AND rowid NOT IN (SELECT rowid FROM ZabbixAlerts WHERE Status <> 'PROBLEM' ORDER BY rowid DESC LIMIT 200)", conn)) {
                            pruneCmd.ExecuteNonQuery();
                        }
                    } catch {}
                }

                Response.Write(js.Serialize(new Dictionary<string, object> {
                    { "status", "recorded" },
                    { "alertKey", alertKey },
                    { "siteKey", zSiteKey },
                    { "location", zLocName },
                    { "severity", nseverity }
                }));
            } catch (Exception ex) {
                Response.StatusCode = 500;
                Response.Write("{\"status\":\"error\",\"message\":\"" + ex.Message.Replace("\"", "'") + "\"}");
            }
            return;
        }

        // =========================================================================
        // TÜR 0C: CVE-Detailbefunde pro Host & Flotten-Cockpit (STRENG AUTHELIA-2FA GESCHÜTZT)
        // =========================================================================
        if (Request.QueryString["cve_findings"] == "1") {
            string autheliaCveUser = ResolveAutheliaUsername(Request);
            if (string.IsNullOrEmpty(autheliaCveUser)) {
                Response.StatusCode = 401;
                Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Authelia 2FA login required\"}");
                return;
            }

            string qHost = (Request.QueryString["host"] ?? "").Trim().ToUpperInvariant();
            bool fetchAll = (Request.QueryString["all"] == "1");

            try {
                using (var cveConn = new SQLiteConnection(connStr)) {
                    cveConn.Open();
                    EnsureCveSchema(cveConn);

                    if (!fetchAll && !string.IsNullOrEmpty(qHost)) {
                        using (var hCmd = new SQLiteCommand("SELECT Host, Platform, OsSummary, ComponentsCount, TotalCount, CriticalCount, HighCount, MediumCount, LowCount, KevCount, MaxRiskScore, MaxCvss, FindingsJson, ScanStatus, LastError, ScannedAt, ScannedAtUtc FROM ClientCveStatus WHERE UPPER(Host) = @h LIMIT 1", cveConn)) {
                            hCmd.Parameters.AddWithValue("@h", qHost);
                            using (var r = hCmd.ExecuteReader()) {
                                if (r.Read()) {
                                    object parsedFindings = new object[0];
                                    string fRaw = r["FindingsJson"] as string ?? "[]";
                                    try { parsedFindings = js.DeserializeObject(fRaw) ?? new object[0]; } catch {}
                                    Response.Write(js.Serialize(new Dictionary<string, object> {
                                        { "status", "ok" },
                                        { "host", qHost },
                                        { "platform", r["Platform"] as string ?? "" },
                                        { "osSummary", r["OsSummary"] as string ?? "" },
                                        { "componentsCount", SafeDbInt(r["ComponentsCount"]) },
                                        { "total", SafeDbInt(r["TotalCount"]) },
                                        { "critical", SafeDbInt(r["CriticalCount"]) },
                                        { "high", SafeDbInt(r["HighCount"]) },
                                        { "medium", SafeDbInt(r["MediumCount"]) },
                                        { "low", SafeDbInt(r["LowCount"]) },
                                        { "kevCount", SafeDbInt(r["KevCount"]) },
                                        { "maxRiskScore", SafeDbDouble(r["MaxRiskScore"]) },
                                        { "maxCvss", SafeDbDouble(r["MaxCvss"]) },
                                        { "scanStatus", r["ScanStatus"] as string ?? "ok" },
                                        { "lastError", r["LastError"] as string ?? "" },
                                        { "scannedAt", r["ScannedAt"] as string ?? "" },
                                        { "scannedAtUtc", r["ScannedAtUtc"] as string ?? "" },
                                        { "queuedRepoPackages", ReadPendingRepoPackageQueue(cveConn) },
                                        { "findings", parsedFindings }
                                    }));
                                    return;
                                }
                            }
                        }
                        Response.Write(js.Serialize(new Dictionary<string, object> {
                            { "status", "ok" },
                            { "host", qHost },
                            { "scanStatus", "never" },
                            { "total", 0 },
                            { "critical", 0 },
                            { "high", 0 },
                            { "medium", 0 },
                            { "low", 0 },
                            { "kevCount", 0 },
                            { "findings", new object[0] }
                        }));
                        return;
                    }

                    EnsureLocationsSchemaAndSeed(cveConn);
                    EnsureLocationCacheLoaded(cveConn);
                    var hostIpMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    using (var cCmd = new SQLiteCommand("SELECT Host, Ip FROM Clients", cveConn))
                    using (var cr = cCmd.ExecuteReader()) {
                        while (cr.Read()) {
                            string ch = (cr["Host"] as string ?? "").Trim().ToUpperInvariant();
                            if (string.IsNullOrEmpty(ch) || IsHostBlacklisted(ch, cveConn)) continue;
                            hostIpMap[ch] = (cr["Ip"] as string ?? "").Trim();
                        }
                    }

                    int scannedHosts = 0, kevTotal = 0, critTotal = 0, highTotal = 0, medTotal = 0, lowTotal = 0;
                    var fleetFindings = new List<Dictionary<string, object>>();

                    using (var allCmd = new SQLiteCommand("SELECT Host, Platform, OsSummary, ComponentsCount, TotalCount, CriticalCount, HighCount, MediumCount, LowCount, KevCount, FindingsJson, ScanStatus, ScannedAt FROM ClientCveStatus", cveConn))
                    using (var ar = allCmd.ExecuteReader()) {
                        while (ar.Read()) {
                            string ah = (ar["Host"] as string ?? "").Trim().ToUpperInvariant();
                            string hip;
                            if (string.IsNullOrEmpty(ah) || !hostIpMap.TryGetValue(ah, out hip)) continue;

                            string st = (ar["ScanStatus"] as string ?? "ok");
                            if (st == "ok") scannedHosts++;
                            kevTotal += SafeDbInt(ar["KevCount"]);
                            critTotal += SafeDbInt(ar["CriticalCount"]);
                            highTotal += SafeDbInt(ar["HighCount"]);
                            medTotal += SafeDbInt(ar["MediumCount"]);
                            lowTotal += SafeDbInt(ar["LowCount"]);

                            string fSk, fLocName;
                            double fLat, fLon;
                            ResolveClientLocationWithKeyConn(cveConn, ah, hip, "", out fSk, out fLocName, out fLat, out fLon);
                            string plat = ar["Platform"] as string ?? "";
                            string scAt = ar["ScannedAt"] as string ?? "";

                            string fJson = ar["FindingsJson"] as string ?? "[]";
                            try {
                                var fArr = js.Deserialize<List<Dictionary<string, object>>>(fJson);
                                if (fArr != null) {
                                    for (int i = 0; i < fArr.Count && fleetFindings.Count < 1500; i++) {
                                        var item = fArr[i];
                                        if (item == null) continue;
                                        item["host"] = ah;
                                        item["siteKey"] = fSk;
                                        item["location"] = fLocName;
                                        item["platform"] = plat;
                                        item["scannedAt"] = scAt;
                                        fleetFindings.Add(item);
                                    }
                                }
                            } catch {}
                        }
                    }

                    var cveCfg = LoadCveRuntimeConfig(cveConn);
                    Response.Write(js.Serialize(new Dictionary<string, object> {
                        { "status", "ok" },
                        { "cveEnabled", cveCfg.Enabled },
                        { "cveConfigured", !string.IsNullOrEmpty(cveCfg.ServerUrl) && !string.IsNullOrEmpty(cveCfg.ApiToken) },
                        { "queuedRepoPackages", ReadPendingRepoPackageQueue(cveConn) },
                        { "fleetStats", new Dictionary<string, object> {
                            { "totalHosts", hostIpMap.Count },
                            { "scannedHosts", scannedHosts },
                            { "kevTotal", kevTotal },
                            { "criticalTotal", critTotal },
                            { "highTotal", highTotal },
                            { "mediumTotal", medTotal },
                            { "lowTotal", lowTotal }
                        }},
                        { "findings", fleetFindings }
                    }));
                    return;
                }
            } catch (Exception exCve) {
                Response.StatusCode = 500;
                Response.Write("{\"status\":\"error\",\"message\":\"Interner Serverfehler bei der Verarbeitung.\"}");
                return;
            }
        }

        // =========================================================================
        // Weekly upgrade of the Windows agent asks right before it starts: is this device held? (X-Host-Secret)
        // =========================================================================
        if (Request.QueryString["hold_status"] == "1") {
            if (!HasValidEnrolledClientSecret(Request)) {
                Response.StatusCode = 401;
                Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Invalid client secret\"}");
                return;
            }
            try {
                using (var conn = new SQLiteConnection(connStr)) {
                    conn.Open();
                    Response.Write(js.Serialize(new Dictionary<string, object> {
                        { "status", "ok" },
                        { "updateHold", UpdateHolds.Load(conn).Find(Request.QueryString["host"]) != null ? "1" : "0" }
                    }));
                }
            } catch {
                Response.StatusCode = 500;
                Response.Write("{\"status\":\"error\",\"message\":\"Internal server error\"}");
            }
            return;
        }

        // =========================================================================
        // TÜR 1: Live-JSON-Abfrage für das Dashboard (STRENG AUTHELIA-2FA GESCHÜTZT)
        // =========================================================================
        if (Request.QueryString["live"] == "1" || Request.QueryString["get"] == "1") {
            string autheliaUser = ResolveAutheliaUsername(Request);
            if (string.IsNullOrEmpty(autheliaUser)) {
                Response.StatusCode = 401;
                Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Authelia 2FA login required\"}");
                return;
            }

            bool isLitePoll = (Request.QueryString["lite"] == "1");
            var clientList = new List<Dictionary<string, object>>();
            try {
                using (var conn = new SQLiteConnection(connStr)) {
                    conn.Open();
                    EnsureClientsApprovalSchema(conn);
                    EnsureLocationCacheLoaded(conn);

                    var warrantiesByHost = ReadAllHardwareWarranties(conn);
                    var cveSummariesByHost = ReadAllClientCveSummaries(conn);
                    var dockerPoliciesByHost = ReadAllDockerStackPoliciesByHost(conn);
                    var holds = UpdateHolds.Load(conn);
                    var recentActiveHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    DateTime nowLocal = DateTime.Now;

                    using (var cmd = new SQLiteCommand("SELECT Host, Ip, Timestamp, Lat, Lon, Location, Actions, ActionHistory, SysInfo, PendingUpdates, RustDeskId FROM Clients WHERE IFNULL(Approved, 1) != 0", conn)) {
                        using (var reader = cmd.ExecuteReader()) {
                            while (reader.Read()) {
                                string rowHost = (reader["Host"] as string ?? "").Trim();
                                if (string.IsNullOrEmpty(rowHost) || rowHost.Contains("$") || rowHost.IndexOf("COMPUTERNAME", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                                if (IsHostBlacklisted(rowHost, conn)) continue;

                                string rowIp = (reader["Ip"] as string ?? "").Trim();
                                string normSiteKey;
                                string normLoc;
                                double normLat, normLon;
                                ResolveClientLocationWithKeyConn(conn, rowHost, rowIp, "", out normSiteKey, out normLoc, out normLat, out normLon);

                                string rawRdId = SanitizeRustDeskId(reader["RustDeskId"] as string);
                                string tsStr = reader["Timestamp"] as string;

                                bool isRecentlySeen = !isLitePoll;
                                if (isLitePoll && !string.IsNullOrEmpty(tsStr)) {
                                    DateTime parsedTs;
                                    if (DateTime.TryParseExact(tsStr.Trim(), "dd.MM.yyyy HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out parsedTs) ||
                                        DateTime.TryParse(tsStr, out parsedTs)) {
                                        double ageMins = (nowLocal - parsedTs).TotalMinutes;
                                        if (ageMins >= -10.0 && ageMins <= 25.0) isRecentlySeen = true;
                                    } else {
                                        isRecentlySeen = true;
                                    }
                                }
                                if (isRecentlySeen) recentActiveHosts.Add(rowHost);

                                var c = new Dictionary<string, object>();
                                c["host"] = rowHost;
                                c["ip"] = rowIp;
                                c["siteKey"] = normSiteKey;
                                c["timestamp"] = tsStr;
                                c["lat"] = normLat;
                                c["lon"] = normLon;
                                c["location"] = normLoc;
                                c["actions"] = reader["Actions"];
                                c["rustdeskId"] = rawRdId;
                                c["rustdeskPwd"] = "";

                                string histJson = reader["ActionHistory"] as string;
                                try {
                                    c["actionHistory"] = !string.IsNullOrEmpty(histJson) ? js.Deserialize<List<string>>(histJson) : new List<string>();
                                } catch {
                                    c["actionHistory"] = new List<string>();
                                }

                                string sysJson = reader["SysInfo"] as string;
                                try {
                                    c["sysinfo"] = !string.IsNullOrEmpty(sysJson) ? js.Deserialize<Dictionary<string, object>>(sysJson) : null;
                                } catch {
                                    c["sysinfo"] = null;
                                }

                                string pendingJson = reader["PendingUpdates"] as string;
                                try {
                                    c["pendingUpdates"] = !string.IsNullOrEmpty(pendingJson) ? js.Deserialize<object>(pendingJson) : null;
                                } catch {
                                    c["pendingUpdates"] = null;
                                }

                                if (!isRecentlySeen) {
                                    c["packagesOmitted"] = true;
                                }

                                Dictionary<string, object> wDto;
                                warrantiesByHost.TryGetValue(rowHost, out wDto);
                                c["warranty"] = wDto;

                                Dictionary<string, object> cveDto;
                                cveSummariesByHost.TryGetValue(rowHost, out cveDto);
                                c["cve"] = cveDto;
                                c["updateHold"] = holds.Describe(rowHost, normSiteKey);

                                Dictionary<string, Dictionary<string, object>> dkPolDto;
                                if (dockerPoliciesByHost.TryGetValue(rowHost, out dkPolDto) && dkPolDto != null && dkPolDto.Count > 0) {
                                    c["dockerPolicies"] = dkPolDto;
                                }

                                clientList.Add(c);
                            }
                        }
                    }

                    var pkgsByHost = new Dictionary<string, List<Dictionary<string, string>>>(StringComparer.OrdinalIgnoreCase);
                    if (!isLitePoll || recentActiveHosts.Count > 0) {
                        using (var pkgCmd = new SQLiteCommand("SELECT Host, PackageId, Version FROM ClientPackages", conn)) {
                            using (var pkgReader = pkgCmd.ExecuteReader()) {
                                while (pkgReader.Read()) {
                                    string ph = (pkgReader["Host"] as string ?? "").Trim();
                                    if (string.IsNullOrEmpty(ph)) continue;
                                    if (isLitePoll && !recentActiveHosts.Contains(ph)) continue;
                                    List<Dictionary<string, string>> list;
                                    if (!pkgsByHost.TryGetValue(ph, out list)) {
                                        list = new List<Dictionary<string, string>>();
                                        pkgsByHost[ph] = list;
                                    }
                                    list.Add(new Dictionary<string, string> {
                                        { "id", pkgReader["PackageId"] as string },
                                        { "version", pkgReader["Version"] as string }
                                    });
                                }
                            }
                        }
                    }

                    var updatesByHost = new Dictionary<string, List<Dictionary<string, string>>>(StringComparer.OrdinalIgnoreCase);
                    if (!isLitePoll || recentActiveHosts.Count > 0) {
                        try {
                            using (var updCmd = new SQLiteCommand("SELECT Host, KbId, Version FROM ClientUpdates", conn)) {
                                using (var updReader = updCmd.ExecuteReader()) {
                                    while (updReader.Read()) {
                                        string uh = (updReader["Host"] as string ?? "").Trim();
                                        if (string.IsNullOrEmpty(uh)) continue;
                                        if (isLitePoll && !recentActiveHosts.Contains(uh)) continue;
                                        List<Dictionary<string, string>> uList;
                                        if (!updatesByHost.TryGetValue(uh, out uList)) {
                                            uList = new List<Dictionary<string, string>>();
                                            updatesByHost[uh] = uList;
                                        }
                                        uList.Add(new Dictionary<string, string> {
                                            { "id", ((updReader["KbId"] as string) ?? "").ToUpperInvariant() },
                                            { "version", updReader["Version"] as string }
                                        });
                                    }
                                }
                            }
                        } catch {}
                    }

                    for (int ci = 0; ci < clientList.Count; ci++) {
                        var c = clientList[ci];
                        string rHost = c["host"] as string ?? "";
                        if (!c.ContainsKey("packagesOmitted")) {
                            List<Dictionary<string, string>> pkgs;
                            if (!pkgsByHost.TryGetValue(rHost, out pkgs)) {
                                pkgs = new List<Dictionary<string, string>>();
                            }
                            c["installedPackages"] = pkgs;

                            List<Dictionary<string, string>> upds;
                            if (!updatesByHost.TryGetValue(rHost, out upds)) {
                                upds = new List<Dictionary<string, string>>();
                            }
                            c["windowsUpdates"] = upds;
                        }
                    }
                }
                Response.Write(js.Serialize(clientList));
            } catch {
                Response.Write("[]");
            }
            return;
        }

        // =========================================================================
        // TÜR 1L: Linux / Proxmox VE / LXC Bootstrap & Agent-Auslieferung (LF + SHA-256 + Recon-Schutz)
        // =========================================================================
        if (Request.QueryString["linux_install"] == "1" || Request.QueryString["linux_agent"] == "1") {
            string validBtLin;
            if (!IsAuthorizedForAgentDownload(Request, out validBtLin)) {
                Response.Clear();
                Response.StatusCode = 404;
                Response.TrySkipIisCustomErrors = true;
                return;
            }
            bool isAgentPy = (Request.QueryString["linux_agent"] == "1");
            string relFile = isAgentPy ? "~/Linux/crmm-agent.py" : "~/Linux/install.sh";
            string physFile = Server.MapPath(relFile);
            if (!File.Exists(physFile)) {
                Response.Clear();
                Response.StatusCode = 404;
                Response.TrySkipIisCustomErrors = true;
                return;
            }
            string rawContent = File.ReadAllText(physFile, Encoding.UTF8);
            if (rawContent.Length > 0 && rawContent[0] == '\uFEFF') {
                rawContent = rawContent.Substring(1);
            }
            string lfContent = rawContent.Replace("\r\n", "\n").Replace("\r", "\n");

            if (!isAgentPy) {
                string reqSk = (Request.QueryString["siteKey"] ?? "").Trim();
                string safeSk = Regex.IsMatch(reqSk, @"^[A-Za-z0-9._:\-\*]{1,80}$") ? reqSk : "";
                lfContent = lfContent.Replace("__DEFAULT_SITE_KEY__", safeSk);
                lfContent = lfContent.Replace("__DEFAULT_BOOTSTRAP_TOKEN__", validBtLin);
            }

            string sha256Hex = ComputeSha256Hex(lfContent);
            string agentVer = "1.0.0";
            var mVer = Regex.Match(lfContent, @"AGENT_VERSION\s*=\s*""([^""]+)""");
            if (mVer.Success) agentVer = mVer.Groups[1].Value.Trim();

            if (isAgentPy && Request.QueryString["meta"] == "1") {
                Response.ContentType = "application/json; charset=utf-8";
                Response.Write(js.Serialize(new Dictionary<string, object> {
                    { "status", "ok" },
                    { "version", agentVer },
                    { "sha256", sha256Hex }
                }));
                return;
            }

            Response.Clear();
            Response.ContentType = "text/plain; charset=utf-8";
            Response.ContentEncoding = new UTF8Encoding(false);
            Response.AddHeader("Cache-Control", "no-store, no-cache, must-revalidate");
            Response.AddHeader("X-Agent-Sha256", sha256Hex);
            Response.AddHeader("X-Agent-Version", agentVer);
            Response.Write(lfContent);
            return;
        }

        // =========================================================================
        // TÜR 1S: Synology NAS (DSM 5.2 – 7.3+) Bootstrap, Agent & .spk Paket-Download (Recon-Schutz)
        // =========================================================================
        if (Request.QueryString["syno_install"] == "1" || Request.QueryString["syno_agent"] == "1") {
            string validBtSyno;
            if (!IsAuthorizedForAgentDownload(Request, out validBtSyno)) {
                Response.Clear();
                Response.StatusCode = 404;
                Response.TrySkipIisCustomErrors = true;
                return;
            }
            bool isSynoPy = (Request.QueryString["syno_agent"] == "1");
            string relSyno = isSynoPy ? "~/Synology/syno-rmm-agent.py" : "~/Synology/install-synology.sh";
            string physSyno = Server.MapPath(relSyno);
            if (!File.Exists(physSyno)) {
                Response.Clear();
                Response.StatusCode = 404;
                Response.TrySkipIisCustomErrors = true;
                return;
            }
            string rawSyno = File.ReadAllText(physSyno, Encoding.UTF8);
            if (rawSyno.Length > 0 && rawSyno[0] == '\uFEFF') rawSyno = rawSyno.Substring(1);
            string lfSyno = rawSyno.Replace("\r\n", "\n").Replace("\r", "\n");

            if (!isSynoPy) {
                string reqSk = (Request.QueryString["siteKey"] ?? "").Trim();
                string safeSk = Regex.IsMatch(reqSk, @"^[A-Za-z0-9._:\-\*]{1,80}$") ? reqSk : "";
                lfSyno = lfSyno.Replace("__DEFAULT_SITE_KEY__", safeSk);
                lfSyno = lfSyno.Replace("__DEFAULT_BOOTSTRAP_TOKEN__", validBtSyno);
            }

            string synoSha = ComputeSha256Hex(lfSyno);
            string synoVer = "1.0.0";
            var mSynoVer = Regex.Match(lfSyno, @"AGENT_VERSION\s*=\s*""([^""]+)""");
            if (mSynoVer.Success) synoVer = mSynoVer.Groups[1].Value.Trim();

            if (isSynoPy && Request.QueryString["meta"] == "1") {
                Response.ContentType = "application/json; charset=utf-8";
                Response.Write(js.Serialize(new Dictionary<string, object> {
                    { "status", "ok" },
                    { "version", synoVer },
                    { "sha256", synoSha }
                }));
                return;
            }

            Response.Clear();
            Response.ContentType = "text/plain; charset=utf-8";
            Response.ContentEncoding = new UTF8Encoding(false);
            Response.AddHeader("Cache-Control", "no-store, no-cache, must-revalidate");
            Response.AddHeader("X-Agent-Sha256", synoSha);
            Response.AddHeader("X-Agent-Version", synoVer);
            Response.Write(lfSyno);
            return;
        }

        if (!string.IsNullOrEmpty(Request.QueryString["syno_spk"])) {
            if (string.IsNullOrEmpty(ResolveAutheliaUsername(Request))) {
                string secModeSpk = (Request.Headers["Sec-Fetch-Mode"] ?? "").Trim();
                string acceptSpk = Request.Headers["Accept"] ?? "";
                bool isInteractiveBrowserSpk = string.Equals(Request.HttpMethod, "GET", StringComparison.OrdinalIgnoreCase) &&
                    (string.Equals(secModeSpk, "navigate", StringComparison.OrdinalIgnoreCase) ||
                     acceptSpk.IndexOf("text/html", StringComparison.OrdinalIgnoreCase) >= 0);
                if (isInteractiveBrowserSpk) {
                    string rawPathSpk = Request.RawUrl ?? "/register.aspx?syno_spk=dsm7";
                    Response.Clear();
                    Response.Redirect(AppConfig.AuthUrl + "/?rd=" + Uri.EscapeDataString(AppConfig.BaseUrl + rawPathSpk), false);
                    Context.ApplicationInstance.CompleteRequest();
                    return;
                }
                Response.Clear();
                Response.StatusCode = 404;
                Response.TrySkipIisCustomErrors = true;
                return;
            }
            string spkKind = (Request.QueryString["syno_spk"] ?? "").Trim().ToLowerInvariant();
            bool wantDsm7 = (spkKind != "dsm6" && spkKind != "dsm5-6" && spkKind != "dsm5");
            string suffix = wantDsm7 ? "dsm7.spk" : "dsm5-6.spk";
            string synoFolder = Server.MapPath("~/Synology");
            string spkPath = Path.Combine(synoFolder, "crmm-" + suffix);
            if (!File.Exists(spkPath)) {
                Response.Clear();
                Response.StatusCode = 404;
                Response.TrySkipIisCustomErrors = true;
                return;
            }

            byte[] spkBytes = File.ReadAllBytes(spkPath);
            string baseSpkName = Path.GetFileNameWithoutExtension(spkPath);
            string reqSk = (Request.QueryString["siteKey"] ?? "").Trim();
            string safeSk = Regex.IsMatch(reqSk, @"^[A-Za-z0-9._:\-]{1,60}$") ? reqSk : "";

            if (!string.IsNullOrEmpty(safeSk) && safeSk.Length <= 62) {
                byte[] needle = Encoding.ASCII.GetBytes("\"defaultValue\": \"\"                                                                ");
                string replStr = "\"defaultValue\": \"" + safeSk + "\"" + new string(' ', 64 - safeSk.Length);
                byte[] replBytes = Encoding.ASCII.GetBytes(replStr);
                if (needle.Length == replBytes.Length) {
                    for (int i = 0; i <= spkBytes.Length - needle.Length; i++) {
                        bool match = true;
                        for (int j = 0; j < needle.Length; j++) {
                            if (spkBytes[i + j] != needle[j]) { match = false; break; }
                        }
                        if (match) {
                            System.Buffer.BlockCopy(replBytes, 0, spkBytes, i, replBytes.Length);
                            break;
                        }
                    }
                }
            }

            string dlFileName = string.IsNullOrEmpty(safeSk)
                ? (baseSpkName + ".spk")
                : (baseSpkName + "-" + Regex.Replace(safeSk, @"[^A-Za-z0-9._\-]", "_") + ".spk");

            Response.Clear();
            Response.ContentType = "application/octet-stream";
            Response.AddHeader("Content-Disposition", "attachment; filename=\"" + dlFileName + "\"");
            Response.AddHeader("Content-Length", spkBytes.Length.ToString(CultureInfo.InvariantCulture));
            Response.AddHeader("Cache-Control", "no-store, no-cache, must-revalidate");
            Response.BinaryWrite(spkBytes);
            return;
        }

        // =========================================================================
        // TÜR 1A: Native Android RMM-App (.apk) Auslieferung & Update-Metadaten (STRENG AUTHELIA-2FA GESCHÜTZT)
        // =========================================================================
        if (!string.IsNullOrEmpty(Request.QueryString["android_apk"])) {
            string apkModeEarly = (Request.QueryString["android_apk"] ?? "").Trim().ToLowerInvariant();
            string apkAutheliaUser = ResolveAutheliaUsername(Request);
            if (string.IsNullOrEmpty(apkAutheliaUser)) {
                string secModeApk = (Request.Headers["Sec-Fetch-Mode"] ?? "").Trim();
                string acceptApk = Request.Headers["Accept"] ?? "";
                bool isInteractiveBrowserApk = (apkModeEarly != "meta") &&
                    string.Equals(Request.HttpMethod, "GET", StringComparison.OrdinalIgnoreCase) &&
                    (string.Equals(secModeApk, "navigate", StringComparison.OrdinalIgnoreCase) ||
                     acceptApk.IndexOf("text/html", StringComparison.OrdinalIgnoreCase) >= 0);
                if (isInteractiveBrowserApk) {
                    Response.Clear();
                    Response.Redirect(AppConfig.AuthUrl + "/?rd=" + Uri.EscapeDataString(AppConfig.BaseUrl + "/register.aspx?android_apk=1"), false);
                    Context.ApplicationInstance.CompleteRequest();
                    return;
                }
                Response.Clear();
                Response.StatusCode = 404;
                Response.TrySkipIisCustomErrors = true;
                return;
            }

            string androidDir = Server.MapPath("~/Android");
            string apkPath = Path.Combine(androidDir, "crmm.apk");

            string apkMode = (Request.QueryString["android_apk"] ?? "").Trim().ToLowerInvariant();
            if (apkMode == "meta") {
                Response.ContentType = "application/json; charset=utf-8";
                Response.AddHeader("Cache-Control", "no-store, no-cache, must-revalidate");
                if (!File.Exists(apkPath)) {
                    Response.Write(js.Serialize(new Dictionary<string, object> {
                        { "status", "ok" },
                        { "available", false }
                    }));
                    return;
                }
                byte[] metaBytes = File.ReadAllBytes(apkPath);
                string apkShaHex;
                using (var sha = SHA256.Create()) {
                    byte[] hash = sha.ComputeHash(metaBytes);
                    var sbHex = new StringBuilder(hash.Length * 2);
                    for (int hi = 0; hi < hash.Length; hi++) sbHex.Append(hash[hi].ToString("x2"));
                    apkShaHex = sbHex.ToString();
                }
                var apkFi = new FileInfo(apkPath);
                string metaVerName = "1.0.0";
                int metaVerCode = 100;
                string metaJsonPath = apkPath + ".meta.json";
                if (File.Exists(metaJsonPath)) {
                    try {
                        var mDict = js.Deserialize<Dictionary<string, object>>(File.ReadAllText(metaJsonPath, Encoding.UTF8));
                        if (mDict != null) {
                            if (mDict.ContainsKey("versionName") && mDict["versionName"] != null) metaVerName = Convert.ToString(mDict["versionName"]).Trim();
                            if (mDict.ContainsKey("versionCode") && mDict["versionCode"] != null) metaVerCode = Convert.ToInt32(mDict["versionCode"], CultureInfo.InvariantCulture);
                        }
                    } catch {}
                }
                Response.Write(js.Serialize(new Dictionary<string, object> {
                    { "status", "ok" },
                    { "available", true },
                    { "fileName", Path.GetFileName(apkPath) },
                    { "versionName", metaVerName },
                    { "versionCode", metaVerCode },
                    { "sizeBytes", apkFi.Length },
                    { "updatedAt", apkFi.LastWriteTime.ToString("dd.MM.yyyy HH:mm", CultureInfo.InvariantCulture) },
                    { "sha256", apkShaHex }
                }));
                return;
            }

            if (!File.Exists(apkPath)) {
                Response.Clear();
                Response.StatusCode = 404;
                Response.TrySkipIisCustomErrors = true;
                return;
            }

            byte[] apkRawBytes = File.ReadAllBytes(apkPath);
            string dlApkName = Path.GetFileName(apkPath);
            try {
                using (var apkConn = new SQLiteConnection(connStr)) {
                    apkConn.Open();
                    AppendNotificationHistoryLine(apkConn, "RMM-PORTAL", "📱 Android RMM-App heruntergeladen (" + dlApkName + ")", apkAutheliaUser);
                }
            } catch {}

            Response.Clear();
            Response.ContentType = "application/vnd.android.package-archive";
            Response.AddHeader("Content-Disposition", "attachment; filename=\"" + dlApkName + "\"");
            Response.AddHeader("Content-Length", apkRawBytes.Length.ToString(CultureInfo.InvariantCulture));
            Response.AddHeader("X-Content-Type-Options", "nosniff");
            Response.AddHeader("Cache-Control", "no-store, no-cache, must-revalidate");
            Response.BinaryWrite(apkRawBytes);
            return;
        }

        // =========================================================================
        // TÜR 2: Maschinen-Endpunkt für Windows- & Linux-Clients (X-Host-Secret)
        // =========================================================================
        string hostName = (Request.QueryString["host"] ?? Request.Form["host"] ?? "").Trim().ToUpper();
        if (string.IsNullOrWhiteSpace(hostName) || hostName.Contains("$") || hostName.IndexOf("COMPUTERNAME", StringComparison.OrdinalIgnoreCase) >= 0 || !Regex.IsMatch(hostName, @"^[A-Z0-9][A-Z0-9\-_\.]{0,62}$")) {
            Response.StatusCode = 400;
            Response.Write("{\"status\":\"error\",\"message\":\"Invalid or missing host\"}");
            return;
        }
        if (IsHostBlacklisted(hostName, null)) {
            Response.StatusCode = 410;
            Response.Write("{\"status\":\"ignored\",\"message\":\"Host retired\"}");
            return;
        }

        string clientSecret = Request.Headers["X-Host-Secret"];
        if (string.IsNullOrEmpty(clientSecret)) {
            clientSecret = (Request.Form["secret"] ?? "").Trim();
        }

        if (string.IsNullOrEmpty(clientSecret)) {
            Response.StatusCode = 401;
            Response.Write("{\"status\":\"error\",\"message\":\"Host secret missing\"}");
            return;
        }

        // State of the help request of this device, asked by the agent for the desktop button (crmm-desktop-help)
        if (Request.QueryString["support_status"] == "1") {
            using (var supConn = new SQLiteConnection(connStr)) {
                supConn.Open();
                string supSecret = null, supHistory = null;
                using (var supCmd = new SQLiteCommand("SELECT Secret, ActionHistory FROM Clients WHERE UPPER(Host) = @h AND IFNULL(Approved, 1) != 0 LIMIT 1", supConn)) {
                    supCmd.Parameters.AddWithValue("@h", hostName);
                    using (var supR = supCmd.ExecuteReader()) {
                        if (supR.Read()) { supSecret = supR["Secret"] as string; supHistory = supR["ActionHistory"] as string; }
                    }
                }
                if (string.IsNullOrEmpty(supSecret) || !VerifySecret(clientSecret, supSecret)) {
                    Response.StatusCode = 401;
                    Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized\"}");
                    return;
                }
                bool supActive = false, supConnected = false;
                List<string> supLines = null;
                try { supLines = js.Deserialize<List<string>>(supHistory ?? "[]"); } catch {}
                // Newest entry first: whichever comes first, request or "done", decides
                foreach (string line in supLines ?? new List<string>()) {
                    if (line.Contains("[HILFE-ERLEDIGT]")) break;
                    if (line.Contains("[HILFE-ANFRAGE]")) { supActive = true; break; }
                    if (line.Contains("RustDesk Web-Fernwartung gestartet")) supConnected = true;
                }
                Response.Write(js.Serialize(new Dictionary<string, object> { { "status", "ok" }, { "active", supActive }, { "connected", supActive && supConnected } }));
                return;
            }
        }

        // Dedizierter SBOM / CVE-Scan-Upload vom Windows- & Linux-Agent (streng X-Host-Secret geschützt)
        if (Request.QueryString["cve_report"] == "1") {
            string sbomRaw = Request.Form["sbom"] ?? "";
            if (string.IsNullOrWhiteSpace(sbomRaw)) {
                try {
                    Request.InputStream.Position = 0;
                    using (var srSbom = new StreamReader(Request.InputStream, Encoding.UTF8)) {
                        sbomRaw = srSbom.ReadToEnd();
                    }
                } catch {}
            }
            if (string.IsNullOrWhiteSpace(sbomRaw) || sbomRaw.Length > 4194304) {
                Response.StatusCode = 400;
                Response.Write("{\"status\":\"error\",\"message\":\"Missing or oversized SBOM payload\"}");
                return;
            }

            string cveClientIp = ResolveTrustedClientIp(Request);
            try {
                using (var cveConn = new SQLiteConnection(connStr)) {
                    cveConn.Open();
                    EnsureSecurityMigration(cveConn);
                    EnsureLocationsSchemaAndSeed(cveConn);
                    EnsureClientsApprovalSchema(cveConn);

                    string dbSec = null;
                    using (var secCmd = new SQLiteCommand("SELECT Secret FROM Clients WHERE UPPER(Host) = @h LIMIT 1", cveConn)) {
                        secCmd.Parameters.AddWithValue("@h", hostName);
                        dbSec = secCmd.ExecuteScalar() as string;
                    }
                    if (string.IsNullOrEmpty(dbSec) || !VerifySecret(clientSecret, dbSec)) {
                        Response.StatusCode = 401;
                        Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Invalid secret for this host\"}");
                        return;
                    }
                    if (IsHostBlacklisted(hostName, cveConn)) {
                        Response.StatusCode = 403;
                        Response.Write("{\"status\":\"error\",\"message\":\"Forbidden\"}");
                        return;
                    }
                    if (!IsClientApprovedInDb(cveConn, hostName)) {
                        Response.StatusCode = 403;
                        Response.Write("{\"status\":\"pending_approval\",\"message\":\"Host awaits admin approval\"}");
                        return;
                    }
                }

                // cveConn ist hier bereits geschlossen -> KEINE offene SQLite-Verbindung während des HTTP-Calls an InfraCVE!
                Dictionary<string, object> cveSumOut;
                string cveErrOut;
                if (!ForwardSbomToCveServerAndPersist(connStr, hostName, cveClientIp, sbomRaw, js, out cveSumOut, out cveErrOut)) {
                    Response.StatusCode = 502;
                    Response.Write(js.Serialize(new Dictionary<string, object> {
                        { "status", "error" },
                        { "host", hostName },
                        { "message", cveErrOut }
                    }));
                    return;
                }

                Response.Write(js.Serialize(new Dictionary<string, object> {
                    { "status", "ok" },
                    { "host", hostName },
                    { "summary", cveSumOut }
                }));
                return;
            } catch (Exception exCveRep) {
                Response.StatusCode = 500;
                Response.Write("{\"status\":\"error\",\"message\":\"Interner Serverfehler bei der Verarbeitung.\"}");
                return;
            }
        }

        string rustdeskId = SanitizeRustDeskId(Request["rustdeskId"]);
        string rustdeskPwd = (Request["rustdeskPwd"] ?? "").Trim('\'', '"', ' ');
        if (rustdeskId == "-") rustdeskId = "";
        if (rustdeskPwd == "-") rustdeskPwd = "";

        string actionText = (Request.QueryString["action"] ?? Request.QueryString["msg"] ?? Request.Form["action"] ?? Request.Form["msg"] ?? "").Trim();
        if (string.IsNullOrEmpty(actionText)) {
            actionText = "Quellverwaltung aktiv / Heartbeat";
        }

        string packagesRaw = (Request.Form["packages"] ?? Request.Form["installedPackages"] ?? Request.QueryString["packages"] ?? "").Trim();
        List<PackageEntry> incomingPackages = null;
        if (!string.IsNullOrEmpty(packagesRaw)) {
            try {
                incomingPackages = js.Deserialize<List<PackageEntry>>(packagesRaw);
            } catch {}
        }

        string sysinfoRaw = (Request.Form["sysinfo"] ?? Request.QueryString["sysinfo"] ?? "").Trim();
        if (sysinfoRaw.Length > 524288) {
            sysinfoRaw = "";
        }
        Dictionary<string, object> incomingSysInfo = null;
        if (!string.IsNullOrEmpty(sysinfoRaw)) {
            try {
                incomingSysInfo = js.Deserialize<Dictionary<string, object>>(sysinfoRaw);
            } catch {
                sysinfoRaw = "";
                incomingSysInfo = null;
            }
        }

        string pendingUpdatesRaw = (Request.Form["pendingUpdates"] ?? Request.QueryString["pendingUpdates"] ?? "").Trim();
        if (pendingUpdatesRaw.Length > 524288) {
            pendingUpdatesRaw = "";
        }

        string clientIp = ResolveTrustedClientIp(Request);

        double lat;
        double lon;
        string locName;
        ResolveClientLocation(hostName, clientIp, out locName, out lat, out lon);

        // WICHTIG: Eventuellen Authelia-Cookie-Check VOR dem Öffnen der SQLite-Transaktion ausführen,
        // damit niemals ein Netzwerk-Call während einer offenen Write-Transaktion die DB sperrt.
        string preResolvedAutheliaUser = (Request.Cookies["authelia_session"] != null) ? ResolveAutheliaUsername(Request) : "";

        try {
            bool isApprovedClient = true;
            string activeKioskSpecForClient = "";
            string updateHoldForClient = "";
            using (var conn = new SQLiteConnection(connStr)) {
                conn.Open();
                EnsureSecurityMigration(conn);
                EnsureLocationsSchemaAndSeed(conn);
                EnsureClientsApprovalSchema(conn);

                bool fullRdChanged = false;
                string fullEffectiveRdId = "";
                string effectiveSysJsonForPolicy = sysinfoRaw;

                using (var tran = conn.BeginTransaction()) {
                    string existingSecret = null;
                    int existingApproved = 1;
                    int actCount = 1;
                    List<string> history = new List<string>();
                    string existingSysJson = null;
                    string existingRdId = "";
                    string existingRdPwdEnc = "";
                    string existingIp = "";
                    string existingLoc = "";

                    using (var checkCmd = new SQLiteCommand("SELECT Secret, Actions, ActionHistory, SysInfo, RustDeskId, RustDeskPwd, Ip, Location, Approved FROM Clients WHERE UPPER(Host) = @host LIMIT 1", conn, tran)) {
                        checkCmd.Parameters.AddWithValue("@host", hostName);
                        using (var reader = checkCmd.ExecuteReader()) {
                            if (reader.Read()) {
                                existingSecret = reader["Secret"] as string;
                                if (string.IsNullOrEmpty(existingSecret)) existingSecret = null; // not bound (any more)
                                actCount = Convert.ToInt32(reader["Actions"]) + 1;
                                string histJson = reader["ActionHistory"] as string;
                                if (!string.IsNullOrEmpty(histJson)) {
                                    try { history = js.Deserialize<List<string>>(histJson); } catch {}
                                }
                                existingSysJson = reader["SysInfo"] as string;
                                existingRdId = (reader["RustDeskId"] as string ?? "").Trim();
                                existingRdPwdEnc = (reader["RustDeskPwd"] as string ?? "").Trim();
                                existingIp = (reader["Ip"] as string ?? "").Trim();
                                existingLoc = (reader["Location"] as string ?? "").Trim();
                                try {
                                    object apprObj = reader["Approved"];
                                    if (apprObj != null && apprObj != DBNull.Value) existingApproved = Convert.ToInt32(apprObj);
                                } catch {}
                            }
                        }
                    }

                    string existingRdPwdPlain = !string.IsNullOrEmpty(existingRdPwdEnc) ? DecryptField(existingRdPwdEnc) : "";

                    // STRIKTE SECRET-PRÜFUNG (gegen Salted SHA-256 Hash in rmm.db) VOR JEDEM UPDATE!
                    bool matchesExisting = !string.IsNullOrEmpty(existingSecret) && VerifySecret(clientSecret, existingSecret);

                    if (!string.IsNullOrEmpty(existingSecret) && !matchesExisting) {
                        Response.StatusCode = 401;
                        Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Invalid secret for this host\"}");
                        return;
                    }

                    int effectiveApproved = (existingSecret == null) ? 0 : (existingApproved != 0 ? 1 : 0);
                    if (existingSecret == null) {
                        string incomingBtReg = (Request.QueryString["bt"] ?? Request.Headers["X-Bootstrap-Token"] ?? Request.Form["bt"] ?? "").Trim().ToLowerInvariant();
                        bool hasValidBtReg = !string.IsNullOrEmpty(incomingBtReg) && ConstantTimeEquals(incomingBtReg, ComputeAgentBootstrapToken());
                        string ipOnlySk, ipOnlyLoc;
                        double ipOnlyLat, ipOnlyLon;
                        ResolveClientLocationWithKeyConn(conn, "", clientIp, "", out ipOnlySk, out ipOnlyLoc, out ipOnlyLat, out ipOnlyLon);
                        bool isKnownSiteWanIp = !string.IsNullOrEmpty(ipOnlySk) &&
                            !string.Equals(ipOnlySk, "UNBEKANNT", StringComparison.OrdinalIgnoreCase) &&
                            !string.Equals(ipOnlySk, "__BLACKLIST__", StringComparison.OrdinalIgnoreCase);

                        if (!hasValidBtReg && !isKnownSiteWanIp) {
                            int sameIpQuarantine = 0;
                            try {
                                using (var ipCntCmd = new SQLiteCommand("SELECT COUNT(*) FROM Clients WHERE Approved = 0 AND Ip = @ip", conn, tran)) {
                                    ipCntCmd.Parameters.AddWithValue("@ip", clientIp);
                                    sameIpQuarantine = Convert.ToInt32(ipCntCmd.ExecuteScalar());
                                }
                            } catch {}
                            if (sameIpQuarantine >= 4) {
                                Response.StatusCode = 429;
                                Response.Write("{\"status\":\"error\",\"message\":\"Too many unapproved quarantine registrations from this IP\"}");
                                return;
                            }
                        }

                        int pendingQuarantineCount = 0;
                        try {
                            using (var qCntCmd = new SQLiteCommand("SELECT COUNT(*) FROM Clients WHERE Approved = 0", conn, tran)) {
                                pendingQuarantineCount = Convert.ToInt32(qCntCmd.ExecuteScalar());
                            }
                        } catch {}
                        if (pendingQuarantineCount >= 60) {
                            bool freedSlot = false;
                            if (hasValidBtReg || isKnownSiteWanIp) {
                                // Bekannter Kundenstandort oder gültiger Bootstrap-Token verdrängt ältesten unbestätigten Fremd-Eintrag
                                try {
                                    using (var evictCmd = new SQLiteCommand("DELETE FROM Clients WHERE rowid = (SELECT rowid FROM Clients WHERE Approved = 0 ORDER BY rowid ASC LIMIT 1)", conn, tran)) {
                                        freedSlot = evictCmd.ExecuteNonQuery() > 0;
                                    }
                                } catch {}
                            }
                            if (!freedSlot) {
                                Response.StatusCode = 429;
                                Response.Write("{\"status\":\"error\",\"message\":\"Onboarding quarantine queue full - admin approval required\"}");
                                return;
                            }
                        }
                    }
                    isApprovedClient = (effectiveApproved != 0);

                    // Standort-Fixierung aus Rollout-Skript (install.sh --site-key / Standort-Generator) NUR für freigegebene Hosts übernehmen:
                    string rolloutSiteKey = (Request["siteKey"] ?? "").Trim();
                    if (isApprovedClient && !string.IsNullOrEmpty(rolloutSiteKey) &&
                        Regex.IsMatch(rolloutSiteKey, @"^[A-Za-z0-9._:\-\*]{1,80}$") &&
                        (existingSecret == null || actionText.IndexOf("verbunden", StringComparison.OrdinalIgnoreCase) >= 0)) {
                        try {
                            string matchedCanonSk = "";
                            using (var chkSkCmd = new SQLiteCommand("SELECT SiteKey FROM Locations WHERE LOWER(SiteKey) = LOWER(@sk) LIMIT 1", conn, tran)) {
                                chkSkCmd.Parameters.AddWithValue("@sk", rolloutSiteKey);
                                matchedCanonSk = (chkSkCmd.ExecuteScalar() as string ?? "").Trim();
                            }
                            if (!string.IsNullOrEmpty(matchedCanonSk)) {
                                string pinNow = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss");
                                using (var pinCmd = new SQLiteCommand("INSERT OR REPLACE INTO HostLocationOverrides (Host, SiteKey, UpdatedAt, UpdatedBy) VALUES (@h, @sk, @now, 'rollout-pin')", conn, tran)) {
                                    pinCmd.Parameters.AddWithValue("@h", hostName);
                                    pinCmd.Parameters.AddWithValue("@sk", matchedCanonSk);
                                    pinCmd.Parameters.AddWithValue("@now", pinNow);
                                    pinCmd.ExecuteNonQuery();
                                }
                                InvalidateLocationCache();
                                string resolvedSkAfterPin;
                                ResolveClientLocationWithKeyConn(conn, hostName, clientIp, "", out resolvedSkAfterPin, out locName, out lat, out lon);
                            }
                        } catch {}
                    }

                    // Dediziertes RustDesk-Update (Service.cs ?rustdesk=1) - jetzt erst NACH erfolgreicher Secret-Prüfung!
                    if (existingSecret != null && Request.QueryString["rustdesk"] == "1" && (!string.IsNullOrEmpty(rustdeskId) || !string.IsNullOrEmpty(rustdeskPwd))) {
                        bool fastRdChanged = !string.IsNullOrWhiteSpace(rustdeskPwd) && !string.Equals(rustdeskPwd.Trim(), (existingRdPwdPlain ?? "").Trim(), StringComparison.Ordinal);
                        string encRdPwdUpdate = !string.IsNullOrEmpty(rustdeskPwd) ? EncryptField(rustdeskPwd) : "";
                        using (var rdCmd = new SQLiteCommand("UPDATE Clients SET RustDeskId = CASE WHEN @rid <> '' THEN @rid ELSE RustDeskId END, RustDeskPwd = CASE WHEN @rpw <> '' THEN @rpw ELSE RustDeskPwd END WHERE UPPER(Host) = @host", conn, tran)) {
                            rdCmd.Parameters.AddWithValue("@rid", rustdeskId);
                            rdCmd.Parameters.AddWithValue("@rpw", encRdPwdUpdate);
                            rdCmd.Parameters.AddWithValue("@host", hostName);
                            int rows = rdCmd.ExecuteNonQuery();
                            if (rows > 0) {
                                tran.Commit();
                                string autoSentTo = "";
                                string autoErr = "";
                                if (fastRdChanged && isApprovedClient && IsAutoRustDeskEmailEnabled(conn)) {
                                    try {
                                        SendRustDeskPasswordNotification(
                                            conn,
                                            hostName,
                                            !string.IsNullOrEmpty(clientIp) ? clientIp : existingIp,
                                            !string.IsNullOrEmpty(existingLoc) ? existingLoc : locName,
                                            !string.IsNullOrEmpty(rustdeskId) ? rustdeskId : existingRdId,
                                            rustdeskPwd,
                                            "",
                                            false,
                                            "",
                                            out autoSentTo,
                                            out autoErr
                                        );
                                    } catch {}
                                }
                                Response.Write(js.Serialize(new Dictionary<string, object> {
                                    { "status", "rustdesk_updated" },
                                    { "host", hostName },
                                    { "rustdeskId", !string.IsNullOrEmpty(rustdeskId) ? rustdeskId : existingRdId },
                                    { "notified", !string.IsNullOrEmpty(autoSentTo) }
                                }));
                                return;
                            }
                        }
                    }

                    // Auto-Rescue für crmm-agent <= v3.0.10: Falls ReportToDashboard 100ms nach einem 45-Min.-Reboot-Prompt-Timeout
                    // "Installation der Windows-Updates ist fehlgeschlagen" sendet, obwohl IsWindowsRebootPending() == "Ja" meldet:
                    if (actionText.IndexOf("Installation der Windows-Updates ist fehlgeschlagen", StringComparison.OrdinalIgnoreCase) >= 0 &&
                        Regex.IsMatch(pendingUpdatesRaw ?? "", @"""rebootRequired""\s*:\s*""Ja""", RegexOptions.IgnoreCase)) {
                        try {
                            string rescueJobId = null;
                            string rescueJobStatus = null;
                            string rescueJobLog = null;
                            string rescueCreatedAt = null;
                            using (var rjCmd = new SQLiteCommand("SELECT Id, Status, OutputLog, CreatedAt FROM Jobs WHERE UPPER(Host) = @host AND LOWER(Action) = 'kbinstall' AND (LOWER(PackageId) = 'winupdate_install' OR LOWER(PackageId) LIKE 'kb%') ORDER BY rowid DESC LIMIT 1", conn, tran)) {
                                rjCmd.Parameters.AddWithValue("@host", hostName);
                                using (var rjr = rjCmd.ExecuteReader()) {
                                    if (rjr.Read()) {
                                        rescueJobId = rjr["Id"] as string;
                                        rescueJobStatus = rjr["Status"] as string ?? "";
                                        rescueJobLog = rjr["OutputLog"] as string ?? "";
                                        rescueCreatedAt = rjr["CreatedAt"] as string ?? "";
                                    }
                                }
                            }
                            bool wasAlreadyRescued = rescueJobLog != null && rescueJobLog.IndexOf("[RMM-RESCUE]", StringComparison.OrdinalIgnoreCase) >= 0;
                            bool isClixmlTimeoutWithReboot = string.Equals(rescueJobStatus, "failed", StringComparison.OrdinalIgnoreCase) &&
                                rescueJobLog != null && rescueJobLog.IndexOf("Prozess-Timeout", StringComparison.OrdinalIgnoreCase) >= 0;
                            if (wasAlreadyRescued || isClixmlTimeoutWithReboot) {
                                actionText = "\uD83D\uDEE1\uFE0F Windows-Updates wurden erfolgreich installiert";
                                pendingUpdatesRaw = "{\"rebootRequired\":\"Ja\",\"pendingUpdates\":[]}";
                                for (int hi = history.Count - 1; hi >= 0; hi--) {
                                    if ((history[hi] ?? "").IndexOf("Installation der Windows-Updates ist fehlgeschlagen", StringComparison.OrdinalIgnoreCase) >= 0 &&
                                        IsActionEntryWithinSeconds(history[hi], 180)) {
                                        history.RemoveAt(hi);
                                    }
                                }
                                if (isClixmlTimeoutWithReboot && !string.IsNullOrEmpty(rescueJobId)) {
                                    string updatedLog = rescueJobLog + "\n[RMM-RESCUE] Updates erfolgreich installiert (RebootPending vom Client bestätigt).";
                                    using (var fixJobCmd = new SQLiteCommand("UPDATE Jobs SET Status = 'completed', OutputLog = @log WHERE Id = @id AND UPPER(Host) = @host", conn, tran)) {
                                        fixJobCmd.Parameters.AddWithValue("@log", updatedLog);
                                        fixJobCmd.Parameters.AddWithValue("@id", rescueJobId);
                                        fixJobCmd.Parameters.AddWithValue("@host", hostName);
                                        fixJobCmd.ExecuteNonQuery();
                                    }
                                    try {
                                        string dayKey = DateTime.Now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                                        if (!string.IsNullOrEmpty(rescueCreatedAt) && rescueCreatedAt.Length >= 10 && rescueCreatedAt[2] == '.' && rescueCreatedAt[5] == '.') {
                                            dayKey = rescueCreatedAt.Substring(6, 4) + "-" + rescueCreatedAt.Substring(3, 2) + "-" + rescueCreatedAt.Substring(0, 2);
                                        }
                                        string histPath = Path.Combine(Server.MapPath("~/History"), dayKey + ".json");
                                        if (File.Exists(histPath)) {
                                            var hArr = js.Deserialize<List<Dictionary<string, object>>>(File.ReadAllText(histPath, Encoding.UTF8));
                                            if (hArr != null) {
                                                bool changedFile = false;
                                                foreach (var hItem in hArr) {
                                                    if (hItem != null && hItem.ContainsKey("id") && string.Equals(Convert.ToString(hItem["id"]), rescueJobId, StringComparison.OrdinalIgnoreCase)) {
                                                        hItem["status"] = "completed";
                                                        hItem["outputLog"] = updatedLog;
                                                        changedFile = true;
                                                    }
                                                }
                                                if (changedFile) {
                                                    File.WriteAllText(histPath, js.Serialize(hArr), Encoding.UTF8);
                                                }
                                            }
                                        }
                                    } catch {}
                                }
                            }
                        } catch {}
                    }

                    bool isHeartbeat = actionText.Equals("Quellverwaltung aktiv / Heartbeat", StringComparison.OrdinalIgnoreCase);
                    if (!isHeartbeat) {
                        bool isDuplicateRecent = false;
                        string cleanCheck = actionText.Trim();
                        string newCanon = CanonicalizeActionEquivalenceKey(cleanCheck);
                        var mNewJobStart = Regex.Match(cleanCheck, @"(?:Remote-Job\s+|Job\s+#)([a-zA-Z0-9_-]+)", RegexOptions.IgnoreCase);
                        string newStartJobId = (mNewJobStart.Success && cleanCheck.IndexOf("gestartet", StringComparison.OrdinalIgnoreCase) >= 0) ? mNewJobStart.Groups[1].Value : "";
                        for (int i = 0; i < Math.Min(3, history.Count); i++) {
                            string existingEntry = history[i] ?? "";
                            string stripped = Regex.Replace(existingEntry, @"^\[[^\]]+\]\s*", "");
                            stripped = Regex.Replace(stripped, @"\s*\[by:[^\]]+\]\s*$", "").Trim();
                            if (string.Equals(stripped, cleanCheck, StringComparison.OrdinalIgnoreCase) && IsActionEntryWithinSeconds(existingEntry, 120)) {
                                isDuplicateRecent = true;
                                break;
                            }
                            if (!string.IsNullOrEmpty(newCanon) && newCanon.StartsWith("done:", StringComparison.Ordinal) && IsActionEntryWithinSeconds(existingEntry, 120)) {
                                string oldCanon = CanonicalizeActionEquivalenceKey(stripped);
                                if (string.Equals(oldCanon, newCanon, StringComparison.OrdinalIgnoreCase)) {
                                    isDuplicateRecent = true;
                                    break;
                                }
                            }
                            if (!string.IsNullOrEmpty(newStartJobId) && stripped.IndexOf("gestartet", StringComparison.OrdinalIgnoreCase) >= 0) {
                                var mOldJobStart = Regex.Match(stripped, @"(?:Remote-Job\s+|Job\s+#)([a-zA-Z0-9_-]+)", RegexOptions.IgnoreCase);
                                if (mOldJobStart.Success && string.Equals(mOldJobStart.Groups[1].Value, newStartJobId, StringComparison.OrdinalIgnoreCase)) {
                                    isDuplicateRecent = true;
                                    break;
                                }
                            }
                        }
                        if (!isDuplicateRecent) {
                            string actor = ResolveActionTriggeredBy(conn, Request, hostName, actionText, preResolvedAutheliaUser);
                            string actorSuffix = !string.IsNullOrEmpty(actor) ? (" [by:" + actor + "]") : "";
                            string logLine = string.Format("[{0}] {1}{2}", DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss"), actionText, actorSuffix);
                            history.Insert(0, logLine);
                            if (history.Count > 25) history = history.GetRange(0, 25);
                        } else if (actCount > 1) {
                            actCount--;
                        }
                    }

                    string timeStampNow = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss");
                    string historyJson = js.Serialize(history);

                    if (string.IsNullOrEmpty(rustdeskId) && incomingSysInfo != null && incomingSysInfo.ContainsKey("rustdeskId") && incomingSysInfo["rustdeskId"] != null) {
                        string sysRdId = SanitizeRustDeskId(incomingSysInfo["rustdeskId"].ToString());
                        if (!string.IsNullOrEmpty(sysRdId) && sysRdId != "-") {
                            rustdeskId = sysRdId;
                        }
                    }

                    string extractedSysPwd;
                    string sanitizedIncomingSysRaw = StripRustDeskPwdFromSysInfo(sysinfoRaw, out extractedSysPwd);
                    if (string.IsNullOrEmpty(rustdeskPwd) && !string.IsNullOrEmpty(extractedSysPwd) && extractedSysPwd != "-") {
                        rustdeskPwd = extractedSysPwd;
                    }

                    string finalSysJson = sanitizedIncomingSysRaw;
                    if (incomingSysInfo == null && existingSysJson != null) {
                        string dummyPwd;
                        finalSysJson = StripRustDeskPwdFromSysInfo(existingSysJson, out dummyPwd);
                    }
                    effectiveSysJsonForPolicy = finalSysJson;

                    // Secret immer als Salted SHA-256 Hash speichern (stabil halten, falls Hash bereits übereinstimmt)
                    string secretToStore = (matchesExisting && existingSecret != null && existingSecret.StartsWith("HASH:v1:", StringComparison.Ordinal))
                        ? existingSecret
                        : HashSecret(clientSecret);

                    // RustDeskPwd immer mit AES-256 verschlüsselt speichern
                    string encryptedRdPwd = !string.IsNullOrEmpty(rustdeskPwd) ? EncryptField(rustdeskPwd) : "";
                    fullRdChanged = !string.IsNullOrWhiteSpace(rustdeskPwd) && !string.Equals(rustdeskPwd.Trim(), (existingRdPwdPlain ?? "").Trim(), StringComparison.Ordinal) && (existingSecret != null || IsClientIpInKnownLocation(conn, clientIp));
                    fullEffectiveRdId = !string.IsNullOrEmpty(rustdeskId) ? rustdeskId : existingRdId;

                    string updatesRaw = (Request.Form["updates"] ?? Request.QueryString["updates"] ?? "").Trim();
                    List<PackageEntry> incomingUpdates = null;
                    if (!string.IsNullOrEmpty(updatesRaw)) {
                        try { incomingUpdates = js.Deserialize<List<PackageEntry>>(updatesRaw); } catch {}
                    }

                    // Pendente Windows-Updates serverseitig gegen tatsächlich installierte Hotfixes (Win32_QuickFixEngineering),
                    // WUA-Historie (lastUpdate) und erfolgreiche Installations-Events bereinigen:
                    string sanitizedPendingRaw = SanitizePendingUpdatesJson(pendingUpdatesRaw, incomingUpdates, incomingSysInfo, history, js);

                    using (var upsertCmd = new SQLiteCommand(@"
    INSERT INTO Clients (Host, Secret, Ip, Timestamp, Lat, Lon, Location, Actions, ActionHistory, SysInfo, PendingUpdates, RustDeskId, RustDeskPwd, CreatedAt, Approved)
    VALUES (@host, @secret, @ip, @ts, @lat, @lon, @loc, @actions, @hist, @sys, @pend, @rdId, @rdPwd, @ts, @approved)
    ON CONFLICT(Host) DO UPDATE SET
        Secret = @secret, Ip = @ip, Timestamp = @ts, Lat = @lat, Lon = @lon, 
        Location = @loc, Actions = @actions, ActionHistory = @hist, 
        SysInfo = COALESCE(@sys, SysInfo), PendingUpdates = COALESCE(@pend, PendingUpdates),
        RustDeskId = CASE WHEN @rdId IS NOT NULL AND @rdId <> '' THEN @rdId ELSE RustDeskId END,
        RustDeskPwd = CASE WHEN @rdPwd IS NOT NULL AND @rdPwd <> '' THEN @rdPwd ELSE RustDeskPwd END,
        Approved = CASE WHEN IFNULL(Clients.Secret, '') = '' THEN 0 ELSE Approved END
", conn, tran)) {
                        upsertCmd.Parameters.AddWithValue("@host", hostName);
                        upsertCmd.Parameters.AddWithValue("@secret", secretToStore);
                        upsertCmd.Parameters.AddWithValue("@ip", clientIp);
                        upsertCmd.Parameters.AddWithValue("@ts", timeStampNow);
                        upsertCmd.Parameters.AddWithValue("@lat", lat);
                        upsertCmd.Parameters.AddWithValue("@lon", lon);
                        upsertCmd.Parameters.AddWithValue("@loc", locName);
                        upsertCmd.Parameters.AddWithValue("@actions", actCount);
                        upsertCmd.Parameters.AddWithValue("@hist", historyJson);
                        upsertCmd.Parameters.AddWithValue("@sys", !string.IsNullOrEmpty(finalSysJson) ? (object)finalSysJson : DBNull.Value);
                        upsertCmd.Parameters.AddWithValue("@pend", !string.IsNullOrEmpty(sanitizedPendingRaw) ? (object)sanitizedPendingRaw : DBNull.Value);
                        upsertCmd.Parameters.AddWithValue("@rdId", !string.IsNullOrEmpty(rustdeskId) ? (object)rustdeskId : DBNull.Value);
                        upsertCmd.Parameters.AddWithValue("@rdPwd", !string.IsNullOrEmpty(encryptedRdPwd) ? (object)encryptedRdPwd : DBNull.Value);
                        upsertCmd.Parameters.AddWithValue("@approved", effectiveApproved);
                        upsertCmd.ExecuteNonQuery();
                    }

                    if (isApprovedClient && incomingPackages != null) {
                        using (var delPkgCmd = new SQLiteCommand("DELETE FROM ClientPackages WHERE Host = @host", conn, tran)) {
                            delPkgCmd.Parameters.AddWithValue("@host", hostName);
                            delPkgCmd.ExecuteNonQuery();
                        }

                        foreach (var pkg in incomingPackages) {
                            // Shown to administrators, so nothing but real package names
                            if (pkg == null || !IsPlausiblePackageId(pkg.id)) continue;
                            using (var insPkgCmd = new SQLiteCommand("INSERT OR REPLACE INTO ClientPackages (Host, PackageId, Version) VALUES (@host, @pkgId, @ver)", conn, tran)) {
                                insPkgCmd.Parameters.AddWithValue("@host", hostName);
                                insPkgCmd.Parameters.AddWithValue("@pkgId", pkg.id.Trim().ToLower());
                                insPkgCmd.Parameters.AddWithValue("@ver", pkg.version ?? "installiert");
                                insPkgCmd.ExecuteNonQuery();
                            }
                        }
                    }

                    if (isApprovedClient && incomingUpdates != null) {
                        var prevRichUpdates = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                        try {
                            using (var prevCmd = new SQLiteCommand("SELECT KbId, Version FROM ClientUpdates WHERE Host = @host", conn, tran)) {
                                prevCmd.Parameters.AddWithValue("@host", hostName);
                                using (var prevR = prevCmd.ExecuteReader()) {
                                    while (prevR.Read()) {
                                        string pk = (prevR["KbId"] as string ?? "").Trim().ToLowerInvariant();
                                        string pv = (prevR["Version"] as string ?? "").Trim();
                                        if (!string.IsNullOrEmpty(pk) && pv.Contains("|")) {
                                            prevRichUpdates[pk] = pv;
                                        }
                                    }
                                }
                            }
                        } catch {}

                        using (var delUpdCmd = new SQLiteCommand("DELETE FROM ClientUpdates WHERE Host = @host", conn, tran)) {
                            delUpdCmd.Parameters.AddWithValue("@host", hostName);
                            delUpdCmd.ExecuteNonQuery();
                        }

                        var writtenKbs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        foreach (var upd in incomingUpdates) {
                            if (string.IsNullOrEmpty(upd.id)) continue;
                            string normKb = upd.id.Trim().ToLowerInvariant();
                            string rawVer = (upd.version ?? "installiert").Trim();
                            if (!rawVer.Contains("|")) {
                                string prevRich;
                                if (prevRichUpdates.TryGetValue(normKb, out prevRich) && !string.IsNullOrEmpty(prevRich)) {
                                    rawVer = prevRich;
                                } else {
                                    DateTime dtNorm;
                                    if (DateTime.TryParseExact(rawVer, new string[] { "M/d/yyyy", "MM/dd/yyyy", "yyyy-MM-dd", "M/d/yyyy h:mm:ss tt" }, CultureInfo.InvariantCulture, DateTimeStyles.None, out dtNorm)) {
                                        rawVer = dtNorm.ToString("dd.MM.yyyy", CultureInfo.InvariantCulture);
                                    }
                                }
                            }
                            writtenKbs.Add(normKb);
                            using (var insUpdCmd = new SQLiteCommand("INSERT OR REPLACE INTO ClientUpdates (Host, KbId, Version) VALUES (@host, @kbId, @ver)", conn, tran)) {
                                insUpdCmd.Parameters.AddWithValue("@host", hostName);
                                insUpdCmd.Parameters.AddWithValue("@kbId", normKb);
                                insUpdCmd.Parameters.AddWithValue("@ver", rawVer);
                                insUpdCmd.ExecuteNonQuery();
                            }
                        }

                        if (incomingSysInfo != null && incomingSysInfo.ContainsKey("lastUpdate") && incomingSysInfo["lastUpdate"] != null) {
                            string sysLastUp = incomingSysInfo["lastUpdate"].ToString().Replace("\r", " ").Replace("\n", " ").Trim();
                            var mSysKb = Regex.Match(sysLastUp, @"\b(KB\d{5,9})\b", RegexOptions.IgnoreCase);
                            if (mSysKb.Success) {
                                string sysKbLower = mSysKb.Groups[1].Value.ToLowerInvariant();
                                string prevSysRich;
                                if (!prevRichUpdates.TryGetValue(sysKbLower, out prevSysRich) || string.IsNullOrEmpty(prevSysRich)) {
                                    string dtGuess = timeStampNow.Length >= 10 ? timeStampNow.Substring(0, 10) : DateTime.Now.ToString("dd.MM.yyyy", CultureInfo.InvariantCulture);
                                    var mInTitleDt = Regex.Match(sysLastUp, @"(\d{2}\.\d{2}\.\d{4})");
                                    if (mInTitleDt.Success) dtGuess = mInTitleDt.Groups[1].Value;
                                    prevSysRich = dtGuess + " | " + sysLastUp;
                                }
                                prevRichUpdates[sysKbLower] = prevSysRich;
                            }
                        }

                        foreach (var kvRich in prevRichUpdates) {
                            if (writtenKbs.Contains(kvRich.Key)) continue;
                            using (var insRichCmd = new SQLiteCommand("INSERT OR REPLACE INTO ClientUpdates (Host, KbId, Version) VALUES (@host, @kbId, @ver)", conn, tran)) {
                                insRichCmd.Parameters.AddWithValue("@host", hostName);
                                insRichCmd.Parameters.AddWithValue("@kbId", kvRich.Key);
                                insRichCmd.Parameters.AddWithValue("@ver", kvRich.Value);
                                insRichCmd.ExecuteNonQuery();
                            }
                        }
                    }

                    if (isApprovedClient && incomingSysInfo != null) {
                        SyncPassiveHardwareMetadataInDb(conn, tran, hostName, incomingSysInfo);
                    }

                    tran.Commit();
                }

                if (isApprovedClient) {
                    activeKioskSpecForClient = GetActiveKioskAuthSpec(conn);
                    // Without an answer the agent keeps the last known state
                    try { updateHoldForClient = UpdateHolds.Load(conn).Find(hostName) != null ? "1" : "0"; } catch {}
                    MaybeEnqueueScheduledCveScan(conn, hostName, clientIp);
                    MaybeEnqueueLocationPackagePolicies(conn, hostName, clientIp, effectiveSysJsonForPolicy, incomingPackages);

                    if (fullRdChanged && IsAutoRustDeskEmailEnabled(conn)) {
                        try {
                            string autoSentToFull;
                            string autoErrFull;
                            SendRustDeskPasswordNotification(
                                conn,
                                hostName,
                                clientIp,
                                locName,
                                fullEffectiveRdId,
                                rustdeskPwd,
                                "",
                                false,
                                "",
                                out autoSentToFull,
                                out autoErrFull
                            );
                        } catch {}
                    }
                }
            }

            var responseObj = new Dictionary<string, object> {
                { "status", isApprovedClient ? "registered" : "pending_approval" },
                { "host", hostName },
                { "ip", clientIp },
                { "action", actionText },
                { "packagesCount", incomingPackages != null ? incomingPackages.Count : 0 }
            };
            if (isApprovedClient && !string.IsNullOrEmpty(activeKioskSpecForClient)) {
                responseObj["kioskAuth"] = activeKioskSpecForClient;
            }
            if (updateHoldForClient.Length > 0) responseObj["updateHold"] = updateHoldForClient;
            Response.Write(js.Serialize(responseObj));
        } catch (Exception) {
            Response.StatusCode = 500;
            Response.Write(js.Serialize(new Dictionary<string, object> {
                { "status", "error" },
                { "message", "Internal server error" }
            }));
        }
    }

}
