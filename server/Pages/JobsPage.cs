// Request handler for /jobs.aspx
using System;
using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Globalization;
using System.Security.Cryptography;
using System.Data.SQLite;
using System.Web;
using System.Web.Script.Serialization;
using System.Collections.Generic;
using Crmm;

namespace Crmm.Pages;

public sealed class JobsPage : PageBase {
    public override void Run() { Page_Load(this, EventArgs.Empty); }

    private static DateTime _lastTimeoutCleanup = DateTime.MinValue;
    private static bool _schemaChecked = false;
    private static bool _securityMigrationCompleted = false;
    private static readonly object _cleanupLock = new object();
    private static readonly object _historyFileLock = new object();
    private static readonly object _authCacheLock = new object();
    private static readonly object _cryptoInitLock = new object();
    private static byte[] _cachedMasterKey = null;
    private static DateTime _cachedMasterKeyMtimeUtc = DateTime.MinValue;
    private static string _cachedRmmApiToken = null;
    private static readonly Dictionary<string, CachedAutheliaUser> _authCache = new Dictionary<string, CachedAutheliaUser>(StringComparer.Ordinal);

    public class CachedAutheliaUser {
        public string Username { get; set; }
        public string DisplayName { get; set; }
        public DateTime ExpiresUtc { get; set; }
        public DateTime GraceUtc { get; set; }
    }

    public class DeploymentJob {
        public string id { get; set; }
        public string host { get; set; }
        public string packageId { get; set; }
        public string version { get; set; }
        public string action { get; set; }
        public string status { get; set; }
        public string createdAt { get; set; }
        public string startedAt { get; set; }
        public string completedAt { get; set; }
        public string outputLog { get; set; }
        public string triggeredBy { get; set; }
        public string holdReason { get; set; } // only in the list of open jobs: why a waiting job is not handed out
    }

    public class TerminalSessionState {
        public readonly object SyncRoot = new object();
        public string SessionId;
        public string Host;
        public string OwnerUser;
        public string ClientToken;
        public string AgentToken;
        public string Status;
        public int Cols;
        public int Rows;
        public DateTime CreatedUtc;
        public DateTime LastBrowserPollUtc;
        public DateTime LastUserInputUtc;
        public DateTime LastAgentPollUtc;
        public DateTime ClosedUtc;
        public string CloseReason;
        public MemoryStream BrowserToAgent = new MemoryStream();
        public MemoryStream AgentToBrowser = new MemoryStream();
    }

    private static readonly object _termSessionsLock = new object();
    private static readonly Dictionary<string, TerminalSessionState> _terminalSessions = new Dictionary<string, TerminalSessionState>(StringComparer.Ordinal);

    private static string GenerateRandomHex(int byteLen) {
        byte[] buf = new byte[byteLen];
        using (var rng = new RNGCryptoServiceProvider()) {
            rng.GetBytes(buf);
        }
        return BytesToHex(buf);
    }

    private static void PruneTerminalSessions() {
        DateTime now = DateTime.UtcNow;
        lock (_termSessionsLock) {
            if (_terminalSessions.Count == 0) return;
            var removeIds = new List<string>();
            foreach (var kv in _terminalSessions) {
                var s = kv.Value;
                if (s == null) {
                    removeIds.Add(kv.Key);
                    continue;
                }
                lock (s.SyncRoot) {
                    if (s.Status != "closed") {
                        if (s.Status == "waiting_agent" && (now - s.CreatedUtc).TotalSeconds > 65) {
                            s.Status = "closed";
                            s.ClosedUtc = now;
                            s.CloseReason = "Host hat nicht innerhalb von 65s geantwortet (Offline oder Agent < v1.0.2)";
                        } else if ((now - s.LastBrowserPollUtc).TotalSeconds > 28) {
                            s.Status = "closed";
                            s.ClosedUtc = now;
                            s.CloseReason = "Browser-Sitzung beendet";
                        } else if (s.Status == "connected" && (now - s.LastAgentPollUtc).TotalSeconds > 28) {
                            s.Status = "closed";
                            s.ClosedUtc = now;
                            s.CloseReason = "Verbindung zum Linux-Agent unterbrochen";
                        } else if ((now - s.LastUserInputUtc).TotalMinutes > 20) {
                            s.Status = "closed";
                            s.ClosedUtc = now;
                            s.CloseReason = "Inaktivit\u00E4ts-Timeout (20 Min.)";
                        }
                        if (s.Status == "closed") {
                            s.BrowserToAgent.SetLength(0);
                        }
                    }
                    if (s.Status == "closed" && s.ClosedUtc != DateTime.MinValue && (now - s.ClosedUtc).TotalSeconds > 120) {
                        removeIds.Add(kv.Key);
                    }
                }
            }
            for (int i = 0; i < removeIds.Count; i++) {
                TerminalSessionState removed;
                if (_terminalSessions.TryGetValue(removeIds[i], out removed) && removed != null) {
                    try { removed.BrowserToAgent.Dispose(); } catch {}
                    try { removed.AgentToBrowser.Dispose(); } catch {}
                }
                _terminalSessions.Remove(removeIds[i]);
            }
        }
    }

    private static Dictionary<string, object> FindWaitingTerminalForHost(string hostUpper) {
        if (string.IsNullOrEmpty(hostUpper)) return null;
        PruneTerminalSessions();
        lock (_termSessionsLock) {
            if (_terminalSessions.Count == 0) return null;
            foreach (var kv in _terminalSessions) {
                var s = kv.Value;
                if (s == null) continue;
                lock (s.SyncRoot) {
                    if (s.Status == "waiting_agent" && string.Equals(s.Host, hostUpper, StringComparison.OrdinalIgnoreCase)) {
                        var d = new Dictionary<string, object>();
                        d["sessionId"] = s.SessionId;
                        d["cols"] = s.Cols;
                        d["rows"] = s.Rows;
                        return d;
                    }
                }
            }
        }
        return null;
    }

    private static string GetConnectionString() {
        string dbPath = System.Web.HttpContext.Current.Server.MapPath("~/App_Data/rmm.db");
        return "Data Source=" + dbPath + ";Version=3;BusyTimeout=20000;Default Timeout=30;Pooling=False;";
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

    private static string CreateRemoteTicket(JavaScriptSerializer js, string userName, string rdId, string rdPwd, string hostName, int ttlSeconds) {
        try {
            const string tenantId = "rmm";
            string secretStr = AppConfig.RemoteTicketKey;

            byte[] encKey;
            byte[] macKey;
            using (var sha = SHA256.Create()) {
                encKey = sha.ComputeHash(Encoding.UTF8.GetBytes("RMT_BRIDGE_ENC_V2|" + tenantId + "|" + secretStr));
                macKey = sha.ComputeHash(Encoding.UTF8.GetBytes("RMT_BRIDGE_MAC_V2|" + tenantId + "|" + secretStr));
            }

            long expUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + Math.Max(30, ttlSeconds);
            string jsonPayload = js.Serialize(new Dictionary<string, object> {
                { "ten", tenantId },
                { "id", rdId ?? "" },
                { "p", rdPwd ?? "" },
                { "h", hostName ?? "" },
                { "usr", (userName ?? "").ToLowerInvariant() },
                { "exp", expUnix }
            });
            byte[] plainBytes = Encoding.UTF8.GetBytes(jsonPayload);
            byte[] nonce = new byte[16];
            using (var rng = RandomNumberGenerator.Create()) {
                rng.GetBytes(nonce);
            }

            byte[] cipherBytes = new byte[plainBytes.Length];
            int blockCount = (plainBytes.Length + 31) / 32;
            using (var hmacEnc = new HMACSHA256(encKey)) {
                byte[] counterInput = new byte[20];
                System.Buffer.BlockCopy(nonce, 0, counterInput, 0, 16);
                for (int blk = 0; blk < blockCount; blk++) {
                    counterInput[16] = (byte)((blk >> 24) & 0xFF);
                    counterInput[17] = (byte)((blk >> 16) & 0xFF);
                    counterInput[18] = (byte)((blk >> 8) & 0xFF);
                    counterInput[19] = (byte)(blk & 0xFF);
                    byte[] ks = hmacEnc.ComputeHash(counterInput);
                    int off = blk * 32;
                    int chunkLen = Math.Min(32, plainBytes.Length - off);
                    for (int j = 0; j < chunkLen; j++) {
                        cipherBytes[off + j] = (byte)(plainBytes[off + j] ^ ks[j]);
                    }
                }
            }

            byte[] prefixBytes = Encoding.ASCII.GetBytes("v2|" + tenantId + "|");
            byte[] macInput = new byte[prefixBytes.Length + 16 + cipherBytes.Length];
            System.Buffer.BlockCopy(prefixBytes, 0, macInput, 0, prefixBytes.Length);
            System.Buffer.BlockCopy(nonce, 0, macInput, prefixBytes.Length, 16);
            System.Buffer.BlockCopy(cipherBytes, 0, macInput, prefixBytes.Length + 16, cipherBytes.Length);

            byte[] tagBytes;
            using (var hmacMac = new HMACSHA256(macKey)) {
                tagBytes = hmacMac.ComputeHash(macInput);
            }

            byte[] fullRaw = new byte[16 + cipherBytes.Length + 32];
            System.Buffer.BlockCopy(nonce, 0, fullRaw, 0, 16);
            System.Buffer.BlockCopy(cipherBytes, 0, fullRaw, 16, cipherBytes.Length);
            System.Buffer.BlockCopy(tagBytes, 0, fullRaw, 16 + cipherBytes.Length, 32);

            string b64Url = Convert.ToBase64String(fullRaw).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            return "v2." + tenantId + "." + b64Url;
        } catch {
            return "";
        }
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

    private static string SanitizeUsername(string raw) {
        if (string.IsNullOrWhiteSpace(raw)) return "";
        string cleaned = Regex.Replace(raw.Trim(), @"[^a-zA-Z0-9._@-]", "");
        return cleaned.Length > 64 ? cleaned.Substring(0, 64) : cleaned;
    }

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

    private static bool IsLoopbackDirectRequest(HttpRequest req) {
        if (req == null) return false;
        string xff = (req.ServerVariables["HTTP_X_FORWARDED_FOR"] ?? "").Trim();
        if (!string.IsNullOrEmpty(xff)) return false;
        string rem = (req.ServerVariables["REMOTE_ADDR"] ?? "").Trim();
        return rem == "127.0.0.1" || rem == "::1";
    }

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

    private static void ForwardJobsAutheliaSetCookie(HttpWebResponse vResp) {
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

    public static string ResolveLoginName(HttpRequest req) { return ResolveAutheliaUser(req).Username ?? ""; }

    private static CachedAutheliaUser ResolveAutheliaUser(HttpRequest req) {
        var result = new CachedAutheliaUser { Username = "", DisplayName = "", ExpiresUtc = DateTime.UtcNow, GraceUtc = DateTime.UtcNow };
        if (req == null) return result;
        var ctx = HttpContext.Current;
        if (ctx != null && ctx.Items != null && ctx.Items["__rmm_jobs_auth_user"] is CachedAutheliaUser) {
            return (CachedAutheliaUser)ctx.Items["__rmm_jobs_auth_user"];
        }

        // 1. Primär: Authelia Session-Cookie serverseitig gegen Authelia verifizieren (60s Fresh-Cache + 15m Netzwerk-Grace + Set-Cookie-Durchreichung)
        HttpCookie sessionCookie = req.Cookies["authelia_session"];
        if (sessionCookie != null && !string.IsNullOrWhiteSpace(sessionCookie.Value)) {
            string cookieVal = sessionCookie.Value.Trim();
            CachedAutheliaUser graceFallback = null;
            lock (_authCacheLock) {
                CachedAutheliaUser cached;
                if (_authCache.TryGetValue(cookieVal, out cached)) {
                    if (cached.ExpiresUtc > DateTime.UtcNow) {
                        if (ctx != null && ctx.Items != null) ctx.Items["__rmm_jobs_auth_user"] = cached;
                        return cached;
                    }
                    if (cached.GraceUtc > DateTime.UtcNow) {
                        graceFallback = cached;
                    } else {
                        _authCache.Remove(cookieVal);
                    }
                }
            }

            string[] verifyEndpoints = AppConfig.AuthVerifyEndpoints;

            try {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                if (ServicePointManager.DefaultConnectionLimit < 100) ServicePointManager.DefaultConnectionLimit = 100;
            } catch {}

            bool explicitReject = false;
            foreach (string endpoint in verifyEndpoints) {
                try {
                    var verifyReq = (HttpWebRequest)WebRequest.Create(endpoint);
                    verifyReq.Method = "GET";
                    verifyReq.AllowAutoRedirect = false;
                    verifyReq.Timeout = 4500;
                    verifyReq.ReadWriteTimeout = 4500;
                    verifyReq.Headers.Add("Cookie", "authelia_session=" + cookieVal);
                    verifyReq.Headers.Add("X-Original-Method", "GET");
                    verifyReq.Headers.Add("X-Original-URL", AppConfig.BaseUrl + "/result.html");

                    using (var verifyResp = (HttpWebResponse)verifyReq.GetResponse()) {
                        ForwardJobsAutheliaSetCookie(verifyResp);
                        if ((int)verifyResp.StatusCode >= 200 && (int)verifyResp.StatusCode < 300) {
                            string rUser = SanitizeUsername(verifyResp.Headers["Remote-User"]);
                            string rName = (verifyResp.Headers["Remote-Name"] ?? rUser).Trim();
                            if (!string.IsNullOrEmpty(rUser)) {
                                DateTime nowUtc = DateTime.UtcNow;
                                result = new CachedAutheliaUser {
                                    Username = rUser,
                                    DisplayName = string.IsNullOrEmpty(rName) ? rUser : rName,
                                    ExpiresUtc = nowUtc.AddSeconds(60),
                                    GraceUtc = nowUtc.AddMinutes(15)
                                };
                                lock (_authCacheLock) {
                                    if (_authCache.Count > 250) _authCache.Clear();
                                    _authCache[cookieVal] = result;
                                }
                                if (ctx != null && ctx.Items != null) ctx.Items["__rmm_jobs_auth_user"] = result;
                                return result;
                            }
                        }
                    }
                } catch (WebException wex) {
                    if (wex.Response is HttpWebResponse) {
                        var errResp = (HttpWebResponse)wex.Response;
                        if ((int)errResp.StatusCode == 401 || (int)errResp.StatusCode == 403) {
                            explicitReject = true;
                            lock (_authCacheLock) { _authCache.Remove(cookieVal); }
                            break;
                        }
                    }
                } catch {}
            }

            if (!explicitReject && graceFallback != null && graceFallback.GraceUtc > DateTime.UtcNow) {
                graceFallback.ExpiresUtc = DateTime.UtcNow.AddSeconds(15);
                lock (_authCacheLock) {
                    _authCache[cookieVal] = graceFallback;
                }
                if (ctx != null && ctx.Items != null) ctx.Items["__rmm_jobs_auth_user"] = graceFallback;
                return graceFallback;
            }
        }

        // 2. Fallback: IIS Windows/Basic Auth
        string iisUser = SanitizeUsername(req.ServerVariables["AUTH_USER"] ?? req.ServerVariables["LOGON_USER"]);
        if (!string.IsNullOrEmpty(iisUser)) {
            result.Username = iisUser;
            result.DisplayName = iisUser;
            return result;
        }

        // 3. Separater RMM-Automations-Token (App_Data\rmm_api.token via X-Rmm-Token Header)
        string rmmHdrToken = (req.Headers["X-Rmm-Token"] ?? req.Form["rmmToken"] ?? "").Trim();
        if (!string.IsNullOrEmpty(rmmHdrToken) && ConstantTimeEquals(rmmHdrToken, GetOrCreateRmmApiToken())) {
            result.Username = "api.automation";
            result.DisplayName = "RMM API Automation";
            return result;
        }

        // 4. Direkter lokaler Server-Aufruf (127.0.0.1 / ::1 ohne X-Forwarded-For)
        if (IsLoopbackDirectRequest(req)) {
            result.Username = "localhost.admin";
            result.DisplayName = "Localhost Admin";
            return result;
        }

        return result;
    }

    private static void EnsureJobsSchema(SQLiteConnection conn) {
        if (_schemaChecked) return;
        lock (_cleanupLock) {
            if (_schemaChecked) return;
            bool coreOk = false;
            try {
                using (var walCmd = new SQLiteCommand("PRAGMA journal_mode=DELETE; CREATE TABLE IF NOT EXISTS Jobs (Id TEXT PRIMARY KEY, Host TEXT, PackageId TEXT, Version TEXT, Action TEXT, Status TEXT, CreatedAt TEXT, StartedAt TEXT DEFAULT '', CompletedAt TEXT, OutputLog TEXT, TriggeredBy TEXT DEFAULT '', TimedOutByServer INTEGER DEFAULT 0); CREATE INDEX IF NOT EXISTS idx_jobs_host_status ON Jobs(Host, Status); CREATE TABLE IF NOT EXISTS DockerStackPolicies (Host TEXT NOT NULL, StackId TEXT NOT NULL, StackName TEXT DEFAULT '', IsCritical INTEGER NOT NULL DEFAULT 0, IsLocked INTEGER NOT NULL DEFAULT 0, UpdatedAt TEXT DEFAULT '', UpdatedBy TEXT DEFAULT '', PRIMARY KEY (Host, StackId));", conn)) {
                    walCmd.ExecuteNonQuery();
                    coreOk = true;
                }
            } catch {}
            try {
                using (var cmd = new SQLiteCommand("ALTER TABLE Jobs ADD COLUMN TriggeredBy TEXT DEFAULT ''", conn)) {
                    cmd.ExecuteNonQuery();
                }
            } catch {}
            try {
                using (var cmd = new SQLiteCommand("ALTER TABLE Jobs ADD COLUMN StartedAt TEXT DEFAULT ''", conn)) {
                    cmd.ExecuteNonQuery();
                }
            } catch {}
            try {
                using (var cmd = new SQLiteCommand("ALTER TABLE Jobs ADD COLUMN TimedOutByServer INTEGER DEFAULT 0", conn)) {
                    cmd.ExecuteNonQuery();
                }
            } catch {}
            if (coreOk) _schemaChecked = true;
        }
    }

    private static bool ReadJsonBool(Dictionary<string, object> dict, string key) {
        if (dict == null || string.IsNullOrEmpty(key)) return false;
        object val;
        if (!dict.TryGetValue(key, out val) || val == null) return false;
        if (val is bool) return (bool)val;
        string s = Convert.ToString(val, CultureInfo.InvariantCulture).Trim();
        return string.Equals(s, "true", StringComparison.OrdinalIgnoreCase) || s == "1";
    }

    private static bool TryCheckDockerPolicyLockedInDb(SQLiteConnection conn, SQLiteTransaction tran, string targetHost, string policyKey, out bool isLocked, out string lockedName, out string dbError) {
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

    private static bool TryLoadClientSysInfoDict(SQLiteConnection conn, SQLiteTransaction tran, JavaScriptSerializer js, string targetHost, out Dictionary<string, object> sysDict, out string dbError) {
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

    private static Dictionary<string, object> FindPveLxcAppEntry(Dictionary<string, object> sysDict, string vmidStr) {
        if (sysDict == null || string.IsNullOrEmpty(vmidStr)) return null;
        object arrObj;
        if (sysDict.TryGetValue("pveLxcApps", out arrObj) && arrObj is System.Collections.IEnumerable && !(arrObj is string)) {
            foreach (object elem in (System.Collections.IEnumerable)arrObj) {
                var d = elem as Dictionary<string, object>;
                if (d != null && GetJsonStr(d, "vmid") == vmidStr) return d;
            }
        }
        return null;
    }

    private static Dictionary<string, object> FindPveVmAppEntry(Dictionary<string, object> sysDict, string vmidStr) {
        if (sysDict == null || string.IsNullOrEmpty(vmidStr)) return null;
        object arrObj;
        if (sysDict.TryGetValue("pveVmApps", out arrObj) && arrObj is System.Collections.IEnumerable && !(arrObj is string)) {
            foreach (object elem in (System.Collections.IEnumerable)arrObj) {
                var d = elem as Dictionary<string, object>;
                if (d != null && GetJsonStr(d, "vmid") == vmidStr) return d;
            }
        }
        return null;
    }

    private static List<string> CollectActivePveBackupStorageNames(Dictionary<string, object> sysDict) {
        var names = new List<string>();
        if (sysDict == null) return names;
        object sumObj;
        if (sysDict.TryGetValue("pveLxcAppsSummary", out sumObj) && sumObj is Dictionary<string, object>) {
            object bkObj;
            var sumDict = (Dictionary<string, object>)sumObj;
            if (sumDict.TryGetValue("backupStorages", out bkObj) && bkObj is System.Collections.IEnumerable && !(bkObj is string)) {
                foreach (object elem in (System.Collections.IEnumerable)bkObj) {
                    var sd = elem as Dictionary<string, object>;
                    string nm = GetJsonStr(sd, "name");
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
                    string nm = GetJsonStr(sd, "name");
                    string tp = GetJsonStr(sd, "type").ToLowerInvariant();
                    string ct = GetJsonStr(sd, "content").ToLowerInvariant();
                    string st = GetJsonStr(sd, "status").ToLowerInvariant();
                    if (!string.IsNullOrEmpty(nm) && (st == "" || st == "available" || st == "active") && (tp == "pbs" || ct.Contains("backup"))) {
                        if (!names.Contains(nm)) names.Add(nm);
                    }
                }
            }
        }
        return names;
    }

    private static bool ValidateAndAuthorizeDockerJob(SQLiteConnection conn, SQLiteTransaction tran, JavaScriptSerializer js, string targetHost, ref string pkgId, ref string act, string verParam, out int httpStatus, out string errMsg, out string exactDupJobId) {
        httpStatus = 200;
        errMsg = "";
        exactDupJobId = null;
        if (string.IsNullOrEmpty(pkgId)) return true;
        string rawTrimmed = pkgId.Trim();
        if (!rawTrimmed.StartsWith("docker_", StringComparison.OrdinalIgnoreCase)) return true;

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
            if (!TryLoadClientSysInfoDict(conn, tran, js, targetHost, out sysDict, out sysErr)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Host-Inventarpruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            if (sysDict == null || !string.Equals(GetJsonStr(sysDict, "linuxKind"), "pve", StringComparison.OrdinalIgnoreCase)) {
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
            if (!TryCheckDockerPolicyLockedInDb(conn, tran, targetHost, "vmapp_" + vmidStr, out isPolLocked, out lockedLbl, out polErr)) {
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
            if (!TryLoadClientSysInfoDict(conn, tran, js, targetHost, out sysDict, out sysErr)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Host-Inventarpruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            var vmEntry = FindPveVmAppEntry(sysDict, vmidStr);
            if (vmEntry == null) {
                httpStatus = 400;
                errMsg = "Linux-VM " + vmidStr + " wurde im Proxmox-QGA-Inventar nicht gefunden. Bitte 'Jetzt pruefen' ausfuehren oder qemu-guest-agent pruefen.";
                return false;
            }
            if (ReadJsonBool(vmEntry, "hasOwnAgent")) {
                httpStatus = 400;
                errMsg = "Keine Doppelverwaltung: In VM " + vmidStr + " laeuft ein eigener RMM-Agent – bitte APT-Updates direkt ueber den Host-Eintrag der VM starten.";
                return false;
            }
            var bkNames = CollectActivePveBackupStorageNames(sysDict);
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
            if (!TryCheckDockerPolicyLockedInDb(conn, tran, targetHost, "vm_" + vmidStr + "_" + stackIdHex, out isVmLocked1, out lockedLbl1, out polErr1) ||
                !TryCheckDockerPolicyLockedInDb(conn, tran, targetHost, stackIdHex, out isVmLocked2, out lockedLbl2, out polErr2)) {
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
            if (!TryLoadClientSysInfoDict(conn, tran, js, targetHost, out sysDict, out sysErr)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Host-Inventarpruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            var vmEntry = FindPveVmAppEntry(sysDict, vmidStr);
            if (vmEntry == null) {
                httpStatus = 400;
                errMsg = "Linux-VM " + vmidStr + " wurde im Proxmox-QGA-Inventar nicht gefunden. Bitte zuerst 'Jetzt pruefen' ausfuehren.";
                return false;
            }
            if (ReadJsonBool(vmEntry, "hasOwnAgent")) {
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
                    if (GetJsonStr(sDict, "stackId").ToLowerInvariant() == stackIdHex) {
                        foundVmStack = true;
                        vmStackUpdatable = ReadJsonBool(sDict, "updatable");
                        vmRoReason = GetJsonStr(sDict, "readOnlyReason");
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
            if (!TryLoadClientSysInfoDict(conn, tran, js, targetHost, out sysDict, out sysErr)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Host-Inventarpruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            if (sysDict == null || !string.Equals(GetJsonStr(sysDict, "linuxKind"), "pve", StringComparison.OrdinalIgnoreCase)) {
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
            if (!TryCheckDockerPolicyLockedInDb(conn, tran, targetHost, "ctapp_" + vmidStr, out isPolLocked, out lockedLbl, out polErr)
                || !TryLoadClientSysInfoDict(conn, tran, js, targetHost, out sysDict, out sysErr)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Sicherheitspruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            if (isPolLocked) {
                httpStatus = 403;
                errMsg = "LXC " + vmidStr + " ist fuer RMM-Updates gesperrt.";
                return false;
            }
            var ctEntry = FindPveLxcAppEntry(sysDict, vmidStr);
            if (normAct != "upgrade" || ctEntry == null || !ReadJsonBool(ctEntry, "repairable") || !Regex.IsMatch(verParam ?? "", @"\A[a-z0-9][a-z0-9-]{0,62}\z")) {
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
            if (!TryCheckDockerPolicyLockedInDb(conn, tran, targetHost, "ctapp_" + vmidStr, out isPolLocked, out lockedLbl, out polErr)) {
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
            if (!TryLoadClientSysInfoDict(conn, tran, js, targetHost, out sysDict, out sysErr)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Host-Inventarpruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            var ctEntry = FindPveLxcAppEntry(sysDict, vmidStr);
            if (ctEntry == null) {
                httpStatus = 400;
                errMsg = "LXC " + vmidStr + " wurde im gespeicherten Proxmox-Container-Inventar nicht gefunden (bitte pruefen, ob CT laeuft, ungesperrt ist und Tag 'community-script' traegt).";
                return false;
            }
            if (!ReadJsonBool(ctEntry, "isCommunityScript") || !ReadJsonBool(ctEntry, "slugValid") || string.IsNullOrEmpty(GetJsonStr(ctEntry, "slug"))) {
                httpStatus = 400;
                errMsg = "LXC " + vmidStr + " besitzt kein gueltiges Community-Script (/usr/bin/update oder App-Slug fehlt/ungueltig).";
                return false;
            }
            bool originValid = ctEntry.ContainsKey("updateOriginValid")
                ? ReadJsonBool(ctEntry, "updateOriginValid")
                : !ReadJsonBool(ctEntry, "legacyGiteaUrl");
            if (!originValid || ReadJsonBool(ctEntry, "legacyGiteaUrl")) {
                string originErr = GetJsonStr(ctEntry, "updateOriginError");
                httpStatus = 400;
                errMsg = "Community-Update fuer LXC " + vmidStr + " abgelehnt: /usr/bin/update verweist auf eine veraltete oder fremde Quelle"
                    + (!string.IsNullOrEmpty(originErr) ? (" (" + originErr + ")") : "")
                    + " – bitte Quelle im Container manuell korrigieren.";
                return false;
            }
            var bkNames = CollectActivePveBackupStorageNames(sysDict);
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
            if (!TryCheckDockerPolicyLockedInDb(conn, tran, targetHost, "ct_" + vmidStr + "_" + stackIdHex, out isCtLocked1, out lockedLbl1, out polErr1) ||
                !TryCheckDockerPolicyLockedInDb(conn, tran, targetHost, stackIdHex, out isCtLocked2, out lockedLbl2, out polErr2)) {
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
            if (!TryLoadClientSysInfoDict(conn, tran, js, targetHost, out sysDict, out sysErr)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Host-Inventarpruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            var ctEntry = FindPveLxcAppEntry(sysDict, vmidStr);
            if (ctEntry == null) {
                httpStatus = 400;
                errMsg = "LXC " + vmidStr + " wurde im gespeicherten Proxmox-Inventar nicht gefunden. Bitte zuerst 'Jetzt pruefen' ausfuehren.";
                return false;
            }
            if (ReadJsonBool(ctEntry, "hasOwnAgent")) {
                httpStatus = 400;
                errMsg = "Keine Doppelverwaltung: In LXC " + vmidStr + " laeuft ein eigener RMM-Agent – bitte Docker-Stacks direkt auf dem Host-Eintrag des Containers aktualisieren.";
                return false;
            }
            if (string.Equals(GetJsonStr(ctEntry, "updateMode"), "community_self_compose", StringComparison.OrdinalIgnoreCase)) {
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
                    if (GetJsonStr(sDict, "stackId").ToLowerInvariant() == stackIdHex) {
                        foundCtStack = true;
                        ctStackUpdatable = ReadJsonBool(sDict, "updatable");
                        ctRoReason = GetJsonStr(sDict, "readOnlyReason");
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

            // 1. Sperr-Policy in DockerStackPolicies prüfen (Fail-Closed bei DB-Fehler!)
            bool isLocked;
            string lockedName;
            string polErr;
            if (!TryCheckDockerPolicyLockedInDb(conn, tran, targetHost, stackIdHex, out isLocked, out lockedName, out polErr)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Sicherheits-/Sperrpruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            if (isLocked) {
                httpStatus = 403;
                errMsg = "Docker-Stack" + (!string.IsNullOrEmpty(lockedName) ? (" '" + lockedName + "'") : "") + " ist gesperrt (Updates gesperrt).";
                return false;
            }

            // 2. Stack-Existenz & updatable-Flag gegen aktuelle Host-Telemetrie (Clients.SysInfo -> dockerStacks) prüfen
            bool foundStack = false;
            bool stackUpdatable = false;
            string roReason = "";
            Dictionary<string, object> sysDict;
            string sysErr;
            if (!TryLoadClientSysInfoDict(conn, tran, js, targetHost, out sysDict, out sysErr)) {
                httpStatus = 503;
                errMsg = "Datenbankfehler bei Host-Inventarpruefung – Auftrag abgelehnt (Fail-Closed).";
                return false;
            }
            object stacksObj;
            if (sysDict != null && sysDict.TryGetValue("dockerStacks", out stacksObj) && stacksObj is System.Collections.IEnumerable && !(stacksObj is string)) {
                foreach (object sElem in (System.Collections.IEnumerable)stacksObj) {
                    var sDict = sElem as Dictionary<string, object>;
                    if (sDict == null) continue;
                    string candId = GetJsonStr(sDict, "stackId").ToLowerInvariant();
                    if (candId == stackIdHex) {
                        foundStack = true;
                        stackUpdatable = ReadJsonBool(sDict, "updatable");
                        roReason = GetJsonStr(sDict, "readOnlyReason");
                        break;
                    }
                }
            }

            if (!foundStack) {
                httpStatus = 400;
                errMsg = "Docker-Stack (" + stackIdHex + ") wurde in der Host-Telemetrie nicht gefunden. Bitte zuerst 'Jetzt pruefen' ausfuehren.";
                return false;
            }
            if (!stackUpdatable) {
                httpStatus = 400;
                errMsg = "Dieser Docker-Stack ist schreibgeschuetzt und nicht per Compose aktualisierbar" + (!string.IsNullOrEmpty(roReason) ? (": " + roReason) : ".");
                return false;
            }
        }

        // 3. Serielle FIFO-Pipeline (bis zu 15 verschiedene docker_*-Aufträge pro Host, Duplikat- & gleicher-CT-Schutz; Fail-Closed bei DB-Fehler)!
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

    private static Dictionary<string, object> ReadJsonBody(HttpRequest req, JavaScriptSerializer js) {
        if (req == null || js == null) return null;
        try {
            req.InputStream.Position = 0;
            using (var sr = new StreamReader(req.InputStream, Encoding.UTF8)) {
                string raw = sr.ReadToEnd();
                if (!string.IsNullOrWhiteSpace(raw)) {
                    string trimmed = raw.TrimStart();
                    if (trimmed.StartsWith("{")) {
                        return js.Deserialize<Dictionary<string, object>>(raw);
                    }
                }
            }
        } catch {}
        return null;
    }

    private static string GetJsonStr(Dictionary<string, object> dict, params string[] keys) {
        if (dict == null || keys == null) return "";
        for (int i = 0; i < keys.Length; i++) {
            object val;
            if (dict.TryGetValue(keys[i], out val) && val != null) {
                return Convert.ToString(val, CultureInfo.InvariantCulture).Trim();
            }
        }
        return "";
    }

    private static void EnsureSecurityMigration(SQLiteConnection conn) {
        if (_securityMigrationCompleted) return;
        lock (_cryptoInitLock) {
            if (_securityMigrationCompleted) return;
            try {
                try { using (var c1 = new SQLiteCommand("ALTER TABLE Clients ADD COLUMN RustDeskId TEXT", conn)) { c1.ExecuteNonQuery(); } } catch {}
                try { using (var c2 = new SQLiteCommand("ALTER TABLE Clients ADD COLUMN RustDeskPwd TEXT", conn)) { c2.ExecuteNonQuery(); } } catch {}
                try { using (var c3 = new SQLiteCommand("ALTER TABLE Clients ADD COLUMN PendingUpdates TEXT", conn)) { c3.ExecuteNonQuery(); } } catch {}
                try { using (var c4 = new SQLiteCommand("ALTER TABLE Clients ADD COLUMN CreatedAt TEXT", conn)) { c4.ExecuteNonQuery(); } } catch {}
                var rowsToUpdate = new List<Tuple<string, string, string>>();
                using (var cmd = new SQLiteCommand("SELECT Host, Secret, RustDeskPwd FROM Clients WHERE (Secret IS NOT NULL AND Secret <> '' AND Secret NOT LIKE 'HASH:v1:%') OR (RustDeskPwd IS NOT NULL AND RustDeskPwd <> '' AND RustDeskPwd NOT LIKE 'ENC:v1:%')", conn)) {
                    using (var r = cmd.ExecuteReader()) {
                        while (r.Read()) {
                            string h = r["Host"] as string ?? "";
                            string sec = r["Secret"] as string ?? "";
                            string pwd = (r["RustDeskPwd"] as string ?? "").Trim('\'', '"', ' ');
                            if (!string.IsNullOrEmpty(h)) {
                                rowsToUpdate.Add(Tuple.Create(h, sec, pwd));
                            }
                        }
                    }
                }
                if (rowsToUpdate.Count > 0) {
                    using (var tran = conn.BeginTransaction()) {
                        foreach (var item in rowsToUpdate) {
                            string newSec = !string.IsNullOrEmpty(item.Item2) ? HashSecret(item.Item2) : item.Item2;
                            string newPwd = (!string.IsNullOrEmpty(item.Item3) && item.Item3 != "-") ? EncryptField(item.Item3) : "";
                            using (var upd = new SQLiteCommand("UPDATE Clients SET Secret = @sec, RustDeskPwd = @pwd WHERE Host = @host", conn, tran)) {
                                upd.Parameters.AddWithValue("@sec", newSec);
                                upd.Parameters.AddWithValue("@pwd", !string.IsNullOrEmpty(newPwd) ? (object)newPwd : DBNull.Value);
                                upd.Parameters.AddWithValue("@host", item.Item1);
                                upd.ExecuteNonQuery();
                            }
                        }
                        tran.Commit();
                    }
                }
                _securityMigrationCompleted = true;
            } catch {}
        }
    }

    private static string ResolveHistoryDateKey(string dateTimeStr) {
        if (!string.IsNullOrWhiteSpace(dateTimeStr)) {
            DateTime dt;
            string[] formats = new string[] { "dd.MM.yyyy HH:mm:ss", "yyyy-MM-dd HH:mm:ss", "dd.MM.yyyy HH:mm", "yyyy-MM-ddTHH:mm:ss" };
            if (DateTime.TryParseExact(dateTimeStr.Trim(), formats, CultureInfo.InvariantCulture, DateTimeStyles.None, out dt)) {
                return dt.ToString("yyyy-MM-dd");
            }
            var m = Regex.Match(dateTimeStr.Trim(), @"^(\d{2})\.(\d{2})\.(\d{4})");
            if (m.Success) {
                return m.Groups[3].Value + "-" + m.Groups[2].Value + "-" + m.Groups[1].Value;
            }
        }
        return DateTime.Now.ToString("yyyy-MM-dd");
    }

    private static void ArchiveJobToDailyFile(HttpServerUtility server, DeploymentJob job) {
        if (job == null || string.IsNullOrWhiteSpace(job.id) || string.IsNullOrWhiteSpace(job.host)) return;
        if (job.host.Contains("$") || job.host.IndexOf("COMPUTERNAME", StringComparison.OrdinalIgnoreCase) >= 0) return;

        string dateKey = ResolveHistoryDateKey(!string.IsNullOrWhiteSpace(job.createdAt) ? job.createdAt : job.completedAt);
        var js = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };

        lock (_historyFileLock) {
            try {
                string histDir = server.MapPath("~/History");
                if (!Directory.Exists(histDir)) {
                    Directory.CreateDirectory(histDir);
                }
                string filePath = Path.Combine(histDir, dateKey + ".json");
                var list = new List<DeploymentJob>();

                if (File.Exists(filePath)) {
                    string raw = File.ReadAllText(filePath, Encoding.UTF8);
                    if (!string.IsNullOrWhiteSpace(raw)) {
                        try {
                            string trimmed = raw.TrimStart();
                            if (trimmed.StartsWith("[")) {
                                var parsedList = js.Deserialize<List<DeploymentJob>>(raw);
                                if (parsedList != null) list.AddRange(parsedList);
                            } else if (trimmed.StartsWith("{")) {
                                var single = js.Deserialize<DeploymentJob>(raw);
                                if (single != null) list.Add(single);
                            }
                        } catch {
                            return;
                        }
                    }
                }

                int existingIdx = list.FindIndex(x => x != null && string.Equals(x.id, job.id, StringComparison.OrdinalIgnoreCase));
                if (existingIdx >= 0) {
                    if (string.IsNullOrWhiteSpace(job.triggeredBy) && !string.IsNullOrWhiteSpace(list[existingIdx].triggeredBy)) {
                        job.triggeredBy = list[existingIdx].triggeredBy;
                    }
                    list[existingIdx] = job;
                } else {
                    list.Add(job);
                }

                string outJson = js.Serialize(list);
                string tmpFile = filePath + ".tmp." + Guid.NewGuid().ToString("N");
                File.WriteAllText(tmpFile, outJson, new UTF8Encoding(false));
                File.Copy(tmpFile, filePath, true);
                try { File.Delete(tmpFile); } catch {}
            } catch {}
        }
    }

    private static bool IsLinuxClient(SQLiteConnection conn, string targetHost) {
        if (conn == null || string.IsNullOrWhiteSpace(targetHost)) return false;
        try {
            using (var cmd = new SQLiteCommand("SELECT SysInfo FROM Clients WHERE UPPER(Host) = @host LIMIT 1", conn)) {
                cmd.Parameters.AddWithValue("@host", targetHost.Trim().ToUpperInvariant());
                string raw = cmd.ExecuteScalar() as string;
                if (string.IsNullOrWhiteSpace(raw)) return false;
                if (Regex.IsMatch(raw, @"""osFamily""\s*:\s*""linux""", RegexOptions.IgnoreCase)) return true;
                if (Regex.IsMatch(raw, @"""os""\s*:\s*""[^""]*(?:Ubuntu|Debian|Proxmox|^PVE\b|^DSM\b|Synology|Linux)", RegexOptions.IgnoreCase)) return true;
            }
        } catch {}
        return false;
    }

    private static bool IsSynologyClient(SQLiteConnection conn, string targetHost) {
        if (conn == null || string.IsNullOrWhiteSpace(targetHost)) return false;
        try {
            using (var cmd = new SQLiteCommand("SELECT SysInfo FROM Clients WHERE UPPER(Host) = @host LIMIT 1", conn)) {
                cmd.Parameters.AddWithValue("@host", targetHost.Trim().ToUpperInvariant());
                string raw = cmd.ExecuteScalar() as string;
                if (string.IsNullOrWhiteSpace(raw)) return false;
                if (Regex.IsMatch(raw, @"""(?:linuxKind|distro)""\s*:\s*""synology""", RegexOptions.IgnoreCase)) return true;
                if (Regex.IsMatch(raw, @"""os""\s*:\s*""DSM\s", RegexOptions.IgnoreCase)) return true;
            }
        } catch {}
        return false;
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
            if (p == "winupdate_search" || p == "winupdate_install" || p == "winupdate_reboot" || p == "winupdate_install_module" || p == "syno_pkg_upgrade_all" || p == "syno_dsm_upgrade" || p == "syno_update_safe" || p == "all") {
                return "done:" + p + ":" + (ok ? "ok" : "fail");
            }
            return "done:pkg:" + v + ":" + p + ":" + (ok ? "ok" : "fail");
        }
        if (Regex.IsMatch(s, @"Suche nach (?:Windows|Linux APT|Synology DSM- & Paket)-Updates erfolgreich abgeschlossen$", RegexOptions.IgnoreCase)) return "done:winupdate_search:ok";
        if (Regex.IsMatch(s, @"Suche nach (?:Windows|Linux APT|Synology DSM- & Paket)-Updates ist fehlgeschlagen$", RegexOptions.IgnoreCase)) return "done:winupdate_search:fail";
        if (Regex.IsMatch(s, @"(?:Windows|Linux APT|Synology DSM- & Paket)-Updates wurden erfolgreich installiert$", RegexOptions.IgnoreCase)) return "done:winupdate_install:ok";
        if (Regex.IsMatch(s, @"Installation der (?:Windows|Linux APT|Synology DSM- & Paket)-Updates ist fehlgeschlagen$", RegexOptions.IgnoreCase)) return "done:winupdate_install:fail";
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

    private static string FormatJobStartHistoryMessage(DeploymentJob job, bool isLinux = false, bool isSynology = false) {
        string jid = (job.id ?? "").Trim();
        string act = (job.action ?? "install").Trim().ToLowerInvariant();
        string pkg = (job.packageId ?? "").Trim();
        string pkgLower = pkg.ToLowerInvariant();

        if (act == "cvescan" || pkgLower == "cve_scan") {
            return "\uD83D\uDEE1\uFE0F CVE-Schwachstellen-Scan gestartet (Job #" + jid + ")";
        }
        if (pkgLower.StartsWith("docker_", StringComparison.Ordinal)) {
            if (pkgLower == "docker_refresh") return "\uD83D\uDC33 Docker-Stacks & LXC-Apps werden gepr\u00FCft (Job #" + jid + ")";
            var mDk = Regex.Match(pkgLower, @"^docker_update_([0-9a-f]{16})$");
            if (mDk.Success) return "\uD83D\uDC33 Docker-Stack-Update (" + mDk.Groups[1].Value.Substring(0, 8) + ") gestartet (Job #" + jid + ")";
            var mCtR = Regex.Match(pkgLower, @"^docker_ct_(\d{1,9})_refresh$");
            if (mCtR.Success) return "\uD83D\uDCE6 Proxmox LXC " + mCtR.Groups[1].Value + ": Update-Pr\u00FCfung gestartet (Job #" + jid + ")";
            var mCtRp = Regex.Match(pkgLower, @"^docker_ct_(\d{1,9})_repair$");
            if (mCtRp.Success) return "\uD83D\uDD27 Proxmox LXC " + mCtRp.Groups[1].Value + ": Reparatur der Update-Datei gestartet (Job #" + jid + ")";
            var mCtA = Regex.Match(pkgLower, @"^docker_ct_(\d{1,9})_appupdate$");
            if (mCtA.Success) return "\uD83D\uDCE6 Proxmox LXC " + mCtA.Groups[1].Value + ": Community-App-Update (Pflicht-Backup + update) gestartet (Job #" + jid + ")";
            var mCtS = Regex.Match(pkgLower, @"^docker_ct_(\d{1,9})_update_([0-9a-f]{16})$");
            if (mCtS.Success) return "\uD83D\uDC33 Proxmox LXC " + mCtS.Groups[1].Value + ": Docker-Stack-Update (" + mCtS.Groups[2].Value.Substring(0, 8) + ") gestartet (Job #" + jid + ")";
            var mVmR = Regex.Match(pkgLower, @"^docker_vm_(\d{1,9})_refresh$");
            if (mVmR.Success) return "\uD83D\uDDA5\uFE0F Proxmox Linux-VM " + mVmR.Groups[1].Value + ": Update-Pr\u00FCfung via QGA gestartet (Job #" + jid + ")";
            var mVmA = Regex.Match(pkgLower, @"^docker_vm_(\d{1,9})_aptupdate$");
            if (mVmA.Success) return "\uD83D\uDC27 Proxmox Linux-VM " + mVmA.Groups[1].Value + ": APT-Abh\u00E4ngigkeiten (Pflicht-Backup + dist-upgrade) gestartet (Job #" + jid + ")";
            var mVmS = Regex.Match(pkgLower, @"^docker_vm_(\d{1,9})_update_([0-9a-f]{16})$");
            if (mVmS.Success) return "\uD83D\uDC33 Proxmox Linux-VM " + mVmS.Groups[1].Value + ": Docker-Stack-Update (" + mVmS.Groups[2].Value.Substring(0, 8) + ") gestartet (Job #" + jid + ")";
            return "\uD83D\uDC33 Docker-Auftrag '" + pkg + "' gestartet (Job #" + jid + ")";
        }
        if (pkgLower.StartsWith("hv_", StringComparison.Ordinal)) {
            if (pkgLower == "hv_refresh") return "\uD83D\uDFE6 Hyper-V & VM-Status wird aktualisiert (Job #" + jid + ")";
            if (pkgLower == "hv_all_shutdown") return "\uD83D\uDFE6 Hyper-V: Geordnetes Herunterfahren aller VMs gestartet (Job #" + jid + ")";
            if (pkgLower == "hv_maint_reboot") return "\uD83D\uDFE6 Hyper-V Wartungs-Neustart gestartet (VMs werden sauber gestoppt, Job #" + jid + ")";
            if (pkgLower == "hv_cluster_drain") return "\uD83D\uDFE6 Hyper-V Failover-Cluster: Node-Drain (Live-Migration) gestartet (Job #" + jid + ")";
            if (pkgLower == "hv_cluster_resume") return "\uD83D\uDFE6 Hyper-V Failover-Cluster: Node wird wieder aktiviert (Job #" + jid + ")";
            var mHvG = Regex.Match(pkgLower, @"^hv_guest_(start|shutdown|reboot|save|stop|checkpoint)_([0-9a-f]{32})$");
            if (mHvG.Success) {
                string op = mHvG.Groups[1].Value;
                string shortId = mHvG.Groups[2].Value.Substring(0, 8);
                string verb = op == "start" ? "wird gestartet" : (op == "shutdown" ? "wird heruntergefahren" : (op == "reboot" ? "wird neu gestartet" : (op == "save" ? "Status wird gespeichert" : (op == "stop" ? "wird hart ausgeschaltet" : "Checkpoint wird erstellt"))));
                return "\uD83D\uDFE6 Hyper-V VM (" + shortId + "): " + verb + " (Job #" + jid + ")";
            }
            return "\uD83D\uDFE6 Hyper-V-Auftrag '" + pkg + "' gestartet (Job #" + jid + ")";
        }
        if (pkgLower.StartsWith("pve_", StringComparison.Ordinal)) {
            if (pkgLower == "pve_refresh") return "\uD83D\uDFE7 Proxmox VE & Cluster-Status wird aktualisiert (Job #" + jid + ")";
            if (pkgLower == "pve_all_shutdown") return "\uD83D\uDFE7 Proxmox: Geordnetes Herunterfahren aller G\u00E4ste gestartet (Job #" + jid + ")";
            if (pkgLower == "pve_maint_reboot" || pkgLower == "pve_maint_reboot_force") return "\uD83D\uDFE7 Proxmox Wartungs-Neustart gestartet (G\u00E4ste werden gestoppt, Job #" + jid + ")";
            var mEv = Regex.Match(pkgLower, @"^pve_evacuate_([a-z0-9][a-z0-9\-]{0,62})$");
            if (mEv.Success) return "\uD83D\uDFE7 Proxmox Node-Evakuierung nach '" + mEv.Groups[1].Value + "' gestartet (Job #" + jid + ")";
            var mMg = Regex.Match(pkgLower, @"^pve_guest_migrate_(\d{1,9})_([a-z0-9][a-z0-9\-]{0,62})$");
            if (mMg.Success) return "\uD83D\uDFE7 Proxmox Migration von Gast " + mMg.Groups[1].Value + " nach '" + mMg.Groups[2].Value + "' gestartet (Job #" + jid + ")";
            var mGs = Regex.Match(pkgLower, @"^pve_guest_(start|shutdown|reboot|stop|snapshot|backup)_(\d{1,9})$");
            if (mGs.Success) {
                string op = mGs.Groups[1].Value;
                string vid = mGs.Groups[2].Value;
                string verb = op == "start" ? "wird gestartet" : (op == "shutdown" ? "wird heruntergefahren" : (op == "reboot" ? "wird neu gestartet" : (op == "stop" ? "wird hart gestoppt" : (op == "snapshot" ? "Snapshot wird erstellt" : "Backup wird erstellt"))));
                return "\uD83D\uDFE7 Proxmox Gast " + vid + ": " + verb + " (Job #" + jid + ")";
            }
            return "\uD83D\uDFE7 Proxmox-Auftrag '" + pkg + "' gestartet (Job #" + jid + ")";
        }
        if (pkgLower == "syno_pkg_upgrade_all") {
            return "\uD83D\uDDC4\uFE0F Update aller Synology-Pakete (synopkg) gestartet (Job #" + jid + ")";
        }
        if (pkgLower == "syno_dsm_upgrade" || pkgLower == "dsm-os-update") {
            return "\uD83D\uDDC4\uFE0F Synology DSM-Betriebssystem-Upgrade gestartet (Job #" + jid + ")";
        }
        if (act == "kbinstall") {
            if (pkgLower == "winupdate_search")         return isSynology ? ("\uD83D\uDDC4\uFE0F Suche nach Synology DSM- & Paket-Updates gestartet (Job #" + jid + ")") : (isLinux ? ("\uD83D\uDC27 Suche nach Linux APT-Updates gestartet (Job #" + jid + ")") : ("\uD83D\uDD0E Suche nach Windows-Updates gestartet (Job #" + jid + ")"));
            if (pkgLower == "winupdate_install")        return isSynology ? ("\uD83D\uDDC4\uFE0F Installation von Synology DSM- & Paket-Updates gestartet (Job #" + jid + ")") : (isLinux ? ("\uD83D\uDC27 Installation von Linux APT-Updates gestartet (Job #" + jid + ")") : ("\uD83D\uDEE1\uFE0F Installation von Windows-Updates gestartet (Job #" + jid + ")"));
            if (pkgLower == "winupdate_reboot")         return "\uD83D\uDD04 System-Neustart ausgel\u00F6st (Job #" + jid + ")";
            if (pkgLower == "winupdate_install_module") return "\u2699\uFE0F Einrichtung des Windows-Update-Moduls gestartet (Job #" + jid + ")";
            return isSynology ? ("\uD83D\uDDC4\uFE0F Installation von Synology-Update '" + pkg + "' gestartet (Job #" + jid + ")") : (isLinux ? ("\uD83D\uDC27 Installation von Linux APT-Update '" + pkg + "' gestartet (Job #" + jid + ")") : ("\uD83D\uDEE1\uFE0F Installation von Windows-Update '" + pkg + "' gestartet (Job #" + jid + ")"));
        }
        if (act == "upgrade") {
            if (pkgLower == "all") return isSynology ? ("\uD83D\uDDC4\uFE0F Update aller Synology-Pakete gestartet (Job #" + jid + ")") : ("\u23F3 Update aller Pakete gestartet (Job #" + jid + ")");
            if (isSynology && (pkgLower == "crmm-agent" || pkgLower == "syno-rmm-agent")) return "\uD83D\uDDC4\uFE0F Update des Synology RMM-Agents gestartet (Job #" + jid + ")";
            if (isLinux && (pkgLower == "crmm-agent")) return "\uD83D\uDC27 Update des Linux RMM-Agents gestartet (Job #" + jid + ")";
            return "\u23F3 Update von Paket '" + pkg + "' gestartet (Job #" + jid + ")";
        }
        if (act == "uninstall") {
            return "\u23F3 Deinstallation von Paket '" + pkg + "' gestartet (Job #" + jid + ")";
        }
        return "\u23F3 Installation von Paket '" + pkg + "' gestartet (Job #" + jid + ")";
    }

    private static string FormatJobCompletionHistoryMessage(string action, string packageId, bool isSuccess, bool isLinux = false, bool isSynology = false) {
        string pkg = (packageId ?? "").Trim();
        string act = (action ?? "install").Trim().ToLowerInvariant();
        string pkgLower = pkg.ToLowerInvariant();

        if (act == "cvescan" || pkgLower == "cve_scan") {
            return isSuccess ? "\uD83D\uDEE1\uFE0F CVE-Schwachstellen-Scan erfolgreich abgeschlossen" : "\u274C CVE-Schwachstellen-Scan ist fehlgeschlagen";
        }
        if (pkgLower.StartsWith("docker_", StringComparison.Ordinal)) {
            if (pkgLower == "docker_refresh") return isSuccess ? "\uD83D\uDC33 Docker & Compose-Stacks aktualisiert" : "\u274C Docker Status-Aktualisierung fehlgeschlagen";
            var mDk = Regex.Match(pkgLower, @"^docker_update_([0-9a-f]{16})$");
            if (mDk.Success) {
                string shortSid = mDk.Groups[1].Value.Substring(0, 8);
                return isSuccess ? ("\uD83D\uDC33 Docker-Stack (" + shortSid + ") erfolgreich aktualisiert") : ("\u274C Docker-Stack-Update (" + shortSid + ") fehlgeschlagen");
            }
            var mCtR = Regex.Match(pkgLower, @"^docker_ct_(\d{1,9})_refresh$");
            if (mCtR.Success) {
                string vid = mCtR.Groups[1].Value;
                return isSuccess ? ("\uD83D\uDCE6 Proxmox LXC " + vid + ": Update-Pr\u00FCfung abgeschlossen") : ("\u274C Proxmox LXC " + vid + ": Update-Pr\u00FCfung fehlgeschlagen");
            }
            var mCtRp = Regex.Match(pkgLower, @"^docker_ct_(\d{1,9})_repair$");
            if (mCtRp.Success) return (isSuccess ? "\uD83D\uDD27" : "\u274C") + " Proxmox LXC " + mCtRp.Groups[1].Value + (isSuccess ? ": Update-Datei repariert" : ": Reparatur der Update-Datei fehlgeschlagen");
            var mCtA = Regex.Match(pkgLower, @"^docker_ct_(\d{1,9})_appupdate$");
            if (mCtA.Success) {
                string vid = mCtA.Groups[1].Value;
                return isSuccess ? ("\uD83D\uDCE6 Proxmox LXC " + vid + ": Community-App-Update erfolgreich abgeschlossen") : ("\u274C Proxmox LXC " + vid + ": Community-App-Update fehlgeschlagen");
            }
            var mCtS = Regex.Match(pkgLower, @"^docker_ct_(\d{1,9})_update_([0-9a-f]{16})$");
            if (mCtS.Success) {
                string vid = mCtS.Groups[1].Value;
                string shortSid = mCtS.Groups[2].Value.Substring(0, 8);
                return isSuccess ? ("\uD83D\uDC33 Proxmox LXC " + vid + ": Docker-Stack (" + shortSid + ") erfolgreich aktualisiert") : ("\u274C Proxmox LXC " + vid + ": Docker-Stack-Update (" + shortSid + ") fehlgeschlagen");
            }
            return isSuccess ? ("\uD83D\uDC33 Docker-Auftrag '" + pkg + "' erfolgreich abgeschlossen") : ("\u274C Docker-Auftrag '" + pkg + "' fehlgeschlagen");
        }
        if (pkgLower.StartsWith("hv_", StringComparison.Ordinal)) {
            if (pkgLower == "hv_refresh") return isSuccess ? "\uD83D\uDFE6 Hyper-V & VM-Status aktualisiert" : "\u274C Hyper-V Status-Aktualisierung fehlgeschlagen";
            if (pkgLower == "hv_all_shutdown") return isSuccess ? "\uD83D\uDFE6 Hyper-V: Alle VMs wurden geordnet heruntergefahren" : "\u274C Hyper-V: Herunterfahren aller VMs fehlgeschlagen";
            if (pkgLower == "hv_maint_reboot") return isSuccess ? "\uD83D\uDFE6 Hyper-V Wartungs-Neustart eingeleitet (alle VMs sauber gestoppt)" : "\u274C Hyper-V Wartungs-Neustart abgebrochen (Sicherheits-Stopp)";
            if (pkgLower == "hv_cluster_drain") return isSuccess ? "\uD83D\uDFE6 Hyper-V Cluster-Node erfolgreich geleert (Live-Drain)" : "\u274C Hyper-V Cluster-Node-Drain fehlgeschlagen";
            if (pkgLower == "hv_cluster_resume") return isSuccess ? "\uD83D\uDFE6 Hyper-V Cluster-Node wieder aktiv" : "\u274C Hyper-V Cluster-Node-Aktivierung fehlgeschlagen";
            var mHvG = Regex.Match(pkgLower, @"^hv_guest_(start|shutdown|reboot|save|stop|checkpoint)_([0-9a-f]{32})$");
            if (mHvG.Success) {
                string op = mHvG.Groups[1].Value;
                string shortId = mHvG.Groups[2].Value.Substring(0, 8);
                if (!isSuccess) return "\u274C Hyper-V Aktion (" + op + ") f\u00FCr VM " + shortId + " fehlgeschlagen";
                string verb = op == "start" ? "gestartet" : (op == "shutdown" ? "heruntergefahren" : (op == "reboot" ? "neu gestartet" : (op == "save" ? "gespeichert (Saved)" : (op == "stop" ? "ausgeschaltet" : "gesichert (Checkpoint)"))));
                return "\uD83D\uDFE6 Hyper-V VM (" + shortId + ") erfolgreich " + verb;
            }
            return isSuccess ? ("\uD83D\uDFE6 Hyper-V-Auftrag '" + pkg + "' erfolgreich abgeschlossen") : ("\u274C Hyper-V-Auftrag '" + pkg + "' fehlgeschlagen");
        }
        if (pkgLower.StartsWith("pve_", StringComparison.Ordinal)) {
            if (pkgLower == "pve_refresh") return isSuccess ? "\uD83D\uDFE7 Proxmox VE & Cluster-Status aktualisiert" : "\u274C Proxmox Status-Aktualisierung fehlgeschlagen";
            if (pkgLower == "pve_all_shutdown") return isSuccess ? "\uD83D\uDFE7 Proxmox: Alle G\u00E4ste geordnet heruntergefahren" : "\u274C Proxmox: Herunterfahren aller G\u00E4ste fehlgeschlagen";
            if (pkgLower == "pve_maint_reboot" || pkgLower == "pve_maint_reboot_force") return isSuccess ? "\uD83D\uDFE7 Proxmox Wartungs-Neustart eingeleitet (alle G\u00E4ste sauber gestoppt)" : "\u274C Proxmox Wartungs-Neustart abgebrochen (Sicherheits-Stopp)";
            var mEv = Regex.Match(pkgLower, @"^pve_evacuate_([a-z0-9][a-z0-9\-]{0,62})$");
            if (mEv.Success) return isSuccess ? ("\uD83D\uDFE7 Proxmox Node erfolgreich nach '" + mEv.Groups[1].Value + "' evakuiert") : ("\u274C Proxmox Evakuierung nach '" + mEv.Groups[1].Value + "' teilweise fehlgeschlagen");
            var mMg = Regex.Match(pkgLower, @"^pve_guest_migrate_(\d{1,9})_([a-z0-9][a-z0-9\-]{0,62})$");
            if (mMg.Success) return isSuccess ? ("\uD83D\uDFE7 Proxmox Gast " + mMg.Groups[1].Value + " erfolgreich nach '" + mMg.Groups[2].Value + "' migriert") : ("\u274C Proxmox Migration von Gast " + mMg.Groups[1].Value + " nach '" + mMg.Groups[2].Value + "' fehlgeschlagen");
            var mGs = Regex.Match(pkgLower, @"^pve_guest_(start|shutdown|reboot|stop|snapshot|backup)_(\d{1,9})$");
            if (mGs.Success) {
                string op = mGs.Groups[1].Value;
                string vid = mGs.Groups[2].Value;
                if (!isSuccess) return "\u274C Proxmox Aktion (" + op + ") f\u00FCr Gast " + vid + " fehlgeschlagen";
                string verb = op == "start" ? "gestartet" : (op == "shutdown" ? "heruntergefahren" : (op == "reboot" ? "neu gestartet" : (op == "stop" ? "hart gestoppt" : (op == "snapshot" ? "gesichert (Snapshot)" : "gesichert (vzdump Backup)"))));
                return "\uD83D\uDFE7 Proxmox Gast " + vid + " erfolgreich " + verb;
            }
            return isSuccess ? ("\uD83D\uDFE7 Proxmox-Auftrag '" + pkg + "' erfolgreich abgeschlossen") : ("\u274C Proxmox-Auftrag '" + pkg + "' fehlgeschlagen");
        }
        if (pkgLower == "syno_pkg_upgrade_all") {
            return isSuccess ? "\uD83D\uDDC4\uFE0F Alle Synology-Pakete wurden erfolgreich aktualisiert" : "\u274C Update der Synology-Pakete ist fehlgeschlagen";
        }
        if (pkgLower == "syno_dsm_upgrade" || pkgLower == "dsm-os-update") {
            return isSuccess ? "\uD83D\uDDC4\uFE0F Synology DSM-Upgrade heruntergeladen & gestartet" : "\u274C Synology DSM-Betriebssystem-Upgrade abgebrochen/fehlgeschlagen";
        }
        if (pkgLower == "winupdate_search") {
            if (isSynology) return isSuccess ? "\uD83D\uDDC4\uFE0F Suche nach Synology DSM- & Paket-Updates erfolgreich abgeschlossen" : "\u274C Suche nach Synology DSM- & Paket-Updates ist fehlgeschlagen";
            if (isLinux) return isSuccess ? "\uD83D\uDC27 Suche nach Linux APT-Updates erfolgreich abgeschlossen" : "\u274C Suche nach Linux APT-Updates ist fehlgeschlagen";
            return isSuccess ? "\uD83D\uDD0E Suche nach Windows-Updates erfolgreich abgeschlossen" : "\u274C Suche nach Windows-Updates ist fehlgeschlagen";
        }
        if (pkgLower == "winupdate_install" || pkgLower == "syno_update_safe") {
            if (isSynology) return isSuccess ? "\uD83D\uDDC4\uFE0F Synology DSM- & Paket-Updates wurden erfolgreich installiert" : "\u274C Installation der Synology DSM- & Paket-Updates ist fehlgeschlagen";
            if (isLinux) return isSuccess ? "\uD83D\uDC27 Linux APT-Updates wurden erfolgreich installiert" : "\u274C Installation der Linux APT-Updates ist fehlgeschlagen";
            return isSuccess ? "\uD83D\uDEE1\uFE0F Windows-Updates wurden erfolgreich installiert" : "\u274C Installation der Windows-Updates ist fehlgeschlagen";
        }
        if (pkgLower == "winupdate_reboot") {
            return isSuccess ? "\uD83D\uDD04 System-Neustart wurde erfolgreich eingeleitet" : "\u274C System-Neustart ist fehlgeschlagen";
        }
        if (pkgLower == "winupdate_install_module") {
            return isSuccess ? "\u2699\uFE0F Windows-Update-Modul wurde erfolgreich eingerichtet" : "\u274C Einrichtung des Windows-Update-Moduls ist fehlgeschlagen";
        }
        if (pkgLower == "all") {
            if (isSynology) return isSuccess ? "\uD83D\uDDC4\uFE0F Alle Synology-Pakete wurden erfolgreich aktualisiert" : "\u274C Update aller Synology-Pakete ist fehlgeschlagen";
            return isSuccess ? "\u2705 Alle Pakete wurden erfolgreich aktualisiert" : "\u274C Update aller Pakete ist fehlgeschlagen";
        }
        if (isSynology && (pkgLower == "crmm-agent" || pkgLower == "syno-rmm-agent")) {
            return isSuccess ? "\uD83D\uDDC4\uFE0F Synology RMM-Agent wurde erfolgreich aktualisiert" : "\u274C Update des Synology RMM-Agents ist fehlgeschlagen";
        }
        if (isLinux && (pkgLower == "crmm-agent")) {
            return isSuccess ? "\uD83D\uDC27 Linux RMM-Agent wurde erfolgreich aktualisiert" : "\u274C Update des Linux RMM-Agents ist fehlgeschlagen";
        }
        if (act == "upgrade") {
            return isSuccess ? "\uD83D\uDD04 Paket '" + pkg + "' wurde erfolgreich aktualisiert" : "\u274C Update von Paket '" + pkg + "' ist fehlgeschlagen";
        }
        if (act == "uninstall") {
            return isSuccess ? "\uD83D\uDDD1\uFE0F Paket '" + pkg + "' wurde erfolgreich deinstalliert" : "\u274C Deinstallation von Paket '" + pkg + "' ist fehlgeschlagen";
        }
        return isSuccess ? "\uD83D\uDCE6 Paket '" + pkg + "' wurde erfolgreich installiert" : "\u274C Installation von Paket '" + pkg + "' ist fehlgeschlagen";
    }

    private static void AppendClientActionHistory(SQLiteConnection conn, string targetHost, string actionMessage, string triggeredBy) {
        if (string.IsNullOrWhiteSpace(targetHost) || string.IsNullOrWhiteSpace(actionMessage)) return;
        try {
            var js = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
            List<string> history = null;
            int actCount = 0;

            using (var selCmd = new SQLiteCommand("SELECT Actions, ActionHistory FROM Clients WHERE UPPER(Host) = @host LIMIT 1", conn)) {
                selCmd.Parameters.AddWithValue("@host", targetHost.Trim().ToUpper());
                using (var r = selCmd.ExecuteReader()) {
                    if (r.Read()) {
                        try { actCount = Convert.ToInt32(r["Actions"]); } catch { actCount = 0; }
                        string rawHist = r["ActionHistory"] as string;
                        if (!string.IsNullOrWhiteSpace(rawHist)) {
                            try { history = js.Deserialize<List<string>>(rawHist); } catch {}
                        }
                    } else {
                        return;
                    }
                }
            }

            if (history == null) history = new List<string>();
            string cleanMsgCheck = actionMessage.Trim();
            string newCanon = CanonicalizeActionEquivalenceKey(cleanMsgCheck);
            string actorSuffix = !string.IsNullOrWhiteSpace(triggeredBy) ? (" [by:" + triggeredBy + "]") : "";
            string logLine = string.Format("[{0}] {1}{2}", DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss"), actionMessage, actorSuffix);

            int replacedRecentIdx = -1;
            for (int i = 0; i < Math.Min(3, history.Count); i++) {
                string existingEntry = history[i] ?? "";
                string stripped = Regex.Replace(existingEntry, @"^\[[^\]]+\]\s*", "");
                stripped = Regex.Replace(stripped, @"\s*\[by:[^\]]+\]\s*$", "").Trim();
                if (string.Equals(stripped, cleanMsgCheck, StringComparison.OrdinalIgnoreCase)) {
                    return;
                }
                if (!string.IsNullOrEmpty(newCanon) && newCanon.StartsWith("done:", StringComparison.Ordinal) && IsActionEntryWithinSeconds(existingEntry, 120)) {
                    string oldCanon = CanonicalizeActionEquivalenceKey(stripped);
                    if (string.Equals(oldCanon, newCanon, StringComparison.OrdinalIgnoreCase)) {
                        if (stripped.StartsWith("Paket ", StringComparison.OrdinalIgnoreCase)) {
                            replacedRecentIdx = i;
                            break;
                        }
                        return;
                    }
                }
            }
            if (replacedRecentIdx >= 0) {
                history[replacedRecentIdx] = logLine;
            } else {
                history.Insert(0, logLine);
                if (history.Count > 25) history = history.GetRange(0, 25);
                actCount++;
            }

            using (var updCmd = new SQLiteCommand("UPDATE Clients SET Actions = @act, ActionHistory = @hist WHERE UPPER(Host) = @host", conn)) {
                updCmd.Parameters.AddWithValue("@act", actCount);
                updCmd.Parameters.AddWithValue("@hist", js.Serialize(history));
                updCmd.Parameters.AddWithValue("@host", targetHost.Trim().ToUpper());
                updCmd.ExecuteNonQuery();
            }
        } catch {}
    }

    /// <summary>
    /// Software, updates and scans still make sense when the device comes back days later, so their jobs wait JOB_WAIT_DAYS.
    /// Restarts, DSM upgrades and everything on VMs, containers and Docker stacks must not run at an unexpected time: these expire after hours.
    /// </summary>
    private static bool MayWaitForDevice(string action, string packageId) {
        if (packageId == "winupdate_reboot" || packageId == "dsm-os-update") return false;
        foreach (string prefix in new[] { "docker_", "pve_", "hv_", "syno_" })
            if (packageId.StartsWith(prefix, StringComparison.Ordinal)) return false;
        return action == "install" || action == "upgrade" || action == "uninstall" || action == "kbinstall" || action == "cvescan";
    }

    private bool ValidateClientSecret(SQLiteConnection conn, string hostName, string secret) {
        if (string.IsNullOrEmpty(hostName) || string.IsNullOrEmpty(secret)) return false;
        try {
            using (var cmd = new SQLiteCommand("SELECT Secret FROM Clients WHERE UPPER(Host) = @host LIMIT 1", conn)) {
                cmd.Parameters.AddWithValue("@host", hostName.Trim().ToUpper());
                string dbSecret = cmd.ExecuteScalar() as string;
                if (string.IsNullOrEmpty(dbSecret)) return false;
                return VerifySecret(secret, dbSecret);
            }
        } catch {
            return false;
        }
    }

    private bool IsClientApproved(SQLiteConnection conn, string hostName) {
        if (string.IsNullOrWhiteSpace(hostName)) return false;
        try {
            bool hasCol = false;
            using (var ti = new SQLiteCommand("PRAGMA table_info(Clients)", conn))
            using (var tr = ti.ExecuteReader()) {
                while (tr.Read()) {
                    if (string.Equals(tr["name"] as string ?? "", "Approved", StringComparison.OrdinalIgnoreCase)) {
                        hasCol = true;
                        break;
                    }
                }
            }
            if (!hasCol) return true;
            using (var cmd = new SQLiteCommand("SELECT Approved FROM Clients WHERE UPPER(Host) = @host LIMIT 1", conn)) {
                cmd.Parameters.AddWithValue("@host", hostName.Trim().ToUpperInvariant());
                object v = cmd.ExecuteScalar();
                if (v == null || v == DBNull.Value) return true;
                return Convert.ToInt32(v) != 0;
            }
        } catch {
            return true;
        }
    }

    void Page_Load(object sender, EventArgs e) {
        Response.ContentType = "application/json; charset=utf-8";
        Response.TrySkipIisCustomErrors = true;
        Response.AddHeader("Cache-Control", "no-store, no-cache, must-revalidate");
        if (Request.ContentLength > 2 * 1024 * 1024) {
            Response.StatusCode = 413;
            Response.Write("{\"status\":\"error\",\"message\":\"Request payload too large\"}");
            return;
        }
        string connStr = GetConnectionString();
        var js = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };

        try {
            // 0a. Aktuell eingeloggten Authelia-Techniker für das Dashboard ausgeben
            if (Request.QueryString["whoami"] == "1") {
                var who = ResolveAutheliaUser(Request);
                Response.Write(js.Serialize(new {
                    authenticated = !string.IsNullOrEmpty(who.Username),
                    username = who.Username ?? "",
                    displayName = who.DisplayName ?? ""
                }));
                return;
            }

            // 0t-1. Linux Web-Terminal Live-I/O für Browser (100% RAM, 0 SQLite-Last, Authelia-2FA + Token geschützt)
            if (Request.QueryString["term_io"] == "1") {
                if (!IsAllowedStateMutationRequest(Request)) {
                    Response.StatusCode = 405;
                    Response.Write("{\"status\":\"error\",\"message\":\"POST required (same-origin)\"}");
                    return;
                }
                var who = ResolveAutheliaUser(Request);
                if (string.IsNullOrEmpty(who.Username)) {
                    Response.StatusCode = 401;
                    Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Authelia 2FA login required\"}");
                    return;
                }
                PruneTerminalSessions();
                var body = ReadJsonBody(Request, js);
                string sid = GetJsonStr(body, "sessionId");
                string tok = GetJsonStr(body, "termToken");
                string inB64 = GetJsonStr(body, "inB64");
                int reqCols = 0, reqRows = 0;
                int.TryParse(GetJsonStr(body, "cols"), out reqCols);
                int.TryParse(GetJsonStr(body, "rows"), out reqRows);

                TerminalSessionState sess = null;
                lock (_termSessionsLock) {
                    _terminalSessions.TryGetValue(sid, out sess);
                }
                if (sess == null || !ConstantTimeEquals(sess.OwnerUser, who.Username) || !ConstantTimeEquals(sess.ClientToken, tok)) {
                    Response.StatusCode = 404;
                    Response.Write("{\"status\":\"closed\",\"reason\":\"Terminal-Sitzung abgelaufen oder ung\\u00FCltig\"}");
                    return;
                }

                string outB64 = "";
                string curStatus;
                string curReason;
                lock (sess.SyncRoot) {
                    sess.LastBrowserPollUtc = DateTime.UtcNow;
                    if (reqCols >= 20 && reqCols <= 400) sess.Cols = reqCols;
                    if (reqRows >= 6 && reqRows <= 200) sess.Rows = reqRows;

                    if (!string.IsNullOrEmpty(inB64) && sess.Status != "closed") {
                        try {
                            byte[] inBytes = Convert.FromBase64String(inB64);
                            if (inBytes.Length > 0 && (sess.BrowserToAgent.Length + inBytes.Length) <= 524288) {
                                sess.BrowserToAgent.Position = sess.BrowserToAgent.Length;
                                sess.BrowserToAgent.Write(inBytes, 0, inBytes.Length);
                                sess.LastUserInputUtc = DateTime.UtcNow;
                            }
                        } catch {}
                    }

                    if (sess.AgentToBrowser.Length > 0) {
                        outB64 = Convert.ToBase64String(sess.AgentToBrowser.ToArray());
                        sess.AgentToBrowser.SetLength(0);
                    }
                    curStatus = sess.Status;
                    curReason = sess.CloseReason ?? "";
                }

                Response.Write(js.Serialize(new {
                    status = curStatus,
                    outB64 = outB64,
                    reason = curReason
                }));
                return;
            }

            // 0t-2. Linux Web-Terminal Agent-Endpunkt (Attach einmalig mit X-Host-Secret, I/O danach im RAM mit X-Term-Agent-Token)
            if (Request.QueryString["term_agent"] == "1") {
                if (!string.Equals(Request.HttpMethod, "POST", StringComparison.OrdinalIgnoreCase)) {
                    Response.StatusCode = 405;
                    Response.Write("{\"status\":\"error\",\"message\":\"POST required\"}");
                    return;
                }
                PruneTerminalSessions();
                string op = (Request.Form["op"] ?? Request.QueryString["op"] ?? "io").Trim().ToLowerInvariant();
                string sid = (Request.Form["sessionId"] ?? Request.QueryString["sessionId"] ?? "").Trim();

                if (op == "attach") {
                    string attHost = (Request.Form["host"] ?? Request.QueryString["host"] ?? "").Trim().ToUpperInvariant();
                    string secret = Request.Headers["X-Host-Secret"];
                    if (string.IsNullOrEmpty(secret)) secret = (Request.Form["secret"] ?? "").Trim();

                    using (var conn = new SQLiteConnection(connStr)) {
                        conn.Open();
                        EnsureJobsSchema(conn);
                        EnsureSecurityMigration(conn);
                        if (!ValidateClientSecret(conn, attHost, secret) || !IsClientApproved(conn, attHost)) {
                            Response.StatusCode = 401;
                            Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized\"}");
                            return;
                        }
                    }

                    TerminalSessionState sessAtt = null;
                    lock (_termSessionsLock) {
                        _terminalSessions.TryGetValue(sid, out sessAtt);
                    }
                    if (sessAtt == null || !string.Equals(sessAtt.Host, attHost, StringComparison.OrdinalIgnoreCase)) {
                        Response.StatusCode = 404;
                        Response.Write("{\"status\":\"closed\"}");
                        return;
                    }

                    lock (sessAtt.SyncRoot) {
                        if (sessAtt.Status != "waiting_agent") {
                            Response.Write("{\"status\":\"closed\"}");
                            return;
                        }
                        sessAtt.Status = "connected";
                        sessAtt.LastAgentPollUtc = DateTime.UtcNow;
                        Response.Write(js.Serialize(new {
                            status = "ok",
                            agentToken = sessAtt.AgentToken,
                            cols = sessAtt.Cols,
                            rows = sessAtt.Rows
                        }));
                    }
                    return;
                }

                string hdrTok = (Request.Headers["X-Term-Agent-Token"] ?? "").Trim();
                TerminalSessionState sessIo = null;
                lock (_termSessionsLock) {
                    _terminalSessions.TryGetValue(sid, out sessIo);
                }
                if (sessIo == null || string.IsNullOrEmpty(hdrTok) || !ConstantTimeEquals(sessIo.AgentToken, hdrTok)) {
                    Response.StatusCode = 401;
                    Response.Write("{\"status\":\"close\"}");
                    return;
                }

                string rawOutB64 = (Request.Form["outB64"] ?? "").Trim();
                lock (sessIo.SyncRoot) {
                    if (!string.IsNullOrEmpty(rawOutB64)) {
                        try {
                            byte[] outBytes = Convert.FromBase64String(rawOutB64);
                            if (outBytes.Length > 0 && (sessIo.AgentToBrowser.Length + outBytes.Length) <= 524288) {
                                sessIo.AgentToBrowser.Position = sessIo.AgentToBrowser.Length;
                                sessIo.AgentToBrowser.Write(outBytes, 0, outBytes.Length);
                            }
                        } catch {}
                    }

                    if (op == "closed") {
                        sessIo.Status = "closed";
                        sessIo.ClosedUtc = DateTime.UtcNow;
                        if (string.IsNullOrEmpty(sessIo.CloseReason)) {
                            sessIo.CloseReason = "Remote-Shell beendet (exit)";
                        }
                        sessIo.BrowserToAgent.SetLength(0);
                        Response.Write("{\"status\":\"closed\"}");
                        return;
                    }

                    if (sessIo.Status == "closed") {
                        Response.Write(js.Serialize(new { status = "close", reason = sessIo.CloseReason ?? "closed" }));
                        return;
                    }

                    sessIo.LastAgentPollUtc = DateTime.UtcNow;
                    string inB64ForAgent = "";
                    if (sessIo.BrowserToAgent.Length > 0) {
                        byte[] allPending = sessIo.BrowserToAgent.ToArray();
                        const int maxPtySlice = 2048;
                        if (allPending.Length <= maxPtySlice) {
                            inB64ForAgent = Convert.ToBase64String(allPending);
                            sessIo.BrowserToAgent.SetLength(0);
                        } else {
                            int takeLen = maxPtySlice;
                            while (takeLen > 1 && (allPending[takeLen] & 0xC0) == 0x80) {
                                takeLen--;
                            }
                            inB64ForAgent = Convert.ToBase64String(allPending, 0, takeLen);
                            int remLen = allPending.Length - takeLen;
                            sessIo.BrowserToAgent.SetLength(0);
                            sessIo.BrowserToAgent.Write(allPending, takeLen, remLen);
                        }
                    }
                    Response.Write(js.Serialize(new {
                        status = "ok",
                        inB64 = inB64ForAgent,
                        cols = sessIo.Cols,
                        rows = sessIo.Rows
                    }));
                }
                return;
            }

            // 0t-3. Linux Web-Terminal Öffnen & Schliessen durch Techniker (STRENG AUTHELIA-2FA + AUDIT-LOG)
            if (Request.QueryString["term_open"] == "1" || Request.QueryString["term_close"] == "1") {
                if (!IsAllowedStateMutationRequest(Request)) {
                    Response.StatusCode = 405;
                    Response.Write("{\"status\":\"error\",\"message\":\"POST required (same-origin)\"}");
                    return;
                }
                var who = ResolveAutheliaUser(Request);
                if (string.IsNullOrEmpty(who.Username)) {
                    Response.StatusCode = 401;
                    Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Authelia 2FA login required\"}");
                    return;
                }
                PruneTerminalSessions();
                var body = ReadJsonBody(Request, js);

                if (Request.QueryString["term_close"] == "1") {
                    string closeSid = GetJsonStr(body, "sessionId");
                    string closeTok = GetJsonStr(body, "termToken");
                    TerminalSessionState closeSess = null;
                    lock (_termSessionsLock) {
                        _terminalSessions.TryGetValue(closeSid, out closeSess);
                    }
                    if (closeSess != null && ConstantTimeEquals(closeSess.OwnerUser, who.Username) && ConstantTimeEquals(closeSess.ClientToken, closeTok)) {
                        string closedHost = "";
                        bool wasActive = false;
                        lock (closeSess.SyncRoot) {
                            closedHost = closeSess.Host;
                            wasActive = (closeSess.Status != "closed");
                            closeSess.Status = "closed";
                            closeSess.ClosedUtc = DateTime.UtcNow;
                            closeSess.CloseReason = "Vom Techniker getrennt";
                            closeSess.BrowserToAgent.SetLength(0);
                        }
                        if (wasActive && !string.IsNullOrEmpty(closedHost)) {
                            try {
                                using (var conn = new SQLiteConnection(connStr)) {
                                    conn.Open();
                                    AppendClientActionHistory(conn, closedHost, "\uD83D\uDCBB Linux Web-Terminal beendet (" + closeSid + ")", who.Username);
                                }
                            } catch {}
                        }
                    }
                    Response.Write("{\"status\":\"closed\"}");
                    return;
                }

                string targetHost = GetJsonStr(body, "host").ToUpperInvariant();
                if (string.IsNullOrEmpty(targetHost) || !Regex.IsMatch(targetHost, @"^[A-Z0-9][A-Z0-9\-_\.]{0,62}$")) {
                    Response.StatusCode = 400;
                    Response.Write("{\"status\":\"error\",\"message\":\"Invalid host\"}");
                    return;
                }
                int initCols = 110, initRows = 30;
                int.TryParse(GetJsonStr(body, "cols"), out initCols);
                int.TryParse(GetJsonStr(body, "rows"), out initRows);
                if (initCols < 20 || initCols > 400) initCols = 110;
                if (initRows < 6 || initRows > 200) initRows = 30;

                string hostAgentVer = "";
                bool hostFound = false;
                using (var conn = new SQLiteConnection(connStr)) {
                    conn.Open();
                    EnsureJobsSchema(conn);
                    using (var cmd = new SQLiteCommand("SELECT SysInfo FROM Clients WHERE UPPER(Host) = @host LIMIT 1", conn)) {
                        cmd.Parameters.AddWithValue("@host", targetHost);
                        object rawSysObj = cmd.ExecuteScalar();
                        if (rawSysObj != null) {
                            hostFound = true;
                            string rawSys = rawSysObj as string ?? "";
                            if (!string.IsNullOrWhiteSpace(rawSys)) {
                                try {
                                    var sysDict = js.Deserialize<Dictionary<string, object>>(rawSys);
                                    hostAgentVer = GetJsonStr(sysDict, "agentVersion");
                                } catch {}
                            }
                        }
                    }
                    if (!hostFound) {
                        Response.StatusCode = 404;
                        Response.Write("{\"status\":\"error\",\"message\":\"Host not found in RMM\"}");
                        return;
                    }

                    string newSid = "trm_" + GenerateRandomHex(6);
                    string cTok = GenerateRandomHex(24);
                    string aTok = GenerateRandomHex(24);
                    DateTime nowUtc = DateTime.UtcNow;

                    lock (_termSessionsLock) {
                        int activeForHost = 0;
                        foreach (var kv in _terminalSessions) {
                            if (kv.Value != null && kv.Value.Status != "closed" && string.Equals(kv.Value.Host, targetHost, StringComparison.OrdinalIgnoreCase)) {
                                if (string.Equals(kv.Value.OwnerUser, who.Username, StringComparison.OrdinalIgnoreCase) && kv.Value.Status == "waiting_agent" && (nowUtc - kv.Value.CreatedUtc).TotalSeconds > 20) {
                                    lock (kv.Value.SyncRoot) {
                                        kv.Value.Status = "closed";
                                        kv.Value.ClosedUtc = nowUtc;
                                        kv.Value.CloseReason = "Verwaiste Wartesitzung ersetzt";
                                    }
                                } else {
                                    activeForHost++;
                                }
                            }
                        }
                        if (activeForHost >= 4) {
                            Response.StatusCode = 429;
                            Response.Write("{\"status\":\"error\",\"message\":\"Maximal 4 gleichzeitige Terminal-Sitzungen pro Host aktiv\"}");
                            return;
                        }

                        _terminalSessions[newSid] = new TerminalSessionState {
                            SessionId = newSid,
                            Host = targetHost,
                            OwnerUser = who.Username,
                            ClientToken = cTok,
                            AgentToken = aTok,
                            Status = "waiting_agent",
                            Cols = initCols,
                            Rows = initRows,
                            CreatedUtc = nowUtc,
                            LastBrowserPollUtc = nowUtc,
                            LastUserInputUtc = nowUtc,
                            LastAgentPollUtc = DateTime.MinValue,
                            ClosedUtc = DateTime.MinValue,
                            CloseReason = ""
                        };
                    }

                    string nowStr = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.InvariantCulture);
                    string auditMsg = "\uD83D\uDCBB Linux Web-Terminal gestartet (" + newSid + ")";
                    AppendClientActionHistory(conn, targetHost, auditMsg, who.Username);
                    ArchiveJobToDailyFile(Server, new DeploymentJob {
                        id = newSid,
                        host = targetHost,
                        packageId = "linux_terminal",
                        version = hostAgentVer,
                        action = "terminal",
                        status = "completed",
                        createdAt = nowStr,
                        completedAt = nowStr,
                        outputLog = auditMsg,
                        triggeredBy = who.Username
                    });

                    Response.Write(js.Serialize(new {
                        status = "ok",
                        sessionId = newSid,
                        termToken = cTok,
                        host = targetHost,
                        agentVersion = hostAgentVer,
                        triggeredBy = who.Username
                    }));
                }
                return;
            }

            // 0b. 1-Klick RustDesk Web-Connect mit serverseitiger AES-256 Entschlüsselung & Audit-Log (STRENG AUTHELIA-2FA GESCHÜTZT)
            if (Request.QueryString["rdconnect"] == "1" || Request.QueryString["rdcreds"] == "1") {
                var who = ResolveAutheliaUser(Request);
                if (string.IsNullOrEmpty(who.Username)) {
                    Response.StatusCode = 401;
                    Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Authelia 2FA login required\"}");
                    return;
                }

                string targetHost = (Request.QueryString["host"] ?? Request.Form["host"] ?? "").Trim().ToUpper();
                if (string.IsNullOrEmpty(targetHost)) {
                    Response.StatusCode = 400;
                    Response.Write("{\"status\":\"error\",\"message\":\"Host missing\"}");
                    return;
                }

                string rdId = Regex.Replace((Request.QueryString["id"] ?? "").Trim(), @"\s+", " "); if (!Regex.IsMatch(rdId.Replace(" ", ""), @"^[0-9]{6,15}$")) rdId = "";
                string rdPwd = "";
                GetOrCreateMasterKey();

                using (var conn = new SQLiteConnection(connStr)) {
                    conn.Open();
                    using (var cmd = new SQLiteCommand("SELECT RustDeskId, RustDeskPwd FROM Clients WHERE UPPER(Host) = @host LIMIT 1", conn)) {
                        cmd.Parameters.AddWithValue("@host", targetHost);
                        using (var r = cmd.ExecuteReader()) {
                            if (r.Read()) {
                                string dbId = Regex.Replace((r["RustDeskId"] as string ?? "").Trim('\'', '"', ' '), @"\s+", " ");
                                string dbPwd = (r["RustDeskPwd"] as string ?? "").Trim('\'', '"', ' ');
                                if (Regex.IsMatch(dbId.Replace(" ", ""), @"^[0-9]{6,15}$")) rdId = dbId;
                                rdPwd = DecryptField(dbPwd);
                            }
                        }
                    }
                }

                if (rdPwd == "-") {
                    rdPwd = "";
                }

                string bgConnStr = connStr;
                string bgHost = targetHost;
                string bgUser = who.Username;

                if (Request.QueryString["rdcreds"] == "1") {
                    string credsMsg = "RustDesk Zugangsdaten eingesehen (ID: " + (!string.IsNullOrEmpty(rdId) ? rdId : "-") + ")";
                    System.Threading.ThreadPool.QueueUserWorkItem(delegate {
                        try {
                            using (var bgConn = new SQLiteConnection(bgConnStr)) {
                                bgConn.Open();
                                AppendClientActionHistory(bgConn, bgHost, credsMsg, bgUser);
                            }
                        } catch {}
                    });
                    Response.Write(js.Serialize(new {
                        status = "ok",
                        host = targetHost,
                        rustdeskId = rdId,
                        rustdeskPwd = rdPwd
                    }));
                    return;
                }

                if (!string.IsNullOrEmpty(rdId) && rdId != "-") {
                    string nowStr = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss");
                    string auditId = "rd_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                    string liveMsg = "RustDesk Web-Fernwartung gestartet (ID: " + rdId + ")";
                    ArchiveJobToDailyFile(Server, new DeploymentJob {
                        id = auditId,
                        host = targetHost,
                        packageId = rdId,
                        version = "",
                        action = "rustdesk",
                        status = "completed",
                        createdAt = nowStr,
                        completedAt = nowStr,
                        outputLog = liveMsg,
                        triggeredBy = who.Username
                    });
                    System.Threading.ThreadPool.QueueUserWorkItem(delegate {
                        try {
                            using (var bgConn = new SQLiteConnection(bgConnStr)) {
                                bgConn.Open();
                                AppendClientActionHistory(bgConn, bgHost, liveMsg, bgUser);
                            }
                        } catch {}
                    });
                }

                Response.AddHeader("Referrer-Policy", "no-referrer");
                Response.AddHeader("Cache-Control", "no-store, no-cache, must-revalidate");
                Response.AddHeader("Pragma", "no-cache");
                long rdTs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                string connectRdId = (rdId ?? "").Replace(" ", "");
                // Cross-Site-sicherer Top-Level-GET Redirect mit 180s AEAD Einmal-Ticket (kompatibel mit Authelia SameSite=Lax, niemals Passwort/ID in URL oder Logs!)
                string rmtTicket = string.IsNullOrEmpty(AppConfig.RustDeskWebUrl) ? "" : CreateRemoteTicket(js, who.Username, connectRdId, rdPwd, targetHost, 180);
                if (!string.IsNullOrEmpty(rmtTicket)) {
                    Response.Redirect(AppConfig.RustDeskWebUrl + "/api-connect?ticket=" + rmtTicket + (Regex.IsMatch(Request.QueryString["lang"] ?? "", "^(de|en)$") ? "&lang=" + Request.QueryString["lang"] : ""), false);
                    Context.ApplicationInstance.CompleteRequest();
                    return;
                }

                // No web client configured: hand over to the locally installed RustDesk client.
                // The password is never put into the link (browser history / process list); it is shown in the dashboard instead.
                Response.ContentType = "text/html; charset=utf-8";
                string safeHostText = HttpUtility.HtmlEncode(targetHost ?? "");
                string safeIdText = HttpUtility.HtmlEncode(connectRdId);
                Response.Write("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"referrer\" content=\"no-referrer\"><title>RustDesk</title>" +
                    "<style>body{background:#0f172a;color:#e2e8f0;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}" +
                    ".box{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:24px 28px;text-align:center;max-width:480px;line-height:1.5}" +
                    "a.btn{display:inline-block;margin-top:16px;background:#01a0e2;color:#0f172a;text-decoration:none;border-radius:6px;padding:10px 18px;font-weight:700}</style></head><body>" +
                    "<div class=\"box\"><h3>RustDesk: " + safeHostText + "</h3>" +
                    (connectRdId.Length > 0
                        ? "<p>ID: <code>" + safeIdText + "</code></p><a class=\"btn\" href=\"rustdesk://" + safeIdText + "\">RustDesk öffnen / Open RustDesk</a>"
                        : "<p>Keine RustDesk-ID bekannt / no RustDesk ID known.</p>") + "</div></body></html>");
                return;
            }

            // 0c. Liste der verfügbaren Historien-Tage (STRENG AUTHELIA-2FA GESCHÜTZT)
            if (Request.QueryString["historyDays"] == "1") {
                var who = ResolveAutheliaUser(Request);
                if (string.IsNullOrEmpty(who.Username)) {
                    Response.StatusCode = 401;
                    Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Authelia 2FA login required\"}");
                    return;
                }

                var daySet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                try {
                    string histDir = Server.MapPath("~/History");
                    if (Directory.Exists(histDir)) {
                        foreach (string file in Directory.GetFiles(histDir, "*.json")) {
                            string name = Path.GetFileNameWithoutExtension(file);
                            if (!string.IsNullOrEmpty(name)) daySet.Add(name);
                        }
                    }
                    using (var conn = new SQLiteConnection(connStr)) {
                        conn.Open();
                        EnsureJobsSchema(conn);
                        using (var cmd = new SQLiteCommand("SELECT CreatedAt FROM Jobs LIMIT 200", conn)) {
                            using (var r = cmd.ExecuteReader()) {
                                while (r.Read()) {
                                    string cAt = r["CreatedAt"] as string;
                                    if (!string.IsNullOrWhiteSpace(cAt)) {
                                        daySet.Add(ResolveHistoryDateKey(cAt));
                                    }
                                }
                            }
                        }
                    }
                } catch {}
                var days = new List<string>(daySet);
                days.Sort((a, b) => string.Compare(b, a, StringComparison.OrdinalIgnoreCase));
                Response.Write(js.Serialize(days));
                return;
            }

            // 0d. Tages-Historie live abrufen (STRENG AUTHELIA-2FA GESCHÜTZT)
            string requestedHistoryDay = (Request.QueryString["historyDay"] ?? "").Trim();
            if (!string.IsNullOrEmpty(requestedHistoryDay) && Regex.IsMatch(requestedHistoryDay, @"^\d{4}-\d{2}-\d{2}$")) {
                var who = ResolveAutheliaUser(Request);
                if (string.IsNullOrEmpty(who.Username)) {
                    Response.StatusCode = 401;
                    Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Authelia 2FA login required\"}");
                    return;
                }

                var mergedById = new Dictionary<string, DeploymentJob>(StringComparer.OrdinalIgnoreCase);
                try {
                    string filePath = Path.Combine(Server.MapPath("~/History"), requestedHistoryDay + ".json");
                    if (File.Exists(filePath)) {
                        string raw = File.ReadAllText(filePath, Encoding.UTF8);
                        if (!string.IsNullOrWhiteSpace(raw)) {
                            string trimmed = raw.TrimStart();
                            if (trimmed.StartsWith("[")) {
                                var fileJobs = js.Deserialize<List<DeploymentJob>>(raw);
                                if (fileJobs != null) {
                                    foreach (var fj in fileJobs) {
                                        if (fj != null && !string.IsNullOrEmpty(fj.id)) mergedById[fj.id] = fj;
                                    }
                                }
                            } else if (trimmed.StartsWith("{")) {
                                var single = js.Deserialize<DeploymentJob>(raw);
                                if (single != null && !string.IsNullOrEmpty(single.id)) mergedById[single.id] = single;
                            }
                        }
                    }
                } catch {}

                try {
                    using (var conn = new SQLiteConnection(connStr)) {
                        conn.Open();
                        EnsureJobsSchema(conn);
                        using (var cmd = new SQLiteCommand("SELECT Id, Host, PackageId, Version, Action, Status, CreatedAt, StartedAt, CompletedAt, OutputLog, TriggeredBy FROM Jobs", conn)) {
                            using (var r = cmd.ExecuteReader()) {
                                while (r.Read()) {
                                    string cAt = r["CreatedAt"] as string ?? "";
                                    string sAt = r["StartedAt"] as string ?? "";
                                    string compAt = r["CompletedAt"] as string ?? "";
                                    string dKey = ResolveHistoryDateKey(!string.IsNullOrWhiteSpace(cAt) ? cAt : compAt);
                                    if (string.Equals(dKey, requestedHistoryDay, StringComparison.OrdinalIgnoreCase)) {
                                        var dbJob = new DeploymentJob {
                                            id = r["Id"] as string,
                                            host = r["Host"] as string,
                                            packageId = r["PackageId"] as string,
                                            version = r["Version"] as string,
                                            action = r["Action"] as string,
                                            status = r["Status"] as string,
                                            createdAt = cAt,
                                            startedAt = sAt,
                                            completedAt = compAt,
                                            outputLog = r["OutputLog"] as string,
                                            triggeredBy = r["TriggeredBy"] as string ?? ""
                                        };
                                        if (!string.IsNullOrEmpty(dbJob.id)) {
                                            mergedById[dbJob.id] = dbJob;
                                        }
                                    }
                                }
                            }
                        }
                    }
                } catch {}

                Response.Write(js.Serialize(new List<DeploymentJob>(mergedById.Values)));
                return;
            }

            using (var conn = new SQLiteConnection(connStr)) {
                conn.Open();
                EnsureJobsSchema(conn);
                EnsureSecurityMigration(conn);

                // 1. Timeout für hängende Jobs robust in C# bereinigen (Wartezeiten: siehe MayWaitForDevice),
                //    inkl. Archivierung & ActionHistory-Eintrag (verhindert dauerhaft blau stehende "gestartet"-Einträge!)
                bool shouldCleanup = false;
                lock (_cleanupLock) {
                    if ((DateTime.UtcNow - _lastTimeoutCleanup).TotalSeconds >= 60) {
                        _lastTimeoutCleanup = DateTime.UtcNow;
                        shouldCleanup = true;
                    }
                }
                if (shouldCleanup) {
                    try {
                        var staleJobs = new List<DeploymentJob>();
                        var retryJobs = new List<DeploymentJob>();
                        string[] parseFormats = new string[] {
                            "dd.MM.yyyy HH:mm:ss", "yyyy-MM-dd HH:mm:ss", "dd.MM.yyyy HH:mm",
                            "yyyy-MM-ddTHH:mm:ss", "MM/dd/yyyy HH:mm:ss", "M/d/yyyy h:mm:ss tt"
                        };
                        DateTime nowLocal = DateTime.Now;
                        var staleHolds = UpdateHolds.Load(conn);

                        using (var openCmd = new SQLiteCommand("SELECT Id, Host, PackageId, Version, Action, Status, CreatedAt, StartedAt, CompletedAt, OutputLog, TriggeredBy FROM Jobs WHERE Status IN ('pending', 'in_progress')", conn)) {
                            using (var rOpen = openCmd.ExecuteReader()) {
                                while (rOpen.Read()) {
                                    string cAtStr = (rOpen["CreatedAt"] as string ?? "").Trim();
                                    string sAtStr = (rOpen["StartedAt"] as string ?? "").Trim();
                                    string stStr = (rOpen["Status"] as string ?? "").Trim().ToLowerInvariant();
                                    DateTime parsedDt = DateTime.MinValue;
                                    bool okDt = false;
                                    if (stStr == "in_progress" && !string.IsNullOrEmpty(sAtStr)) {
                                        okDt = DateTime.TryParseExact(sAtStr, parseFormats, CultureInfo.InvariantCulture, DateTimeStyles.None, out parsedDt);
                                        if (!okDt) okDt = DateTime.TryParse(sAtStr, out parsedDt);
                                    }
                                    if (!okDt && !string.IsNullOrEmpty(cAtStr)) {
                                        okDt = DateTime.TryParseExact(cAtStr, parseFormats, CultureInfo.InvariantCulture, DateTimeStyles.None, out parsedDt);
                                        if (!okDt) okDt = DateTime.TryParse(cAtStr, out parsedDt);
                                    }

                                    string actLower = (rOpen["Action"] as string ?? "").Trim().ToLowerInvariant();
                                    string pkgLower = (rOpen["PackageId"] as string ?? "").Trim().ToLowerInvariant();
                                    bool isDockerPipelineJob = pkgLower.StartsWith("docker_", StringComparison.Ordinal);
                                    bool isLongRunningPveJob = pkgLower.StartsWith("pve_", StringComparison.Ordinal) || pkgLower.StartsWith("hv_", StringComparison.Ordinal) || pkgLower.StartsWith("docker_ct_", StringComparison.Ordinal) || pkgLower.StartsWith("docker_vm_", StringComparison.Ordinal);
                                    bool isLongRunningPatchJob = (actLower == "kbinstall" || actLower == "cvescan" || pkgLower == "all" || pkgLower.StartsWith("syno_", StringComparison.Ordinal) || isDockerPipelineJob);
                                    double maxMins = (stStr == "in_progress")
                                        ? (isLongRunningPveJob ? 240.0 : (isLongRunningPatchJob ? 120.0 : 60.0))
                                        : (isDockerPipelineJob ? 480.0 : (isLongRunningPveJob ? 360.0 : (isLongRunningPatchJob ? 240.0 : 120.0)));
                                    bool mayWait = MayWaitForDevice(actLower, pkgLower);
                                    if (mayWait && stStr == "pending") maxMins = AppConfig.JobWaitDays * 1440.0;
                                    if (okDt && (nowLocal - parsedDt).TotalMinutes > maxMins) {
                                        string oldLog = rOpen["OutputLog"] as string ?? "";
                                        // The device was probably switched off in the middle of the job: hand it out once more
                                        if (mayWait && stStr == "in_progress" && !oldLog.StartsWith("[RETRY]", StringComparison.Ordinal)) {
                                            retryJobs.Add(new DeploymentJob { id = rOpen["Id"] as string, host = rOpen["Host"] as string, packageId = rOpen["PackageId"] as string,
                                                startedAt = sAtStr, outputLog = "[RETRY] Keine Rückmeldung nach " + (int)maxMins + " Min., zweiter Versuch.", triggeredBy = rOpen["TriggeredBy"] as string ?? "" });
                                            continue;
                                        }
                                        staleJobs.Add(new DeploymentJob {
                                            id = rOpen["Id"] as string,
                                            host = rOpen["Host"] as string,
                                            packageId = rOpen["PackageId"] as string,
                                            version = rOpen["Version"] as string,
                                            action = rOpen["Action"] as string,
                                            status = stStr,
                                            createdAt = cAtStr,
                                            startedAt = sAtStr,
                                            completedAt = nowLocal.ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.InvariantCulture),
                                            outputLog = (oldLog + (stStr == "pending"
                                                ? (staleHolds.FindForJob(rOpen["Host"] as string, actLower, pkgLower) != null
                                                    ? "\nNicht ausgeführt: Updates waren bis zum Ende der Wartezeit gesperrt."
                                                    : "\nNicht abgeholt: Das Gerät hat sich in der Wartezeit nicht gemeldet.")
                                                : "\nTimeout (> " + (int)maxMins + " Min. ohne Rückmeldung)")).Trim(),
                                            triggeredBy = rOpen["TriggeredBy"] as string ?? ""
                                        });
                                    }
                                }
                            }
                        }

                        foreach (var rj in retryJobs) {
                            using (var retryUpd = new SQLiteCommand("UPDATE Jobs SET Status = 'pending', StartedAt = '', OutputLog = @log WHERE Id = @id AND Status = 'in_progress' AND IFNULL(StartedAt, '') = @started", conn)) {
                                retryUpd.Parameters.AddWithValue("@log", rj.outputLog);
                                retryUpd.Parameters.AddWithValue("@id", rj.id);
                                retryUpd.Parameters.AddWithValue("@started", rj.startedAt);
                                if (retryUpd.ExecuteNonQuery() > 0)
                                    AppendClientActionHistory(conn, rj.host, "\uD83D\uDD52 Auftrag ohne Rückmeldung, wird wiederholt: " + rj.packageId + " (Job #" + rj.id + ")", rj.triggeredBy);
                            }
                        }

                        foreach (var sj in staleJobs) {
                            using (var timeoutUpd = new SQLiteCommand("UPDATE Jobs SET Status = 'failed', CompletedAt = @comp, OutputLog = @log, TimedOutByServer = 1 WHERE Id = @id AND Status IN ('pending', 'in_progress')", conn)) {
                                timeoutUpd.Parameters.AddWithValue("@comp", sj.completedAt);
                                timeoutUpd.Parameters.AddWithValue("@log", sj.outputLog);
                                timeoutUpd.Parameters.AddWithValue("@id", sj.id);
                                timeoutUpd.ExecuteNonQuery();
                            }
                            sj.status = "failed";
                            ArchiveJobToDailyFile(Server, sj);
                            if (!string.IsNullOrWhiteSpace(sj.host) && !string.IsNullOrWhiteSpace(sj.packageId)) {
                                string actL = (sj.action ?? "install").Trim().ToLowerInvariant();
                                bool isLinStale = IsLinuxClient(conn, sj.host);
                                bool isSynoStale = isLinStale && IsSynologyClient(conn, sj.host);
                                AppendClientActionHistory(conn, sj.host, FormatJobCompletionHistoryMessage(actL, sj.packageId, false, isLinStale, isSynoStale), sj.triggeredBy);
                            }
                        }
                    } catch {}
                }

                // ========================================================
                // A-JSON: Zentraler JSON-POST Endpunkt (Einzel- & Batch-Jobs + Audit, Coraza/NPMplus-sicher!)
                // ========================================================
                if (Request.QueryString["rmm_queue"] == "1") {
                    if (!IsAllowedStateMutationRequest(Request)) {
                        Response.StatusCode = 405;
                        Response.Write("{\"status\":\"error\",\"message\":\"POST required (same-origin)\"}");
                        return;
                    }
                    var who = ResolveAutheliaUser(Request);
                    if (string.IsNullOrEmpty(who.Username)) {
                        Response.StatusCode = 401;
                        Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Authelia 2FA login required\"}");
                        return;
                    }

                    var body = ReadJsonBody(Request, js);
                    string op = GetJsonStr(body, "op").ToLowerInvariant();
                    string actor = who.Username;

                    if (op == "audit") {
                        string aHost = GetJsonStr(body, "host").ToUpperInvariant();
                        string aAct = GetJsonStr(body, "action").ToLowerInvariant();
                        if (string.IsNullOrEmpty(aAct)) aAct = "rustdesk";
                        string aPkg = GetJsonStr(body, "packageId");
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

                        AppendClientActionHistory(conn, aHost, liveMsg, actor);
                        var auditJob = new DeploymentJob {
                            id = auditId,
                            host = aHost,
                            packageId = aPkg,
                            version = "",
                            action = aAct,
                            status = "completed",
                            createdAt = nowStr,
                            completedAt = nowStr,
                            outputLog = aAct == "rustdesk" ? liveMsg : "Remote-Hilfe-Anfrage als erledigt abgeschlossen",
                            triggeredBy = actor
                        };
                        ArchiveJobToDailyFile(Server, auditJob);
                        Response.Write(js.Serialize(new { status = "ok", mode = "audit", id = auditId, triggeredBy = actor }));
                        return;
                    }

                    var rawJobs = new List<Dictionary<string, object>>();
                    object jobsObj;
                    if (body != null && body.TryGetValue("jobs", out jobsObj) && jobsObj is System.Collections.IEnumerable && !(jobsObj is string)) {
                        foreach (object elem in (System.Collections.IEnumerable)jobsObj) {
                            var d = elem as Dictionary<string, object>;
                            if (d != null) rawJobs.Add(d);
                        }
                    } else if (body != null && !string.IsNullOrEmpty(GetJsonStr(body, "host"))) {
                        rawJobs.Add(body);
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
                    var holds = UpdateHolds.Load(conn);
                    string lastJobId = "";
                    string batchNow = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.InvariantCulture);

                    using (var tran = conn.BeginTransaction()) {
                        foreach (var item in rawJobs) {
                            string tHost = GetJsonStr(item, "host").ToUpperInvariant();
                            string tPkg = GetJsonStr(item, "packageId");
                            string tAct = GetJsonStr(item, "action");
                            if (string.IsNullOrEmpty(tAct)) tAct = "install";
                            string tVer = GetJsonStr(item, "version");

                            if (string.IsNullOrEmpty(tHost) || string.IsNullOrEmpty(tPkg) ||
                                !Regex.IsMatch(tHost, @"^[A-Z0-9][A-Z0-9\-_\.]{0,62}$") ||
                                !Regex.IsMatch(tPkg, @"^[a-zA-Z0-9][a-zA-Z0-9\.\+_\-\s]{0,127}$") ||
                                !Regex.IsMatch(tAct, @"^(?i)(install|upgrade|uninstall|kbinstall|cvescan)$") ||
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

                            int dkStatus;
                            string dkErr;
                            string dkExactDup;
                            if (!ValidateAndAuthorizeDockerJob(conn, tran, js, tHost, ref tPkg, ref tAct, tVer, out dkStatus, out dkErr, out dkExactDup)) {
                                if (dkStatus >= 500) {
                                    Response.StatusCode = dkStatus;
                                    Response.Write(js.Serialize(new { status = "error", message = dkErr }));
                                    return;
                                }
                                invalidCount++;
                                lastRejectStatus = dkStatus;
                                lastRejectMessage = dkErr;
                                continue;
                            }
                            if (!string.IsNullOrEmpty(dkExactDup)) {
                                dupCount++;
                                lastJobId = dkExactDup;
                                continue;
                            }

                            string existingJobId = null;
                            using (var dupCmd = new SQLiteCommand("SELECT Id FROM Jobs WHERE UPPER(Host) = @host AND LOWER(PackageId) = LOWER(@pkg) AND LOWER(Action) = LOWER(@act) AND Status IN ('pending', 'in_progress') LIMIT 1", conn, tran)) {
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
                            using (var insCmd = new SQLiteCommand("INSERT INTO Jobs (Id, Host, PackageId, Version, Action, Status, CreatedAt, CompletedAt, OutputLog, TriggeredBy) VALUES (@id, @host, @pkg, @ver, @act, 'pending', @date, '', '', @by)", conn, tran)) {
                                insCmd.Parameters.AddWithValue("@id", jobId);
                                insCmd.Parameters.AddWithValue("@host", tHost);
                                insCmd.Parameters.AddWithValue("@pkg", tPkg);
                                insCmd.Parameters.AddWithValue("@ver", tVer);
                                insCmd.Parameters.AddWithValue("@act", tAct);
                                insCmd.Parameters.AddWithValue("@date", batchNow);
                                insCmd.Parameters.AddWithValue("@by", actor);
                                insCmd.ExecuteNonQuery();
                            }

                            try {
                                List<string> hList = null;
                                int actCnt = 0;
                                using (var selH = new SQLiteCommand("SELECT Actions, ActionHistory FROM Clients WHERE UPPER(Host) = @host LIMIT 1", conn, tran)) {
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
                                    bool isCveQueue = string.Equals(tAct, "cvescan", StringComparison.OrdinalIgnoreCase) || string.Equals(tPkg, "cve_scan", StringComparison.OrdinalIgnoreCase);
                                    string qPveLbl = FormatPveQueueActionLabel(tPkg);
                                    string line = isCveQueue
                                        ? ("[" + batchNow + "] \uD83D\uDEE1\uFE0F Auftrag eingereiht: CVE-Schwachstellen-Scan (Job #" + jobId + ") [by:" + actor + "]")
                                        : ("[" + batchNow + "] Auftrag eingereiht: " + (!string.IsNullOrEmpty(qPveLbl) ? qPveLbl : (tAct + " " + tPkg)) + " (Job #" + jobId + ") [by:" + actor + "]");
                                    hList.Insert(0, line);
                                    if (hList.Count > 25) hList = hList.GetRange(0, 25);
                                    using (var updH = new SQLiteCommand("UPDATE Clients SET Actions = @act, ActionHistory = @hist WHERE UPPER(Host) = @host", conn, tran)) {
                                        updH.Parameters.AddWithValue("@act", actCnt + 1);
                                        updH.Parameters.AddWithValue("@hist", js.Serialize(hList));
                                        updH.Parameters.AddWithValue("@host", tHost);
                                        updH.ExecuteNonQuery();
                                    }
                                }
                            } catch {}

                            createdCount++;
                        }
                        tran.Commit();
                    }

                    int acceptedTotal = createdCount + dupCount;
                    if (acceptedTotal == 0 && invalidCount > 0) {
                        Response.StatusCode = lastRejectStatus >= 400 ? lastRejectStatus : 400;
                        Response.Write(js.Serialize(new {
                            status = "error",
                            message = !string.IsNullOrEmpty(lastRejectMessage) ? lastRejectMessage : "All job entries were invalid",
                            held = heldCount,
                            heldMessage = heldMessage
                        }));
                        return;
                    }

                    Response.Write(js.Serialize(new {
                        status = "ok",
                        queued = createdCount,
                        alreadyQueued = dupCount,
                        accepted = acceptedTotal,
                        invalid = invalidCount,
                        held = heldCount,
                        heldMessage = heldMessage,
                        jobId = lastJobId,
                        triggeredBy = actor
                    }));
                    return;
                }

                // ========================================================
                // A0: Direkte Techniker-Audit-Events (STRENG AUTHELIA-2FA + POST + CSRF GESCHÜTZT)
                // ========================================================
                if (Request.QueryString["audit"] == "1") {
                    if (!IsAllowedStateMutationRequest(Request)) {
                        Response.StatusCode = 405;
                        Response.Write("{\"status\":\"error\",\"message\":\"POST required (same-origin)\"}");
                        return;
                    }
                    var who = ResolveAutheliaUser(Request);
                    if (string.IsNullOrEmpty(who.Username)) {
                        Response.StatusCode = 401;
                        Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Authelia 2FA login required\"}");
                        return;
                    }

                    var auditBody = ReadJsonBody(Request, js);
                    string targetHost = (Request.QueryString["host"] ?? Request.Form["host"] ?? GetJsonStr(auditBody, "host")).Trim().ToUpper();
                    string act = (Request.QueryString["action"] ?? Request.Form["action"] ?? GetJsonStr(auditBody, "action")).Trim().ToLowerInvariant();
                    if (string.IsNullOrEmpty(act)) act = "rustdesk";
                    string pkgId = (Request.QueryString["packageId"] ?? Request.Form["packageId"] ?? GetJsonStr(auditBody, "packageId")).Trim();
                    if (string.IsNullOrEmpty(pkgId)) pkgId = "-";

                    if (string.IsNullOrEmpty(targetHost)) {
                        Response.StatusCode = 400;
                        Response.Write("{\"status\":\"error\",\"message\":\"Host missing\"}");
                        return;
                    }

                    string actor = who.Username;
                    string nowStr = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.InvariantCulture);
                    string auditId = (act == "rustdesk" ? "rd_" : "sup_") + Guid.NewGuid().ToString("N").Substring(0, 8);

                    string liveMsg = act == "rustdesk"
                        ? ("RustDesk Web-Fernwartung gestartet (ID: " + pkgId + ")")
                        : "[HILFE-ERLEDIGT] Support-Anfrage abgeschlossen";

                    AppendClientActionHistory(conn, targetHost, liveMsg, actor);

                    var auditJob = new DeploymentJob {
                        id = auditId,
                        host = targetHost,
                        packageId = pkgId,
                        version = "",
                        action = act,
                        status = "completed",
                        createdAt = nowStr,
                        completedAt = nowStr,
                        outputLog = act == "rustdesk" ? liveMsg : "Remote-Hilfe-Anfrage als erledigt abgeschlossen",
                        triggeredBy = actor
                    };
                    ArchiveJobToDailyFile(Server, auditJob);

                    Response.Write(js.Serialize(new { status = "logged", id = auditId, triggeredBy = actor }));
                    return;
                }

                // ========================================================
                // A: Neuer Auftrag vom Dashboard (STRENG AUTHELIA-2FA + POST + CSRF GESCHÜTZT)
                // ========================================================
                if (Request.QueryString["create"] == "1") {
                    if (!IsAllowedStateMutationRequest(Request)) {
                        Response.StatusCode = 405;
                        Response.Write("{\"status\":\"error\",\"message\":\"POST required (same-origin)\"}");
                        return;
                    }
                    var who = ResolveAutheliaUser(Request);
                    if (string.IsNullOrEmpty(who.Username)) {
                        Response.StatusCode = 401;
                        Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Authelia 2FA login required\"}");
                        return;
                    }

                    var createBody = ReadJsonBody(Request, js);
                    string targetHost = (Request.QueryString["host"] ?? Request.Form["host"] ?? GetJsonStr(createBody, "host")).Trim().ToUpper();
                    string pkgId = (Request.QueryString["packageId"] ?? Request.Form["packageId"] ?? GetJsonStr(createBody, "packageId")).Trim();
                    string act = (Request.QueryString["action"] ?? Request.Form["action"] ?? GetJsonStr(createBody, "action")).Trim();
                    if (string.IsNullOrEmpty(act)) act = "install";
                    string ver = (Request.QueryString["version"] ?? Request.Form["version"] ?? GetJsonStr(createBody, "version")).Trim();

                    if (string.IsNullOrEmpty(targetHost) || string.IsNullOrEmpty(pkgId)) {
                        Response.StatusCode = 400;
                        Response.Write("{\"status\":\"error\",\"message\":\"Host or Package missing\"}");
                        return;
                    }

                    if (!Regex.IsMatch(targetHost, @"^[A-Z0-9][A-Z0-9\-_\.]{0,62}$") ||
                        !Regex.IsMatch(pkgId, @"^[a-zA-Z0-9][a-zA-Z0-9\.\+_\-\s]{0,127}$") ||
                        !Regex.IsMatch(act, @"^(?i)(install|upgrade|uninstall|kbinstall|cvescan)$") ||
                        (!string.IsNullOrEmpty(ver) && !Regex.IsMatch(ver, @"^[a-zA-Z0-9\.\-\+_]{1,64}$"))) {
                        Response.StatusCode = 400;
                        Response.Write("{\"status\":\"error\",\"message\":\"Invalid job parameter format\"}");
                        return;
                    }

                    string createHold = UpdateHolds.Load(conn).RefuseJob(targetHost, act, pkgId);
                    if (createHold != null) {
                        Response.StatusCode = 403;
                        Response.Write(js.Serialize(new { status = "error", message = createHold, held = 1, heldMessage = createHold }));
                        return;
                    }

                    string triggeredBy = who.Username;
                    string jobId = null;

                    using (var createTran = conn.BeginTransaction()) {
                        int dkCreateStatus;
                        string dkCreateErr;
                        string dkCreateDup;
                        if (!ValidateAndAuthorizeDockerJob(conn, createTran, js, targetHost, ref pkgId, ref act, ver, out dkCreateStatus, out dkCreateErr, out dkCreateDup)) {
                            Response.StatusCode = dkCreateStatus >= 400 ? dkCreateStatus : 400;
                            Response.Write(js.Serialize(new { status = "error", message = dkCreateErr }));
                            return;
                        }
                        if (!string.IsNullOrEmpty(dkCreateDup)) {
                            Response.Write(js.Serialize(new { status = "already_queued", jobId = dkCreateDup, triggeredBy = triggeredBy }));
                            return;
                        }

                        // Duplikat-Schutz: Falls für denselben Host + Paket + Aktion bereits ein aktiver Auftrag existiert, keinen zweiten stapeln
                        using (var dupCmd = new SQLiteCommand("SELECT Id FROM Jobs WHERE UPPER(Host) = @host AND LOWER(PackageId) = LOWER(@pkg) AND LOWER(Action) = LOWER(@act) AND Status IN ('pending', 'in_progress') LIMIT 1", conn, createTran)) {
                            dupCmd.Parameters.AddWithValue("@host", targetHost);
                            dupCmd.Parameters.AddWithValue("@pkg", pkgId);
                            dupCmd.Parameters.AddWithValue("@act", act);
                            string existingJobId = dupCmd.ExecuteScalar() as string;
                            if (!string.IsNullOrEmpty(existingJobId)) {
                                Response.Write(js.Serialize(new { status = "already_queued", jobId = existingJobId, triggeredBy = triggeredBy }));
                                return;
                            }
                        }

                        jobId = Guid.NewGuid().ToString().Substring(0, 8);
                        string createdAt = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.InvariantCulture);

                        using (var insCmd = new SQLiteCommand("INSERT INTO Jobs (Id, Host, PackageId, Version, Action, Status, CreatedAt, StartedAt, CompletedAt, OutputLog, TriggeredBy, TimedOutByServer) VALUES (@id, @host, @pkg, @ver, @act, 'pending', @date, '', '', '', @by, 0)", conn, createTran)) {
                            insCmd.Parameters.AddWithValue("@id", jobId);
                            insCmd.Parameters.AddWithValue("@host", targetHost);
                            insCmd.Parameters.AddWithValue("@pkg", pkgId);
                            insCmd.Parameters.AddWithValue("@ver", ver);
                            insCmd.Parameters.AddWithValue("@act", act);
                            insCmd.Parameters.AddWithValue("@date", createdAt);
                            insCmd.Parameters.AddWithValue("@by", triggeredBy);
                            insCmd.ExecuteNonQuery();
                        }

                        createTran.Commit();
                    }

                    string qDisp = FormatPveQueueActionLabel(pkgId);
                    AppendClientActionHistory(conn, targetHost, "Auftrag eingereiht: " + (!string.IsNullOrEmpty(qDisp) ? qDisp : (act + " " + pkgId)) + " (Job #" + jobId + ")", triggeredBy);

                    Response.Write(js.Serialize(new { status = "created", jobId = jobId, triggeredBy = triggeredBy }));
                    return;
                }

                // ========================================================
                // B: Job-Abschlussquittung vom Client (SHA-256 Host-Secret geschützt)
                // ========================================================
                if (Request.QueryString["complete"] == "1") {
                    string jId = Request.QueryString["jobId"] ?? Request.Form["jobId"];
                    string jStatus = Request.QueryString["status"] ?? Request.Form["status"] ?? "completed";
                    string jLog = Request.QueryString["log"] ?? Request.Form["log"] ?? "";
                    string hostName = (Request.QueryString["host"] ?? Request.Form["host"] ?? "").Trim().ToUpper();

                    string secret = Request.Headers["X-Host-Secret"];
                    if (string.IsNullOrEmpty(secret)) {
                        secret = (Request.Form["secret"] ?? "").Trim();
                    }

                    if (!ValidateClientSecret(conn, hostName, secret)) {
                        Response.StatusCode = 401;
                        Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Invalid client secret\"}");
                        return;
                    }
                    if (!IsClientApproved(conn, hostName)) {
                        Response.StatusCode = 403;
                        Response.Write("{\"status\":\"pending_approval\"}");
                        return;
                    }

                    string pkgId = (Request.QueryString["packageId"] ?? Request.Form["packageId"] ?? "").Trim();
                    string act = (Request.QueryString["action"] ?? Request.Form["action"] ?? "install").Trim();
                    string ver = (Request.QueryString["version"] ?? Request.Form["version"] ?? "").Trim();
                    string nowStr = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss");

                    // Idempotenz-Schutz (wichtig für Outbox-Wiederzustellung nach NPMplus-/Reverse-Proxy-Neustart):
                    // Ist derselbe Job bereits regulär 'completed' oder regulär vom Agent 'failed' (TimedOutByServer == 0),
                    // nur Online-Timestamp aktualisieren und ohne Duplikate quittieren.
                    // Wurde der Job jedoch vorab durch den Server-Timeout auf 'failed' gesetzt (TimedOutByServer == 1),
                    // darf das verspätet eintreffende echte Agent-Ergebnis den Timeout-Status überschreiben!
                    if (!string.IsNullOrEmpty(jId)) {
                        try {
                            string existingStatus = null;
                            bool wasTimedOutByServer = false;
                            using (var chkDoneCmd = new SQLiteCommand("SELECT Status, TimedOutByServer FROM Jobs WHERE Id = @id AND UPPER(Host) = @host LIMIT 1", conn)) {
                                chkDoneCmd.Parameters.AddWithValue("@id", jId);
                                chkDoneCmd.Parameters.AddWithValue("@host", hostName);
                                using (var rChk = chkDoneCmd.ExecuteReader()) {
                                    if (rChk.Read()) {
                                        existingStatus = rChk["Status"] as string;
                                        try { wasTimedOutByServer = Convert.ToInt32(rChk["TimedOutByServer"] == DBNull.Value ? 0 : rChk["TimedOutByServer"]) != 0; } catch { wasTimedOutByServer = false; }
                                    }
                                }
                            }
                            bool isFinalFromAgent = !string.IsNullOrEmpty(existingStatus) &&
                                (string.Equals(existingStatus.Trim(), "completed", StringComparison.OrdinalIgnoreCase) ||
                                 (string.Equals(existingStatus.Trim(), "failed", StringComparison.OrdinalIgnoreCase) && !wasTimedOutByServer));
                            if (isFinalFromAgent) {
                                try {
                                    using (var tsDupCmd = new SQLiteCommand("UPDATE Clients SET Timestamp = @ts WHERE UPPER(Host) = @host", conn)) {
                                        tsDupCmd.Parameters.AddWithValue("@ts", nowStr);
                                        tsDupCmd.Parameters.AddWithValue("@host", hostName);
                                        tsDupCmd.ExecuteNonQuery();
                                    }
                                } catch {}
                                Response.Write("{\"status\":\"acknowledged\",\"duplicate\":true}");
                                return;
                            }
                        } catch {}
                    }

                    // Auto-Rescue für crmm-agent <= v3.0.10: PSWindowsUpdate v2.2.1.5 hängt nach erfolgreicher CU-Installation
                    // beim Nach-Scan an Console.ReadLine() ("Reboot is required. Do it now? [Y / N]") in den 45-Min.-Timeout
                    bool isWuInstallJob = string.Equals(act, "kbinstall", StringComparison.OrdinalIgnoreCase) &&
                        (string.Equals(pkgId, "winupdate_install", StringComparison.OrdinalIgnoreCase) || Regex.IsMatch(pkgId, @"^kb\d+$", RegexOptions.IgnoreCase));
                    if (isWuInstallJob && string.Equals(jStatus, "failed", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(jLog)) {
                        bool hasPromptHang = jLog.IndexOf("Reboot is required. Do it now?", StringComparison.OrdinalIgnoreCase) >= 0;
                        bool hasInstalledBeforeTimeout = jLog.IndexOf("Prozess-Timeout", StringComparison.OrdinalIgnoreCase) >= 0 &&
                            Regex.IsMatch(jLog, @"\bInstalled\s+KB\d+", RegexOptions.IgnoreCase);
                        bool hasTimeoutWithPendingRebootInDb = false;
                        if (!hasPromptHang && !hasInstalledBeforeTimeout && jLog.IndexOf("Prozess-Timeout", StringComparison.OrdinalIgnoreCase) >= 0) {
                            try {
                                using (var chkPendCmd = new SQLiteCommand("SELECT PendingUpdates FROM Clients WHERE UPPER(Host) = @host LIMIT 1", conn)) {
                                    chkPendCmd.Parameters.AddWithValue("@host", hostName);
                                    string curPend = chkPendCmd.ExecuteScalar() as string ?? "";
                                    if (Regex.IsMatch(curPend, @"""rebootRequired""\s*:\s*""Ja""", RegexOptions.IgnoreCase)) {
                                        hasTimeoutWithPendingRebootInDb = true;
                                    }
                                }
                            } catch {}
                        }
                        if (hasPromptHang || hasInstalledBeforeTimeout || hasTimeoutWithPendingRebootInDb) {
                            jStatus = "completed";
                            jLog = jLog + "\n[RMM-RESCUE] Updates erfolgreich installiert (PSWindowsUpdate Reboot-Prompt Timeout abgefangen).";
                        }
                    }

                    // Auto-Requeue für Synology DSM 7 (v1.0.2 Übergangsschutz):
                    // Falls auf einem bereits ausgerollten NAS noch der alte unprivilegierte v1.0.2 DSM7-Paketprozess parallel zum Root-Daemon pollt
                    // und einen Job (z. B. Agent-Update, Pakete oder DSM-Upgrade) vor Root wegschnappt, stellen wir den Job stumm auf 'pending' zurück,
                    // damit der privilegierte Root-Daemon denselben Job beim nächsten 15s-Poll übernimmt!
                    if (string.Equals(jStatus, "failed", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(jId) && !string.IsNullOrEmpty(jLog)) {
                        bool isUnprivSynoGrab =
                            jLog.IndexOf("unprivilegierten DSM-7-Paketmodus", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            jLog.IndexOf("Root-Berechtigung fuer", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            jLog.IndexOf("Kein beschreibbares Agent-Zielverzeichnis", StringComparison.OrdinalIgnoreCase) >= 0;
                        if (isUnprivSynoGrab) {
                            bool rootEverSeen = false;
                            int prevRetries = 0;
                            try {
                                using (var chkSynoCmd = new SQLiteCommand("SELECT SysInfo, ActionHistory FROM Clients WHERE UPPER(Host) = @host LIMIT 1", conn)) {
                                    chkSynoCmd.Parameters.AddWithValue("@host", hostName);
                                    using (var rs = chkSynoCmd.ExecuteReader()) {
                                        if (rs.Read()) {
                                            string sInf = rs["SysInfo"] as string ?? "";
                                            string aHis = rs["ActionHistory"] as string ?? "";
                                            if (Regex.IsMatch(sInf, @"""synoPrivMode""\s*:\s*""root""", RegexOptions.IgnoreCase) ||
                                                aHis.IndexOf("(root)", StringComparison.OrdinalIgnoreCase) >= 0) {
                                                rootEverSeen = true;
                                            }
                                        }
                                    }
                                }
                                using (var chkJobLog = new SQLiteCommand("SELECT OutputLog FROM Jobs WHERE Id = @id AND Host = @host LIMIT 1", conn)) {
                                    chkJobLog.Parameters.AddWithValue("@id", jId);
                                    chkJobLog.Parameters.AddWithValue("@host", hostName);
                                    string oldOut = chkJobLog.ExecuteScalar() as string ?? "";
                                    var mRet = Regex.Match(oldOut, @"\[WAIT_ROOT_RETRY=(\d+)\]");
                                    if (mRet.Success) int.TryParse(mRet.Groups[1].Value, out prevRetries);
                                }
                            } catch {}

                            int maxRetries = rootEverSeen ? 8 : 1;
                            if (prevRetries < maxRetries) {
                                using (var reqCmd = new SQLiteCommand("UPDATE Jobs SET Status = 'pending', OutputLog = @olog WHERE Id = @id AND Host = @host", conn)) {
                                    reqCmd.Parameters.AddWithValue("@olog", "[WAIT_ROOT_RETRY=" + (prevRetries + 1) + "]");
                                    reqCmd.Parameters.AddWithValue("@id", jId);
                                    reqCmd.Parameters.AddWithValue("@host", hostName);
                                    reqCmd.ExecuteNonQuery();
                                }
                                Response.Write("{\"status\":\"acknowledged\",\"requeuedForRoot\":true}");
                                return;
                            }
                        }
                    }

                    // Host hat sich soeben aktiv mit gültigem Secret gemeldet -> Online-Timestamp aktualisieren!
                    try {
                        using (var tsCmd = new SQLiteCommand("UPDATE Clients SET Timestamp = @ts WHERE UPPER(Host) = @host", conn)) {
                            tsCmd.Parameters.AddWithValue("@ts", nowStr);
                            tsCmd.Parameters.AddWithValue("@host", hostName);
                            tsCmd.ExecuteNonQuery();
                        }
                    } catch {}

                    int updatedRows = 0;
                    using (var updCmd = new SQLiteCommand("UPDATE Jobs SET Status = @status, CompletedAt = @comp, OutputLog = @log, TimedOutByServer = 0 WHERE Id = @id AND UPPER(Host) = @host", conn)) {
                        updCmd.Parameters.AddWithValue("@status", jStatus);
                        updCmd.Parameters.AddWithValue("@comp", nowStr);
                        updCmd.Parameters.AddWithValue("@log", jLog);
                        updCmd.Parameters.AddWithValue("@id", jId);
                        updCmd.Parameters.AddWithValue("@host", hostName);
                        updatedRows = updCmd.ExecuteNonQuery();
                    }

                    if (updatedRows == 0 && !string.IsNullOrEmpty(jId) && !string.IsNullOrEmpty(pkgId)) {
                        using (var insCmd = new SQLiteCommand("INSERT OR IGNORE INTO Jobs (Id, Host, PackageId, Version, Action, Status, CreatedAt, StartedAt, CompletedAt, OutputLog, TriggeredBy, TimedOutByServer) VALUES (@id, @host, @pkg, @ver, @act, @status, @created, @created, @comp, @log, '', 0)", conn)) {
                            insCmd.Parameters.AddWithValue("@id", jId);
                            insCmd.Parameters.AddWithValue("@host", hostName);
                            insCmd.Parameters.AddWithValue("@pkg", pkgId);
                            insCmd.Parameters.AddWithValue("@ver", ver);
                            insCmd.Parameters.AddWithValue("@act", act);
                            insCmd.Parameters.AddWithValue("@status", jStatus);
                            insCmd.Parameters.AddWithValue("@created", nowStr);
                            insCmd.Parameters.AddWithValue("@comp", nowStr);
                            insCmd.Parameters.AddWithValue("@log", jLog);
                            insCmd.ExecuteNonQuery();
                        }
                    }

                    string finalPkg = pkgId;
                    string finalAct = act;
                    string finalTriggeredBy = "";

                    if (!string.IsNullOrEmpty(jId)) {
                        try {
                            using (var selDone = new SQLiteCommand("SELECT Id, Host, PackageId, Version, Action, Status, CreatedAt, StartedAt, CompletedAt, OutputLog, TriggeredBy FROM Jobs WHERE Id = @id AND UPPER(Host) = @host LIMIT 1", conn)) {
                                selDone.Parameters.AddWithValue("@id", jId);
                                selDone.Parameters.AddWithValue("@host", hostName);
                                using (var rDone = selDone.ExecuteReader()) {
                                    if (rDone.Read()) {
                                        var finishedJob = new DeploymentJob {
                                            id = rDone["Id"] as string,
                                            host = rDone["Host"] as string,
                                            packageId = rDone["PackageId"] as string,
                                            version = rDone["Version"] as string,
                                            action = rDone["Action"] as string,
                                            status = rDone["Status"] as string,
                                            createdAt = rDone["CreatedAt"] as string,
                                            startedAt = rDone["StartedAt"] as string,
                                            completedAt = rDone["CompletedAt"] as string,
                                            outputLog = rDone["OutputLog"] as string,
                                            triggeredBy = rDone["TriggeredBy"] as string ?? ""
                                        };
                                        if (!string.IsNullOrEmpty(finishedJob.packageId)) finalPkg = finishedJob.packageId;
                                        if (!string.IsNullOrEmpty(finishedJob.action)) finalAct = finishedJob.action;
                                        finalTriggeredBy = finishedJob.triggeredBy ?? "";
                                        ArchiveJobToDailyFile(Server, finishedJob);
                                    }
                                }
                            }
                        } catch {}
                    }

                    // Auch direkt in Clients.ActionHistory vermerken (falls register.aspx beim Client wg. WMI/Defender in einen Timeout läuft)
                    if (!string.IsNullOrEmpty(finalPkg)) {
                        string actLower = (finalAct ?? "install").Trim().ToLowerInvariant();
                        bool isJobOk = string.Equals(jStatus, "completed", StringComparison.OrdinalIgnoreCase);
                        bool isLinuxHost = IsLinuxClient(conn, hostName);
                        bool isSynoHost = isLinuxHost && IsSynologyClient(conn, hostName);
                        string complHistMsg = FormatJobCompletionHistoryMessage(actLower, finalPkg, isJobOk, isLinuxHost, isSynoHost);
                        if (isJobOk && !string.IsNullOrWhiteSpace(jLog) && jLog.TrimStart().StartsWith("[UEBERSPRUNGEN]", StringComparison.OrdinalIgnoreCase)) {
                            var mSkipCt = Regex.Match(finalPkg.ToLowerInvariant(), @"^docker_ct_(\d{1,9})_appupdate$");
                            string firstLn = jLog.TrimStart().Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)[0].Trim();
                            firstLn = Regex.Replace(firstLn, @"^\[UEBERSPRUNGEN\]\s*", "", RegexOptions.IgnoreCase).Trim();
                            if (firstLn.Length > 150) firstLn = firstLn.Substring(0, 147) + "...";
                            if (mSkipCt.Success) {
                                complHistMsg = "\u23ED\uFE0F Proxmox LXC " + mSkipCt.Groups[1].Value + ": Community-App-Update \u00FCbersprungen" + (!string.IsNullOrEmpty(firstLn) ? (" — " + firstLn) : "");
                            } else if (!string.IsNullOrEmpty(firstLn)) {
                                complHistMsg = "\u23ED\uFE0F " + firstLn;
                            }
                        }
                        bool isHypervisorJob = finalPkg.StartsWith("hv_", StringComparison.OrdinalIgnoreCase) || finalPkg.StartsWith("pve_", StringComparison.OrdinalIgnoreCase) || finalPkg.StartsWith("docker_", StringComparison.OrdinalIgnoreCase);
                        if (!isJobOk && (isSynoHost || isHypervisorJob) && !string.IsNullOrWhiteSpace(jLog)) {
                            string synoErrHint = "";
                            foreach (string rawLn in jLog.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)) {
                                string ln = rawLn.Trim();
                                if (string.IsNullOrEmpty(ln) || ln.StartsWith("[WAIT_ROOT_RETRY")) continue;
                                if (ln.IndexOf("ROLLBACK", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    ln.IndexOf("SICHERHEITS-ABBRUCH", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    ln.IndexOf("SICHERHEITS-STOPP", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    ln.IndexOf("SPERRSCHUTZ", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    ln.IndexOf("CLUSTER-SCHUTZ", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    ln.IndexOf("NACHPRUEFUNG", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    ln.IndexOf("FEHLER", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    ln.IndexOf("TIMEOUT", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    ln.IndexOf("Root-Berechtigung", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    ln.IndexOf("rc=", StringComparison.OrdinalIgnoreCase) >= 0) {
                                    synoErrHint = ln;
                                    break;
                                }
                                if (string.IsNullOrEmpty(synoErrHint)) synoErrHint = ln;
                            }
                            if (!string.IsNullOrEmpty(synoErrHint)) {
                                if (synoErrHint.Length > 135) synoErrHint = synoErrHint.Substring(0, 132) + "...";
                                complHistMsg += " — " + synoErrHint;
                            }
                        }
                        AppendClientActionHistory(conn, hostName, complHistMsg, finalTriggeredBy);

                        if (isJobOk) {
                            if (actLower == "uninstall") {
                                try {
                                    string[] delPkgs = finalPkg.Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                                    foreach (string dp in delPkgs) {
                                        using (var delPkgCmd = new SQLiteCommand("DELETE FROM ClientPackages WHERE UPPER(Host) = @host AND LOWER(PackageId) = LOWER(@pkg)", conn)) {
                                            delPkgCmd.Parameters.AddWithValue("@host", hostName);
                                            delPkgCmd.Parameters.AddWithValue("@pkg", dp.Trim());
                                            delPkgCmd.ExecuteNonQuery();
                                        }
                                    }
                                } catch {}
                            } else if (!isSynoHost && (string.Equals(finalPkg, "winupdate_install", StringComparison.OrdinalIgnoreCase) || Regex.IsMatch(finalPkg, @"^kb\d+$", RegexOptions.IgnoreCase))) {
                                try {
                                    string reqRebootFlag = (Request["rebootRequired"] ?? "").Trim();
                                    string effRebootJson = string.Equals(reqRebootFlag, "Nein", StringComparison.OrdinalIgnoreCase) ? "Nein" : "Ja";
                                    using (var wuPendCmd = new SQLiteCommand("UPDATE Clients SET PendingUpdates = @pend WHERE UPPER(Host) = @host", conn)) {
                                        wuPendCmd.Parameters.AddWithValue("@pend", "{\"rebootRequired\":\"" + effRebootJson + "\",\"pendingUpdates\":[]}");
                                        wuPendCmd.Parameters.AddWithValue("@host", hostName);
                                        wuPendCmd.ExecuteNonQuery();
                                    }
                                } catch {}
                            }
                        }
                    }

                    Response.Write("{\"status\":\"acknowledged\"}");
                    return;
                }

                // ========================================================
                // C: Client holt offenen Job ab (SHA-256 Host-Secret geschützt)
                // ========================================================
                string queryHost = (Request.QueryString["host"] ?? Request.Form["host"] ?? "").Trim().ToUpper();
                if (!string.IsNullOrEmpty(queryHost)) {
                    string secret = Request.Headers["X-Host-Secret"];
                    if (string.IsNullOrEmpty(secret)) {
                        secret = (Request.Form["secret"] ?? "").Trim();
                    }

                    if (!ValidateClientSecret(conn, queryHost, secret)) {
                        Response.StatusCode = 401;
                        Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Invalid client secret\"}");
                        return;
                    }

                    // Jeder aktive Job-Poll mit gültigem Host-Secret gilt als Lebenszeichen (verhindert falsch-offline bei langsamer WMI/Defender-Abfrage)
                    try {
                        string pollNowStr = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss");
                        using (var pollTsCmd = new SQLiteCommand("UPDATE Clients SET Timestamp = @ts WHERE UPPER(Host) = @host", conn)) {
                            pollTsCmd.Parameters.AddWithValue("@ts", pollNowStr);
                            pollTsCmd.Parameters.AddWithValue("@host", queryHost);
                            pollTsCmd.ExecuteNonQuery();
                        }
                    } catch {}

                    if (!IsClientApproved(conn, queryHost)) {
                        Response.Write("{\"status\":\"idle\"}");
                        return;
                    }

                    // Unprivilegierter DSM-7-Paketprozess (priv=package) darf niemals aktive Jobs oder Root-Terminals konsumieren.
                    // Falls auf diesem NAS jedoch noch NIE Root aktiviert wurde (enable-root.sh fehlt), brechen wir offene Jobs sofort
                    // mit klarem Hinweis ab, statt sie 60 Minuten lang auf 'pending' hängen zu lassen!
                    string callerPriv = (Request.QueryString["priv"] ?? "").Trim();
                    if (string.Equals(callerPriv, "package", StringComparison.OrdinalIgnoreCase)) {
                        // Agent >= 1.0.10 meldet explizit, ob der root-eigene Agent installiert ist (rootinst=1/0).
                        // rootinst=1: Root-Daemon existiert (ggf. nur kurz beschaeftigt) -> Jobs NIEMALS abbrechen.
                        // rootinst=0: Root wurde nie aktiviert -> sofort mit Hinweis abbrechen.
                        // Fehlt der Parameter (aeltere Agenten), greift die bisherige SysInfo/History-Heuristik.
                        string rootInstParam = (Request.QueryString["rootinst"] ?? "").Trim();
                        bool rootKnownOnNas = (rootInstParam == "1");
                        try {
                            if (rootInstParam.Length == 0)
                            using (var chkNasRoot = new SQLiteCommand("SELECT SysInfo, ActionHistory FROM Clients WHERE UPPER(Host) = @host LIMIT 1", conn)) {
                                chkNasRoot.Parameters.AddWithValue("@host", queryHost);
                                using (var rnr = chkNasRoot.ExecuteReader()) {
                                    if (rnr.Read()) {
                                        string sInf = rnr["SysInfo"] as string ?? "";
                                        string aHis = rnr["ActionHistory"] as string ?? "";
                                        if (Regex.IsMatch(sInf, @"""synoPrivMode""\s*:\s*""root""", RegexOptions.IgnoreCase) ||
                                            aHis.IndexOf("(root)", StringComparison.OrdinalIgnoreCase) >= 0) {
                                            rootKnownOnNas = true;
                                        }
                                    }
                                }
                            }
                            if (!rootKnownOnNas) {
                                var unprivPending = new List<DeploymentJob>();
                                using (var upCmd = new SQLiteCommand("SELECT Id, Host, PackageId, Version, Action, CreatedAt, TriggeredBy FROM Jobs WHERE UPPER(Host) = @host AND Status = 'pending'", conn)) {
                                    upCmd.Parameters.AddWithValue("@host", queryHost);
                                    using (var upr = upCmd.ExecuteReader()) {
                                        while (upr.Read()) {
                                            unprivPending.Add(new DeploymentJob {
                                                id = upr["Id"] as string,
                                                host = upr["Host"] as string,
                                                packageId = upr["PackageId"] as string,
                                                version = upr["Version"] as string,
                                                action = upr["Action"] as string,
                                                status = "failed",
                                                createdAt = upr["CreatedAt"] as string,
                                                completedAt = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.InvariantCulture),
                                                outputLog = "Root-Freigabe fehlt auf diesem DSM-7-NAS: Bitte einmalig im DSM-Aufgabenplaner 'enable-root.sh' als Benutzer 'root' ausführen (Aufgabe danach wieder löschen).",
                                                triggeredBy = upr["TriggeredBy"] as string ?? ""
                                            });
                                        }
                                    }
                                }
                                foreach (var uj in unprivPending) {
                                    using (var failUpd = new SQLiteCommand("UPDATE Jobs SET Status = 'failed', CompletedAt = @comp, OutputLog = @log WHERE Id = @id AND Status = 'pending'", conn)) {
                                        failUpd.Parameters.AddWithValue("@comp", uj.completedAt);
                                        failUpd.Parameters.AddWithValue("@log", uj.outputLog);
                                        failUpd.Parameters.AddWithValue("@id", uj.id);
                                        if (failUpd.ExecuteNonQuery() > 0) {
                                            ArchiveJobToDailyFile(Server, uj);
                                            AppendClientActionHistory(conn, queryHost, FormatJobCompletionHistoryMessage((uj.action ?? "install").ToLowerInvariant(), uj.packageId, false, true, true) + " — Root-Freigabe fehlt (enable-root.sh einmalig ausführen & Aufgabe löschen)", uj.triggeredBy);
                                        }
                                    }
                                }
                            }
                        } catch {}
                        Response.Write("{\"status\":\"idle\"}");
                        return;
                    }

                    if (Request.QueryString["term_only"] == "1") {
                        var liveTermOnly = FindWaitingTerminalForHost(queryHost);
                        if (liveTermOnly != null) {
                            Response.Write(js.Serialize(new { status = "idle", terminal = liveTermOnly }));
                        } else {
                            Response.Write("{\"status\":\"idle\"}");
                        }
                        return;
                    }

                    // Jobs that were queued before the hold stay in the queue until it ends or they expire
                    var pickupHolds = UpdateHolds.Load(conn);
                    DeploymentJob pendingJob = null;
                    using (var selCmd = new SQLiteCommand("SELECT Id, Host, PackageId, Version, Action, Status, CreatedAt, StartedAt, CompletedAt, OutputLog, TriggeredBy FROM Jobs WHERE UPPER(Host) = @host AND Status = 'pending' ORDER BY CASE WHEN LOWER(Action) = 'cvescan' OR LOWER(PackageId) IN ('cve_scan', 'cve-scan') THEN 1 ELSE 0 END ASC, rowid ASC", conn)) {
                        selCmd.Parameters.AddWithValue("@host", queryHost);
                        using (var reader = selCmd.ExecuteReader()) {
                            while (pendingJob == null && reader.Read()) {
                                if (pickupHolds.FindForJob(queryHost, reader["Action"] as string, reader["PackageId"] as string) != null) continue;
                                pendingJob = new DeploymentJob {
                                    id = reader["Id"] as string,
                                    host = reader["Host"] as string,
                                    packageId = reader["PackageId"] as string,
                                    version = reader["Version"] as string,
                                    action = reader["Action"] as string,
                                    status = "in_progress",
                                    createdAt = reader["CreatedAt"] as string,
                                    startedAt = reader["StartedAt"] as string,
                                    completedAt = reader["CompletedAt"] as string,
                                    outputLog = reader["OutputLog"] as string,
                                    triggeredBy = reader["TriggeredBy"] as string ?? ""
                                };
                            }
                        }
                    }

                    var waitingTerm = FindWaitingTerminalForHost(queryHost);

                    if (pendingJob != null) {
                        int claimedRows = 0;
                        string startedAtStr = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.InvariantCulture);
                        using (var updCmd = new SQLiteCommand("UPDATE Jobs SET Status = 'in_progress', StartedAt = @startedAt, TimedOutByServer = 0 WHERE Id = @id AND Status = 'pending'", conn)) {
                            updCmd.Parameters.AddWithValue("@startedAt", startedAtStr);
                            updCmd.Parameters.AddWithValue("@id", pendingJob.id);
                            claimedRows = updCmd.ExecuteNonQuery();
                        }
                        if (claimedRows > 0) {
                            pendingJob.startedAt = startedAtStr;
                            bool isLinuxHost = IsLinuxClient(conn, queryHost);
                            bool isSynoHost = isLinuxHost && IsSynologyClient(conn, queryHost);
                            AppendClientActionHistory(conn, queryHost, FormatJobStartHistoryMessage(pendingJob, isLinuxHost, isSynoHost), pendingJob.triggeredBy);
                            Response.Write(js.Serialize(pendingJob));
                        } else if (waitingTerm != null) {
                            Response.Write(js.Serialize(new { status = "idle", terminal = waitingTerm }));
                        } else {
                            Response.Write("{\"status\":\"idle\"}");
                        }
                    } else if (waitingTerm != null) {
                        Response.Write(js.Serialize(new { status = "idle", terminal = waitingTerm }));
                    } else {
                        Response.Write("{\"status\":\"idle\"}");
                    }
                    return;
                }

                // ========================================================
                // D: Aktive Jobs für das Dashboard-Polling abrufen (STRENG AUTHELIA-2FA GESCHÜTZT)
                // ========================================================
                var whoPoll = ResolveAutheliaUser(Request);
                if (string.IsNullOrEmpty(whoPoll.Username)) {
                    Response.StatusCode = 401;
                    Response.Write("{\"status\":\"error\",\"message\":\"Unauthorized: Authelia 2FA login required\"}");
                    return;
                }

                var activeJobs = new List<DeploymentJob>();
                var listHolds = UpdateHolds.Load(conn);
                using (var allCmd = new SQLiteCommand("SELECT Id, Host, PackageId, Version, Action, Status, CreatedAt, StartedAt, CompletedAt, OutputLog, TriggeredBy FROM Jobs WHERE Status IN ('pending', 'in_progress') ORDER BY CreatedAt DESC", conn)) {
                    using (var reader = allCmd.ExecuteReader()) {
                        while (reader.Read()) {
                            var jobHold = (reader["Status"] as string) == "pending"
                                ? listHolds.FindForJob(reader["Host"] as string, reader["Action"] as string, reader["PackageId"] as string) : null;
                            activeJobs.Add(new DeploymentJob {
                                holdReason = jobHold != null ? jobHold.Reason : null,
                                id = reader["Id"] as string,
                                host = reader["Host"] as string,
                                packageId = reader["PackageId"] as string,
                                version = reader["Version"] as string,
                                action = reader["Action"] as string,
                                status = reader["Status"] as string,
                                createdAt = reader["CreatedAt"] as string,
                                startedAt = reader["StartedAt"] as string,
                                completedAt = reader["CompletedAt"] as string,
                                outputLog = reader["OutputLog"] as string,
                                triggeredBy = reader["TriggeredBy"] as string ?? ""
                            });
                        }
                    }
                }
                Response.Write(js.Serialize(activeJobs));
            }
        } catch (System.Threading.ThreadAbortException) {
            // Ignorieren (wird von ASP.NET bei Redirect/End ausgelöst)
        } catch (Exception) {
            Response.StatusCode = 500;
            Response.Write(js.Serialize(new { status = "error", message = "Internal server error" }));
        }
    }

}
