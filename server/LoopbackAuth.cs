using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Web;

namespace Crmm;

/// <summary>
/// A request from 127.0.0.1 or ::1 without X-Forwarded-For counts as an administrator only when it
/// carries the local token from App_Data/rmm_local.token. Every process in the same container or on the
/// same host can reach the loopback address, so the address alone is not a credential.
/// </summary>
public static class LoopbackAuth {
    public const string HeaderName = "X-Rmm-Local-Token";

    private static readonly object _initLock = new object();
    private static string _cachedToken;

    public static string GetOrCreateLocalToken() {
        if (!string.IsNullOrEmpty(_cachedToken)) return _cachedToken;
        lock (_initLock) {
            if (!string.IsNullOrEmpty(_cachedToken)) return _cachedToken;
            string appData = Path.Combine(AppConfig.WebRoot, "App_Data");
            if (!Directory.Exists(appData)) Directory.CreateDirectory(appData);
            string tokenPath = Path.Combine(appData, "rmm_local.token");
            if (File.Exists(tokenPath)) {
                string existing = File.ReadAllText(tokenPath, Encoding.UTF8).Trim();
                if (existing.Length >= 32) {
                    _cachedToken = existing;
                    return _cachedToken;
                }
            }
            byte[] rnd = new byte[32];
            using (var rng = RandomNumberGenerator.Create()) {
                rng.GetBytes(rnd);
            }
            string created = "rml_" + Convert.ToHexString(rnd).ToLowerInvariant();
            File.WriteAllText(tokenPath, created, new UTF8Encoding(false));
            _cachedToken = created;
            return _cachedToken;
        }
    }

    /// <summary>True only for a loopback request without X-Forwarded-For that presents the local token.</summary>
    public static bool IsAuthorized(HttpRequest req) {
        if (req == null) return false;
        string xff = (req.ServerVariables["HTTP_X_FORWARDED_FOR"] ?? "").Trim();
        if (!string.IsNullOrEmpty(xff)) return false;
        string rem = (req.ServerVariables["REMOTE_ADDR"] ?? "").Trim();
        if (rem != "127.0.0.1" && rem != "::1") return false;
        string given = (req.Headers[HeaderName] ?? "").Trim();
        if (string.IsNullOrEmpty(given)) return false;
        return ConstantTimeEquals(given, GetOrCreateLocalToken());
    }

    private static bool ConstantTimeEquals(string a, string b) {
        if (a == null || b == null) return false;
        byte[] x = Encoding.UTF8.GetBytes(a);
        byte[] y = Encoding.UTF8.GetBytes(b);
        int len = Math.Max(x.Length, y.Length);
        int diff = x.Length ^ y.Length;
        for (int i = 0; i < len; i++) {
            int xi = i < x.Length ? x[i] : 0;
            int yi = i < y.Length ? y[i] : 0;
            diff |= xi ^ yi;
        }
        return diff == 0;
    }
}
