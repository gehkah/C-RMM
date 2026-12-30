using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Globalization;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using Crmm.Pages;

namespace Crmm;

/// <summary>
/// Update holds for hosts and locations. A held device gets no job that changes its software.
/// The entry of a host wins over the entry of its location: "hold" locks it, "free" exempts it from a held location.
/// Reading errors are passed on to the caller, so a job is never handed out because the hold could not be read.
/// </summary>
public sealed class UpdateHolds {
    public sealed class Entry {
        public string Scope, Target, Mode, Reason, Until, SetAt, SetBy;

        public Dictionary<string, object> ToDto() {
            return new Dictionary<string, object> {
                { "mode", Mode }, { "reason", Reason }, { "until", Until }, { "setAt", SetAt }, { "setBy", SetBy }
            };
        }
    }

    // Everything that is not listed here counts as an update: a job type added later is held until someone decides otherwise.
    private static readonly Regex AllowedJobs = new Regex(
        @"^(?:cve[_-]scan|winupdate_(?:search|scan|reboot)|docker_refresh|docker_(?:ct|vm)_\d+_refresh|pve_.+|hv_.+)$", RegexOptions.Compiled);
    private static readonly Regex GuestJob = new Regex(@"^docker_(ct|vm)_(\d+)_", RegexOptions.Compiled);

    private readonly SQLiteConnection _conn;
    private readonly Dictionary<string, Entry> _hosts = new Dictionary<string, Entry>(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, Entry> _sites = new Dictionary<string, Entry>(StringComparer.OrdinalIgnoreCase);

    private UpdateHolds(SQLiteConnection conn) { _conn = conn; }

    /// <summary>Reads all entries that have not expired. "Until" is the last day of the hold.</summary>
    public static UpdateHolds Load(SQLiteConnection conn) {
        var holds = new UpdateHolds(conn);
        string today = DateTime.Today.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        using (var cmd = new SQLiteCommand("SELECT Scope, Target, Mode, Reason, Until, SetAt, SetBy FROM UpdateHolds WHERE Until = '' OR Until >= @today", conn)) {
            cmd.Parameters.AddWithValue("@today", today);
            using (var r = cmd.ExecuteReader()) {
                while (r.Read()) {
                    var e = new Entry {
                        Scope = r["Scope"] as string ?? "", Target = r["Target"] as string ?? "", Mode = r["Mode"] as string ?? "",
                        Reason = r["Reason"] as string ?? "", Until = r["Until"] as string ?? "",
                        SetAt = r["SetAt"] as string ?? "", SetBy = r["SetBy"] as string ?? ""
                    };
                    (e.Scope == "site" ? holds._sites : holds._hosts)[e.Target] = e;
                }
            }
        }
        return holds;
    }

    public static bool IsUpdateJob(string action, string packageId) {
        if (string.Equals((action ?? "").Trim(), "cvescan", StringComparison.OrdinalIgnoreCase)) return false;
        return !AllowedJobs.IsMatch((packageId ?? "").Trim().ToLowerInvariant());
    }

    /// <summary>The entry that holds this device, or null if updates are allowed.</summary>
    public Entry Find(string host, string siteKey) {
        Entry e;
        if (_hosts.TryGetValue((host ?? "").Trim(), out e)) return e.Mode == "hold" ? e : null;
        return !string.IsNullOrEmpty(siteKey) && _sites.TryGetValue(siteKey, out e) ? e : null;
    }

    public Entry Find(string host) {
        string h = (host ?? "").Trim();
        if (_sites.Count == 0 || _hosts.ContainsKey(h)) return Find(h, null);
        string ip = "";
        using (var cmd = new SQLiteCommand("SELECT Ip FROM Clients WHERE UPPER(Host) = @h LIMIT 1", _conn)) {
            cmd.Parameters.AddWithValue("@h", h.ToUpperInvariant());
            ip = cmd.ExecuteScalar() as string ?? "";
        }
        return Find(h, RegisterPage.ResolveSiteKey(_conn, h, ip));
    }

    /// <summary>
    /// The entry that forbids this job, or null. Updates of a Proxmox guest run as a job of the hypervisor,
    /// so they are also held if the guest is a device of its own and that device is held.
    /// </summary>
    public Entry FindForJob(string host, string action, string packageId) {
        string device;
        return FindForJob(host, action, packageId, out device);
    }

    /// <param name="device">The device that is held: the host itself or a guest on it.</param>
    public Entry FindForJob(string host, string action, string packageId, out string device) {
        device = host;
        if (_hosts.Count + _sites.Count == 0 || !IsUpdateJob(action, packageId)) return null;
        Entry own = Find(host);
        if (own != null) return own;
        var guest = GuestJob.Match((packageId ?? "").Trim().ToLowerInvariant());
        if (!guest.Success) return null;
        foreach (string name in GuestDeviceNames(host, guest.Groups[1].Value, guest.Groups[2].Value)) {
            Entry e = Find(name);
            if (e != null) { device = name; return e; }
        }
        return null;
    }

    private List<string> GuestDeviceNames(string host, string kind, string vmid) {
        var names = new List<string>();
        string sysInfo;
        using (var cmd = new SQLiteCommand("SELECT SysInfo FROM Clients WHERE UPPER(Host) = @h LIMIT 1", _conn)) {
            cmd.Parameters.AddWithValue("@h", (host ?? "").Trim().ToUpperInvariant());
            sysInfo = cmd.ExecuteScalar() as string;
        }
        if (string.IsNullOrWhiteSpace(sysInfo)) return names;
        Dictionary<string, object> sys;
        try { sys = new JavaScriptSerializer { MaxJsonLength = int.MaxValue }.Deserialize<Dictionary<string, object>>(sysInfo); }
        catch { return names; }
        object list;
        if (sys == null || !sys.TryGetValue(kind == "ct" ? "pveLxcApps" : "pveVmApps", out list) || list is string || !(list is System.Collections.IEnumerable)) return names;
        foreach (object item in (System.Collections.IEnumerable)list) {
            var g = item as Dictionary<string, object>;
            object v;
            if (g == null || !g.TryGetValue("vmid", out v) || Convert.ToString(v, CultureInfo.InvariantCulture) != vmid) continue;
            foreach (string key in new[] { "name", "qgaHostname" }) {
                if (!g.TryGetValue(key, out v)) continue;
                string name = (v as string ?? "").Trim().ToUpperInvariant();
                if (name.Length == 0 || names.Contains(name)) continue;
                using (var cmd = new SQLiteCommand("SELECT 1 FROM Clients WHERE UPPER(Host) = @h LIMIT 1", _conn)) {
                    cmd.Parameters.AddWithValue("@h", name);
                    if (cmd.ExecuteScalar() != null) names.Add(name);
                }
            }
        }
        return names;
    }

    /// <summary>State of a device for the dashboard, null if neither the device nor its location has an entry.</summary>
    public Dictionary<string, object> Describe(string host, string siteKey) {
        Entry h, s;
        _hosts.TryGetValue((host ?? "").Trim(), out h);
        _sites.TryGetValue(siteKey ?? "", out s);
        if (h == null && s == null) return null;
        Entry active = Find(host, siteKey);
        return new Dictionary<string, object> {
            { "held", active != null },
            { "by", active != null ? active.Scope : "" },
            { "host", h != null ? h.ToDto() : null },
            { "site", s != null ? s.ToDto() : null }
        };
    }

    public Dictionary<string, object> DescribeSite(string siteKey) {
        Entry s;
        return _sites.TryGetValue(siteKey ?? "", out s) ? s.ToDto() : null;
    }

    public static string FormatDate(string isoDate) {
        DateTime d;
        return DateTime.TryParseExact(isoDate, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out d)
            ? d.ToString("dd.MM.yyyy", CultureInfo.InvariantCulture) : "";
    }

    /// <summary>Why the job is refused, or null if it is allowed.</summary>
    public string RefuseJob(string host, string action, string packageId) {
        string device;
        Entry e = FindForJob(host, action, packageId, out device);
        if (e == null) return null;
        return "Updates für " + device + " sind" + (e.Scope == "site" ? " über den Standort" : "") + " gesperrt: " + e.Reason
            + (e.Until.Length > 0 ? " (bis " + FormatDate(e.Until) + ")" : "");
    }
}
