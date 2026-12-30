using System.Data.SQLite;
using System.IO;

namespace Crmm;

/// <summary>Creates the core tables of an empty installation. Feature tables and later columns are added by the handlers on first use.</summary>
public static class Database {
    private const string CoreSchema = @"
PRAGMA journal_mode=DELETE;
CREATE TABLE IF NOT EXISTS Clients (
    Host TEXT PRIMARY KEY COLLATE NOCASE, Secret TEXT, Ip TEXT, Timestamp TEXT, Lat REAL, Lon REAL, Location TEXT,
    Actions INTEGER DEFAULT 0, ActionHistory TEXT, SysInfo TEXT, PendingUpdates TEXT,
    RustDeskId TEXT, RustDeskPwd TEXT, CreatedAt TEXT, Approved INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS ClientPackages (
    Host TEXT NOT NULL COLLATE NOCASE, PackageId TEXT NOT NULL COLLATE NOCASE, Version TEXT, PRIMARY KEY (Host, PackageId));
CREATE TABLE IF NOT EXISTS ClientUpdates (
    Host TEXT NOT NULL COLLATE NOCASE, KbId TEXT NOT NULL COLLATE NOCASE, Version TEXT, PRIMARY KEY (Host, KbId));
CREATE TABLE IF NOT EXISTS Jobs (
    Id TEXT PRIMARY KEY, Host TEXT, PackageId TEXT, Version TEXT, Action TEXT, Status TEXT, CreatedAt TEXT,
    StartedAt TEXT DEFAULT '', CompletedAt TEXT, OutputLog TEXT, TriggeredBy TEXT DEFAULT '', TimedOutByServer INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_jobs_host_status ON Jobs(Host, Status);
CREATE TABLE IF NOT EXISTS UpdateHolds (
    Scope TEXT NOT NULL, Target TEXT NOT NULL COLLATE NOCASE, Mode TEXT NOT NULL, Reason TEXT NOT NULL,
    Until TEXT NOT NULL DEFAULT '', SetAt TEXT NOT NULL, SetBy TEXT NOT NULL, PRIMARY KEY (Scope, Target));";

    public static void EnsureCreated() {
        string path = Path.Combine(AppConfig.WebRoot, "App_Data", "rmm.db");
        using (var conn = new SQLiteConnection("Data Source=" + path + ";Version=3;BusyTimeout=20000;Pooling=False;")) {
            conn.Open();
            using (var cmd = new SQLiteCommand(CoreSchema, conn)) cmd.ExecuteNonQuery();
        }
    }
}
