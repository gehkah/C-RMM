using System;
using System.Text.RegularExpressions;

namespace Crmm;

/// <summary>Site configuration. Everything deployment-specific comes from environment variables.</summary>
public static class AppConfig {
    public static string BaseUrl { get; private set; }
    public static string AuthUrl { get; private set; }
    public static string AuthInternalUrl { get; private set; }
    public static string BrandName { get; private set; }
    public static string WebRoot { get; private set; }
    public static string TemplateRoot { get; private set; }
    public static string TrustedProxyIps { get; private set; }
    public static string RustDeskHost { get; private set; }
    public static string RustDeskKey { get; private set; }
    public static string RustDeskWebSocket { get; private set; }
    public static string RustDeskWebUrl { get; private set; }
    public static string RemoteTicketKey { get; private set; }
    /// <summary>Days a job for software, updates or scans waits for a device that is switched off.</summary>
    public static int JobWaitDays { get; private set; }
    public static string SmtpHost { get; private set; }
    public static int SmtpPort { get; private set; }
    public static string SmtpFrom { get; private set; }
    public static string SmtpFromName { get; private set; }
    public static string SmtpUser { get; private set; }

    public static string[] AuthVerifyEndpoints {
        get { return new string[] { AuthInternalUrl + "/api/authz/auth-request" }; }
    }

    /// <summary>MAIL_LANG=de sends German mails, everything else English ones.</summary>
    public static bool GermanMails { get; private set; }
    public static string Mail(string de, string en) { return GermanMails ? de : en; }

    private static string Env(string name, string fallback = "") {
        string v = (Environment.GetEnvironmentVariable(name) ?? "").Trim();
        return v.Length == 0 ? fallback : v;
    }

    private static string Origin(string name, string value, bool httpsOnly) {
        string v = value.TrimEnd('/');
        if (!Regex.IsMatch(v, httpsOnly ? @"\Ahttps://[A-Za-z0-9.\-]+(:\d+)?\z" : @"\Ahttps?://[A-Za-z0-9.\-]+(:\d+)?\z"))
            throw new InvalidOperationException(name + " must be a plain origin such as https://rmm.example.com");
        return v;
    }

    private static string Checked(string name, string value, string pattern) {
        if (!Regex.IsMatch(value, pattern)) throw new InvalidOperationException(name + " contains unsupported characters.");
        return value;
    }

    public static void Load() {
        BaseUrl = Origin("RMM_BASE_URL", Env("RMM_BASE_URL"), true);
        AuthUrl = Origin("RMM_AUTH_URL", Env("RMM_AUTH_URL"), true);
        AuthInternalUrl = Origin("RMM_AUTH_INTERNAL_URL", Env("RMM_AUTH_INTERNAL_URL", "http://authelia:9091"), false);
        // Embedded into shell, Python, C# and PowerShell sources: keep to a harmless character set.
        BrandName = Checked("RMM_BRAND_NAME", Env("RMM_BRAND_NAME", "C'RMM"), @"\A[\p{L}\p{N} ._'\-]{1,40}\z");
        RustDeskHost = Checked("RMM_RUSTDESK_HOST", Env("RMM_RUSTDESK_HOST"), @"\A[A-Za-z0-9.\-]*\z");
        RustDeskKey = Checked("RMM_RUSTDESK_KEY", Env("RMM_RUSTDESK_KEY"), @"\A[A-Za-z0-9+/=]*\z");
        RustDeskWebSocket = Checked("RMM_RUSTDESK_WEBSOCKET", Env("RMM_RUSTDESK_WEBSOCKET", "N"), @"\A[YN]\z");
        string web = Env("RMM_RUSTDESK_WEB_URL");
        RustDeskWebUrl = web.Length == 0 ? "" : Origin("RMM_RUSTDESK_WEB_URL", web, true);
        RemoteTicketKey = Env("REMOTE_TICKET_KEY");
        if (RustDeskWebUrl.Length > 0 && RemoteTicketKey.Length < 32) throw new InvalidOperationException("REMOTE_TICKET_KEY must have at least 32 characters.");
        WebRoot = Env("RMM_WEBROOT", "/data/webroot");
        TemplateRoot = Env("RMM_TEMPLATES", "/app/templates");
        TrustedProxyIps = Env("RMM_TRUSTED_PROXY_IPS");
        int port, days;
        JobWaitDays = int.TryParse(Env("JOB_WAIT_DAYS", "14"), out days) ? Math.Min(60, Math.Max(1, days)) : 14;
        GermanMails = Env("RMM_MAIL_LANG", "en").StartsWith("de", StringComparison.OrdinalIgnoreCase);
        SmtpHost = Env("RMM_SMTP_HOST", "smtp.example.com");
        SmtpPort = int.TryParse(Env("RMM_SMTP_PORT", "587"), out port) ? port : 587;
        SmtpFrom = Env("RMM_SMTP_FROM", "rmm@example.com");
        SmtpFromName = Env("RMM_SMTP_FROM_NAME", BrandName);
        SmtpUser = Env("RMM_SMTP_USER", SmtpFrom);
    }

    public static string Render(string text) {
        return text
            .Replace("__RMM_BASE_URL__", BaseUrl)
            .Replace("__RMM_BRAND_NAME__", BrandName)
            .Replace("__RMM_RUSTDESK_HOST__", RustDeskHost)
            .Replace("__RMM_RUSTDESK_KEY__", RustDeskKey)
            .Replace("__RMM_RUSTDESK_WEBSOCKET__", RustDeskWebSocket);
    }
}
