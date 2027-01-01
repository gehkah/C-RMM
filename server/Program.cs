using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using Crmm.Pages;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Crmm;

public static class Program {
    // Files served from the web root. Everything else is a 404: there is no directory-wide static file handler.
    private static readonly Dictionary<string, string> PublicFiles = new Dictionary<string, string>(StringComparer.Ordinal) {
        { "/catalog.json", "application/json; charset=utf-8" },
        { "/rustdesk-client.json", "application/json; charset=utf-8" },
        { "/favicon.ico", "image/x-icon" },
        { "/icon-192.png", "image/png" },
        { "/icon-512.png", "image/png" },
        { "/icon-maskable-512.png", "image/png" },
        { "/apple-touch-icon.png", "image/png" },
        { "/logo.svg", "image/svg+xml" },
        { "/manifest.webmanifest", "application/manifest+json; charset=utf-8" },
        { "/rmm-pwa-sw.js", "text/javascript; charset=utf-8" },
        { "/rmm-lang-en.js", "text/javascript; charset=utf-8" },
        { "/install-windows.ps1", "text/plain; charset=utf-8" },
        { "/ad-rollout.ps1", "text/plain; charset=utf-8" }
    };
    private static readonly Dictionary<string, string> ProtectedFiles = new Dictionary<string, string>(StringComparer.Ordinal) {
        { "/result.html", "text/html; charset=utf-8" },
        { "/catalog.html", "text/html; charset=utf-8" }
    };

    public static void Main(string[] args) {
        if (args.Length == 1 && args[0] == "rustdesk-gateway") { RustDeskGateway.Run(); return; }
        AppConfig.Load();
        LoopbackAuth.GetOrCreateLocalToken();
        DeployTemplates();
        Database.EnsureCreated();
        ThreadPool.SetMinThreads(64, 64); // request handlers are synchronous (SQLite, agent polling)

        var builder = WebApplication.CreateBuilder(args);
        builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);
        builder.WebHost.ConfigureKestrel(o => {
            o.AddServerHeader = false;
            o.Limits.MaxRequestBodySize = 8L * 1024 * 1024;
        });
        var app = builder.Build();

        app.Use(async (ctx, next) => {
            ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
            ctx.Response.Headers["X-Frame-Options"] = "SAMEORIGIN";
            ctx.Response.Headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
            try { await next(); }
            catch (BadHttpRequestException ex) { if (!ctx.Response.HasStarted) ctx.Response.StatusCode = ex.StatusCode; }
            catch (Exception ex) when (!ctx.RequestAborted.IsCancellationRequested) {
                app.Logger.LogError(ex, "Unhandled error in {Path}", ctx.Request.Path);
                if (!ctx.Response.HasStarted) ctx.Response.StatusCode = 500;
            }
        });

        app.MapGet("/healthz", (RequestDelegate)(ctx => ctx.Response.WriteAsync("ok")));
        app.MapGet("/", (RequestDelegate)(ctx => { ctx.Response.Redirect("/result.html"); return Task.CompletedTask; }));
        app.Map("/register.aspx", (RequestDelegate)PageBase.ExecuteAsync<RegisterPage>);
        app.Map("/jobs.aspx", (RequestDelegate)PageBase.ExecuteAsync<JobsPage>);
        foreach (var kv in PublicFiles) app.MapGet(kv.Key, (RequestDelegate)(ctx => SendFile(ctx, kv.Key, kv.Value)));
        foreach (var kv in ProtectedFiles) app.MapGet(kv.Key, (RequestDelegate)(ctx => SendProtectedFile(ctx, kv.Key, kv.Value)));
        app.Lifetime.ApplicationStarted.Register(() => { _ = Task.Run(() => ConnectCveScanner(app.Logger)); });
        app.Run();
    }

    /// <summary>Stores address and token of the bundled CVE scanner once (and again after a token change), so it works without manual setup.</summary>
    private static async Task ConnectCveScanner(ILogger log) {
        string url = Environment.GetEnvironmentVariable("RMM_CVE_URL") ?? "";
        string token = Environment.GetEnvironmentVariable("RMM_CVE_TOKEN") ?? "";
        if (url.Length == 0 || token.Length == 0) return;
        string marker = Path.Combine(AppConfig.WebRoot, "App_Data", "cve_scanner.connected");
        string state = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(url + "|" + token)));
        if (File.Exists(marker) && File.ReadAllText(marker) == state) return;
        try {
            string json = new JavaScriptSerializer().Serialize(new Dictionary<string, object> { { "enabled", "true" }, { "serverUrl", url }, { "apiToken", token } });
            using (var http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) })
            using (var request = new HttpRequestMessage(HttpMethod.Post, "http://127.0.0.1:8080/register.aspx?cve_config_save=1")) {
                request.Content = new StringContent(json, Encoding.UTF8, "application/json");
                request.Headers.Add(LoopbackAuth.HeaderName, LoopbackAuth.GetOrCreateLocalToken());
                using (var resp = await http.SendAsync(request)) {
                    string body = await resp.Content.ReadAsStringAsync();
                    if (resp.IsSuccessStatusCode && body.Contains("\"status\":\"ok\"")) {
                        File.WriteAllText(marker, state);
                        log.LogInformation("CVE scanner connected: {Url}", url);
                    } else log.LogWarning("CVE scanner could not be connected automatically (HTTP {Code})", (int)resp.StatusCode);
                }
            }
        } catch (Exception ex) { log.LogWarning(ex, "CVE scanner could not be connected automatically"); }
    }

    // Defence in depth: the reverse proxy already enforces the login for these paths.
    private static async Task SendProtectedFile(HttpContext ctx, string name, string contentType) {
        var compat = await System.Web.HttpContext.CreateAsync(ctx);
        System.Web.HttpContext.Current = compat;
        string user;
        try { user = JobsPage.ResolveLoginName(compat.Request); }
        finally { System.Web.HttpContext.Current = null; }
        ctx.Response.Headers["Cache-Control"] = "no-store";
        if (string.IsNullOrEmpty(user)) {
            ctx.Response.Redirect(AppConfig.AuthUrl + "/?rd=" + Uri.EscapeDataString(AppConfig.BaseUrl + name));
            return;
        }
        await SendFile(ctx, name, contentType);
    }

    private static async Task SendFile(HttpContext ctx, string name, string contentType) {
        string path = Path.Combine(AppConfig.WebRoot, name.TrimStart('/'));
        if (File.Exists(path)) {
            ctx.Response.ContentType = contentType;
            await ctx.Response.SendFileAsync(path);
        } else if (name == "/result.html") {
            ctx.Response.StatusCode = 503;
            ctx.Response.Headers["Refresh"] = "5";
            await ctx.Response.WriteAsync("The dashboard is being generated, please wait ...");
        } else {
            ctx.Response.StatusCode = 404;
        }
    }

    /// <summary>Renders the agent and web templates with the site configuration into the shared web root.</summary>
    private static void DeployTemplates() {
        Directory.CreateDirectory(Path.Combine(AppConfig.WebRoot, "App_Data"));
        Directory.CreateDirectory(Path.Combine(AppConfig.WebRoot, "History"));
        // The feed volume is mounted read-only at /feed; the handlers expect the packages below App_Data
        string packages = Path.Combine(AppConfig.WebRoot, "App_Data", "Packages");
        if (Directory.Exists("/feed") && !Path.Exists(packages) && new FileInfo(packages).LinkTarget == null)
            Directory.CreateSymbolicLink(packages, "/feed/packages");
        if (!Directory.Exists(AppConfig.TemplateRoot)) return;
        foreach (string src in Directory.EnumerateFiles(AppConfig.TemplateRoot, "*", SearchOption.AllDirectories)) {
            string dst = Path.Combine(AppConfig.WebRoot, Path.GetRelativePath(AppConfig.TemplateRoot, src));
            Directory.CreateDirectory(Path.GetDirectoryName(dst));
            string ext = Path.GetExtension(src);
            if (ext == ".ico" || ext == ".png") File.Copy(src, dst, true);
            else File.WriteAllText(dst, AppConfig.Render(File.ReadAllText(src)), new UTF8Encoding(false));
        }
        SpkBuilder.BuildAll(Path.Combine(AppConfig.WebRoot, "Synology"));
    }
}
