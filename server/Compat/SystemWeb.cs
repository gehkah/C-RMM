// Minimal System.Web surface on top of ASP.NET Core.
// Only what the request handlers in /Pages use is implemented; responses are buffered and sent once the handler returns.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Crmm;
using Core = Microsoft.AspNetCore.Http;

namespace System.Configuration {
    public static class ConfigurationManager {
        public static readonly AppSettingsLookup AppSettings = new AppSettingsLookup();
        public sealed class AppSettingsLookup {
            public string this[string key] {
                get { return key == "TrustedProxyIps" ? AppConfig.TrustedProxyIps : null; }
            }
        }
    }
}

namespace System.Web {
    public sealed class HttpContext {
        private static readonly AsyncLocal<HttpContext> _current = new AsyncLocal<HttpContext>();
        public static HttpContext Current { get { return _current.Value; } set { _current.Value = value; } }

        public HttpRequest Request { get; private set; }
        public HttpResponse Response { get; private set; }
        public HttpServerUtility Server { get; private set; }
        public IDictionary Items { get; private set; }
        public HttpApplicationCompat ApplicationInstance { get; private set; }

        private HttpContext() { }

        public static async Task<HttpContext> CreateAsync(Core.HttpContext core) {
            var body = new MemoryStream();
            await core.Request.Body.CopyToAsync(body);
            body.Position = 0;
            return new HttpContext {
                Request = new HttpRequest(core, body),
                Response = new HttpResponse(),
                Server = new HttpServerUtility(),
                Items = Hashtable.Synchronized(new Hashtable()),
                ApplicationInstance = new HttpApplicationCompat()
            };
        }
    }

    public sealed class HttpApplicationCompat { public void CompleteRequest() { } }

    public sealed class HttpServerUtility {
        public int ScriptTimeout { get; set; } = 1800;

        public string MapPath(string virtualPath) {
            string rel = (virtualPath ?? "").Replace('\\', '/');
            if (rel.StartsWith("~/", StringComparison.Ordinal)) rel = rel.Substring(2);
            string root = Path.GetFullPath(AppConfig.WebRoot);
            string full = Path.GetFullPath(Path.Combine(root, rel.TrimStart('/')));
            if (full != root && !full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.Ordinal))
                throw new UnauthorizedAccessException("Path outside of web root.");
            return full;
        }
    }

    public sealed class HttpCookie {
        public string Name { get; private set; }
        public string Value { get; private set; }
        public HttpCookie(string name, string value) { Name = name; Value = value; }
    }

    public sealed class HttpCookieCollection {
        private readonly Core.IRequestCookieCollection _cookies;
        internal HttpCookieCollection(Core.IRequestCookieCollection cookies) { _cookies = cookies; }
        public HttpCookie this[string name] {
            get { string v; return _cookies.TryGetValue(name, out v) ? new HttpCookie(name, v) : null; }
        }
    }

    public sealed class ServerVariablesCollection {
        private readonly HttpRequest _req;
        internal ServerVariablesCollection(HttpRequest req) { _req = req; }
        public string this[string name] {
            get {
                if (name == "REMOTE_ADDR") return _req.UserHostAddress;
                // AUTH_USER / LOGON_USER only ever came from IIS itself. They must never be derived from a request header.
                if (name.StartsWith("HTTP_", StringComparison.Ordinal)) return _req.Headers[name.Substring(5).Replace('_', '-')];
                return null;
            }
        }
    }

    public sealed class HttpRequest {
        public NameValueCollection QueryString { get; private set; }
        public NameValueCollection Form { get; private set; }
        public NameValueCollection Headers { get; private set; }
        public HttpCookieCollection Cookies { get; private set; }
        public ServerVariablesCollection ServerVariables { get; private set; }
        public Stream InputStream { get; private set; }
        public string HttpMethod { get; private set; }
        public int ContentLength { get; private set; }
        public string ContentType { get; private set; }
        public string RawUrl { get; private set; }
        public Uri Url { get; private set; }
        public string UserAgent { get { return Headers["User-Agent"]; } }
        public string UserHostAddress { get; private set; }

        internal HttpRequest(Core.HttpContext core, MemoryStream body) {
            var r = core.Request;
            IPAddress ip = core.Connection.RemoteIpAddress;
            if (ip != null && ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            UserHostAddress = ip == null ? "" : ip.ToString();
            HttpMethod = r.Method;
            ContentType = r.ContentType ?? "";
            ContentLength = (int)body.Length;
            InputStream = body;
            RawUrl = r.Path.ToUriComponent() + r.QueryString.ToUriComponent();
            Url = new Uri(AppConfig.BaseUrl + RawUrl);
            Headers = new NameValueCollection(StringComparer.OrdinalIgnoreCase);
            foreach (var h in r.Headers) Headers.Add(h.Key, h.Value.ToString());
            Cookies = new HttpCookieCollection(r.Cookies);
            ServerVariables = new ServerVariablesCollection(this);
            QueryString = HttpUtility.ParseQueryString(r.QueryString.HasValue ? r.QueryString.Value : "");
            Form = ContentType.StartsWith("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase)
                ? HttpUtility.ParseQueryString(Encoding.UTF8.GetString(body.GetBuffer(), 0, (int)body.Length))
                : new NameValueCollection();
        }

        public string this[string key] {
            get { return QueryString[key] ?? Form[key]; }
        }
    }

    public sealed class HttpResponse {
        private readonly MemoryStream _buffer = new MemoryStream();

        public sealed class HeaderCollection {
            internal readonly List<KeyValuePair<string, string>> List = new List<KeyValuePair<string, string>>();
            public void Add(string name, string value) { List.Add(new KeyValuePair<string, string>(name, value)); }
        }

        public HeaderCollection Headers { get; } = new HeaderCollection();
        public int StatusCode { get; set; } = 200;
        public string ContentType { get; set; } = "text/html; charset=utf-8";
        public Encoding ContentEncoding { get; set; } = new UTF8Encoding(false);
        public bool TrySkipIisCustomErrors { get; set; }

        public void Write(string s) {
            if (string.IsNullOrEmpty(s)) return;
            byte[] b = Encoding.UTF8.GetBytes(s);
            lock (_buffer) _buffer.Write(b, 0, b.Length);
        }
        public void BinaryWrite(byte[] b) { lock (_buffer) _buffer.Write(b, 0, b.Length); }
        public void Clear() { lock (_buffer) _buffer.SetLength(0); }
        public void AddHeader(string name, string value) { Headers.Add(name, value); }
        public void AppendHeader(string name, string value) { Headers.Add(name, value); }
        public void Redirect(string url, bool endResponse) { StatusCode = 302; AddHeader("Location", url); }

        internal async Task SendAsync(Core.HttpContext core) {
            byte[] body;
            lock (_buffer) body = _buffer.ToArray();
            var r = core.Response;
            r.StatusCode = StatusCode;
            r.ContentType = ContentType;
            foreach (var h in Headers.List) {
                if (h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)) continue;
                // Never let a value taken from request data split the header.
                string v = h.Value == null ? "" : h.Value.Replace("\r", "").Replace("\n", "");
                if (h.Key.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase)) Core.HeaderDictionaryExtensions.Append(r.Headers, h.Key, v);
                else r.Headers[h.Key] = v;
            }
            r.ContentLength = body.Length;
            if (body.Length > 0 && !Core.HttpMethods.IsHead(core.Request.Method)) await r.Body.WriteAsync(body, 0, body.Length);
        }
    }
}

namespace Crmm {
    using System.Web;

    public abstract class PageBase {
        protected HttpContext Context { get { return HttpContext.Current; } }
        protected HttpRequest Request { get { return HttpContext.Current.Request; } }
        protected HttpResponse Response { get { return HttpContext.Current.Response; } }
        protected HttpServerUtility Server { get { return HttpContext.Current.Server; } }
        public abstract void Run();

        public static async Task ExecuteAsync<T>(Core.HttpContext core) where T : PageBase, new() {
            var ctx = await HttpContext.CreateAsync(core);
            HttpContext.Current = ctx;
            try { new T().Run(); }
            finally { HttpContext.Current = null; }
            await ctx.Response.SendAsync(core);
        }
    }
}
