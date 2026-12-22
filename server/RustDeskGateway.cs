using System;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Crmm;

/// <summary>
/// Lets RustDesk devices register over WebSocket (port 443). The free RustDesk server accepts registrations only over UDP and
/// answers NOT_SUPPORT otherwise. This gateway keeps one WebSocket per device and represents the device towards the server with
/// an own UDP socket. All other connections (incoming remote control, relay answers) are passed on unchanged.
/// Shares the network of the RustDesk server (rustdesk-net): dotnet Crmm.dll rustdesk-gateway
/// </summary>
public static class RustDeskGateway {
    // Field numbers in RendezvousMessage (rendezvous.proto of RustDesk)
    private const int RegisterPeer = 6, RegisterPeerResponse = 7, PunchHole = 9, FetchLocalAddr = 12, RegisterPk = 15, RegisterPkResponse = 16, RequestRelay = 18;
    private const int MaxMessage = 64 * 1024;
    private static readonly IPEndPoint Server = new IPEndPoint(IPAddress.Loopback, 21116);
    private static int devices;

    public static void Run() {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => { k.ListenAnyIP(21120); k.AddServerHeader = false; k.Limits.MaxConcurrentUpgradedConnections = 20000; });
        var app = builder.Build();
        app.UseWebSockets(new WebSocketOptions { KeepAliveInterval = TimeSpan.Zero });   // RustDesk has its own heartbeat
        app.Run(Handle);
        Console.WriteLine("[gateway] ready");
        app.Run();
    }

    private static async Task Handle(HttpContext context) {
        if (!context.WebSockets.IsWebSocketRequest) { context.Response.StatusCode = 400; return; }
        using var client = await context.WebSockets.AcceptWebSocketAsync();
        try {
            using var start = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
            start.CancelAfter(30000);
            byte[] first = await Receive(client, start.Token);
            if (first == null) return;
            if (DeviceId(first) != null) await Device(client, first, context.Request.Headers["X-Real-IP"].ToString(), context.RequestAborted);
            else await PassOn(client, first, context.RequestAborted);
        } catch (Exception e) when (e is WebSocketException || e is OperationCanceledException || e is SocketException || e is System.IO.IOException) {
        } finally {
            try {
                using var t = new CancellationTokenSource(2000);
                if (client.State == WebSocketState.Open || client.State == WebSocketState.CloseReceived) await client.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, null, t.Token);
            } catch (Exception) { client.Abort(); }
        }
    }

    private static async Task Device(WebSocket client, byte[] registration, string ip, CancellationToken aborted) {
        using var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        // The server limits registrations per address. One loopback address per public address keeps these limits meaningful.
        byte[] h = SHA256.HashData(Encoding.UTF8.GetBytes(ip));
        udp.Bind(new IPEndPoint(new IPAddress(new byte[] { 127, (byte)(1 + h[0] % 254), h[1], (byte)(1 + h[2] % 254) }), 0));
        udp.Connect(Server);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(aborted);
        var sending = new SemaphoreSlim(1, 1);
        string id = DeviceId(registration);
        // accepted: the server confirmed ID and key of this connection. Before that nothing is sent on behalf of the device,
        // the server would otherwise assign the ID to it without checking. online: the server has it in memory.
        bool accepted = false, online = false;
        long lastHeard = Environment.TickCount64, lastRegistration = lastHeard;

        async Task ToClient(byte[] data) {
            await sending.WaitAsync(stop.Token);
            try { await client.SendAsync(data, WebSocketMessageType.Binary, true, stop.Token); } finally { sending.Release(); }
        }
        async Task ToServer(byte[] data) {
            try { await udp.SendAsync(data, SocketFlags.None, stop.Token); } catch (SocketException) { }   // server is restarting
        }
        async Task FromClient() {
            while (true) {
                byte[] m = await Receive(client, stop.Token);
                if (m == null) return;
                lastHeard = Environment.TickCount64;
                // The server trusts local senders, therefore nothing but a registration may get there
                string newId = DeviceId(m);
                if (newId == null || lastHeard - lastRegistration < 500) continue;
                registration = m; id = newId; lastRegistration = lastHeard; accepted = false;
                await ToServer(m);
            }
        }
        async Task FromServer() {
            var buffer = new byte[MaxMessage];
            while (true) {
                int n;
                try { n = await udp.ReceiveAsync(buffer, SocketFlags.None, stop.Token); }
                catch (SocketException) { await Task.Delay(1000, stop.Token); continue; }
                byte[] m = buffer.AsSpan(0, n).ToArray();
                if (!Single(m, out int field, out int at)) continue;
                switch (field) {
                    case RegisterPeerResponse:
                        if (accepted && Number(m, at, 2) == 1) { online = false; await ToServer(registration); }   // the server does not know the device (any more)
                        break;
                    case RegisterPkResponse:
                        bool ok = Number(m, at, 1) == 0;
                        if (ok && !online) Console.WriteLine($"[gateway] {id} online ({ip})");
                        accepted = online = ok;
                        await ToClient(m);
                        break;
                    case PunchHole: case FetchLocalAddr: case RequestRelay:
                        await ToClient(m);
                        break;
                }
            }
        }
        async Task Heartbeat() {
            while (Environment.TickCount64 - lastHeard < 90000) {
                await Task.Delay(10000, stop.Token);
                if (accepted) await ToServer(online ? PeerMessage(id) : registration);   // without it the device is offline after 30 seconds
                await ToClient(Array.Empty<byte>());   // the client answers with the same
            }
        }

        Interlocked.Increment(ref devices);
        try {
            await ToServer(registration);
            var tasks = new[] { FromClient(), FromServer(), Heartbeat() };
            await Task.WhenAny(tasks);
            stop.Cancel();
            try { await Task.WhenAll(tasks); } catch (Exception) { }
        } finally {
            Console.WriteLine($"[gateway] {id} disconnected, {Interlocked.Decrement(ref devices)} devices connected");
        }
    }

    private static async Task PassOn(WebSocket client, byte[] first, CancellationToken aborted) {
        using var server = new ClientWebSocket();
        server.Options.KeepAliveInterval = TimeSpan.Zero;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(aborted);
        // Without X-Real-IP: the server would use address:0 as key and mix up two technicians behind the same address
        await server.ConnectAsync(new Uri("ws://127.0.0.1:21118"), stop.Token);
        await server.SendAsync(first, WebSocketMessageType.Binary, true, stop.Token);
        async Task Pump(WebSocket from, WebSocket to) {
            while (await Receive(from, stop.Token) is byte[] m) await to.SendAsync(m, WebSocketMessageType.Binary, true, stop.Token);
        }
        var a = Pump(client, server); var b = Pump(server, client);
        await Task.WhenAny(a, b);
        stop.CancelAfter(1000);
        try { await Task.WhenAll(a, b); } catch (Exception) { }
    }

    /// <summary>Next complete message, null when the connection was closed.</summary>
    private static async Task<byte[]> Receive(WebSocket socket, CancellationToken cancel) {
        var buffer = new byte[4096]; int n = 0;
        while (true) {
            if (n == buffer.Length) { if (n >= MaxMessage) return null; Array.Resize(ref buffer, n * 2); }
            var r = await socket.ReceiveAsync(buffer.AsMemory(n), cancel);
            if (r.MessageType == WebSocketMessageType.Close) return null;
            n += r.Count;
            if (r.EndOfMessage) { Array.Resize(ref buffer, n); return buffer; }
        }
    }

    // --- The few protobuf functions needed here ---

    private static bool Varint(byte[] m, ref int at, out ulong value) {
        value = 0;
        for (int shift = 0; shift < 64 && at < m.Length; shift += 7) {
            byte b = m[at++]; value |= (ulong)(b & 127) << shift;
            if (b < 128) return true;
        }
        return false;
    }

    /// <summary>True if the message consists of exactly one embedded message; at = its first byte.</summary>
    private static bool Single(byte[] m, out int field, out int at) {
        at = 0; field = 0;
        if (!Varint(m, ref at, out ulong tag) || (tag & 7) != 2 || !Varint(m, ref at, out ulong length) || length != (ulong)(m.Length - at)) return false;
        field = (int)(tag >> 3);
        return true;
    }

    /// <summary>Looks for a field; number = its value or length, start = first byte of a text.</summary>
    private static bool Find(byte[] m, int at, int wanted, out ulong number, out int start) {
        number = 0; start = 0;
        while (at < m.Length) {
            if (!Varint(m, ref at, out ulong tag) || !Varint(m, ref at, out ulong v)) return false;   // these messages contain only numbers and texts
            bool text = (tag & 7) == 2;
            if (!text && (tag & 7) != 0 || text && v > (ulong)(m.Length - at)) return false;
            if ((int)(tag >> 3) == wanted) { number = v; start = at; return true; }
            if (text) at += (int)v;
        }
        return false;
    }

    private static ulong Number(byte[] m, int at, int field) { return Find(m, at, field, out ulong v, out _) ? v : 0; }

    /// <summary>The ID if the message is a registration, otherwise null.</summary>
    private static string DeviceId(byte[] m) {
        if (!Single(m, out int field, out int at) || field != RegisterPk || !Find(m, at, 1, out ulong length, out int start) || length < 1 || length > 100) return null;
        string id = Encoding.UTF8.GetString(m, start, (int)length);
        foreach (char c in id) if (!char.IsAsciiLetterOrDigit(c) && c != '_' && c != '-') return null;
        return id;
    }

    private static byte[] PeerMessage(string id) {
        byte[] text = Encoding.ASCII.GetBytes(id);
        // serial = highest value: no list of other servers wanted
        byte[] serial = { 16, 255, 255, 255, 255, 7 };
        var m = new byte[4 + text.Length + serial.Length];
        m[0] = RegisterPeer << 3 | 2; m[1] = (byte)(m.Length - 2); m[2] = 10; m[3] = (byte)text.Length;
        text.CopyTo(m, 4); serial.CopyTo(m, 4 + text.Length);
        return m;
    }
}
