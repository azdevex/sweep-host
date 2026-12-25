using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Http.Features;
using Org.BouncyCastle.Math.EC.Rfc8032;
using Yarp.ReverseProxy.Forwarder;

// relay-proxy: forwards /p/<url-encoded target> to any address, authorised by a short-lived Ed25519-signed token
// (payload.sig, both base64url; payload = {"kid","exp",...}). Holds public keys only. YARP's direct forwarder does the
// forwarding (headers, streaming both ways, WebSockets); we only decide whether to forward and where.
var keys = LoadKeys();
var statusPort = int.Parse(Environment.GetEnvironmentVariable("STATUS_PORT") ?? "8788");   // loopback only; cloudflared forwards to PROXY_PORT, so this port is not reachable through the tunnel
var b = WebApplication.CreateSlimBuilder(args);
b.WebHost.ConfigureKestrel(o => { o.Limits.MaxRequestBodySize = null; o.ListenLocalhost(int.Parse(Environment.GetEnvironmentVariable("PROXY_PORT") ?? "8787")); o.ListenLocalhost(statusPort); });
b.Logging.ClearProviders();   // never log paths or queries: they can carry the token
b.Services.AddHttpForwarder();
var app = b.Build();
var forwarder = app.Services.GetRequiredService<IHttpForwarder>();
var invoker = new HttpMessageInvoker(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false, AutomaticDecompression = DecompressionMethods.None, UseCookies = false, ActivityHeadersPropagator = null, ConnectTimeout = TimeSpan.FromSeconds(15), PooledConnectionLifetime = TimeSpan.FromMinutes(5) });
var cfg = new ForwarderRequestConfig { ActivityTimeout = TimeSpan.FromHours(2), Version = HttpVersion.Version11, VersionPolicy = HttpVersionPolicy.RequestVersionOrLower };

// Status port (loopback only; the same paths on the tunnel port are a 404): /_inflight for the drain, /_traffic for the heartbeat.
// In-flight = headers in, response not yet fully written; an open WebSocket counts until it closes.
app.Use(async (c, next) =>
{
    if (c.Connection.LocalPort == statusPort)
    {
        if (c.Request.Path == "/_inflight") await c.Response.WriteAsync(Interlocked.Read(ref Program.InFlight).ToString());
        else if (c.Request.Path == "/_traffic") { c.Response.ContentType = "application/json"; await c.Response.WriteAsync(Program.TrafficJson()); }
        else c.Response.StatusCode = 404;
        return;
    }
    Program.NoteInFlight(Interlocked.Increment(ref Program.InFlight));
    try { await next(); } finally { Interlocked.Decrement(ref Program.InFlight); }
});
app.MapGet("/healthz", () => "ok");
app.Map("/p/{**target}", async (HttpContext c) =>
{
    var q = c.Request.Query;
    string? tok = q["relay_sig"].FirstOrDefault();
    var auth = c.Request.Headers.Authorization.ToString();
    if (auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) tok = auth[7..].Trim();
    var sub = CheckSub(tok, keys, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
    if (sub is null) { Interlocked.Increment(ref Program.Rej401); c.Response.StatusCode = 401; return; }
    var use = Usage.GetOrAdd(sub, _ => new long[2]);
    Interlocked.Increment(ref use[0]);                                  // requests by caller: counts only, never a URL

    // The target comes from the raw request target, decoded exactly once: Kestrel has already percent-decoded Request.Path, so decoding that again
    // turned a SAS value's %2B/%2F/%3D into +/ / = (Azure reads + in a query as a space). Whatever follows the first '?' of the raw target is the
    // caller's own query (relay_sig and friends); the target's own query is inside the encoded part and stays byte for byte.
    var rawTarget = c.Features.Get<IHttpRequestFeature>()?.RawTarget ?? (c.Request.Path.Value! + c.Request.QueryString.Value);
    var qi = rawTarget.IndexOf('?');
    var rawPath = qi < 0 ? rawTarget : rawTarget[..qi];
    var rawQuery = qi < 0 ? "" : rawTarget[(qi + 1)..];
    var raw = rawPath.StartsWith("/p/", StringComparison.Ordinal) ? rawPath[3..] : c.Request.Path.Value!.Substring(3);
    var target = Uri.UnescapeDataString(raw.TrimStart('/'));
    var rest = string.Join("&", rawQuery.Split('&', StringSplitOptions.RemoveEmptyEntries).Where(x => !x.StartsWith("relay_sig=")));
    if (rest.Length > 0) target += (target.Contains('?') ? "&" : "?") + rest;
    if (target.StartsWith("ws://", StringComparison.OrdinalIgnoreCase)) target = "http://" + target[5..];
    else if (target.StartsWith("wss://", StringComparison.OrdinalIgnoreCase)) target = "https://" + target[6..];
    if (!Uri.TryCreate(target, UriKind.Absolute, out var uri) || (uri.Scheme != "http" && uri.Scheme != "https")) { Interlocked.Increment(ref Program.Rej400); c.Response.StatusCode = 400; return; }
    await Forward(c, uri, use);
});

// Counts and forwards one authorised request to uri (shared by /p/ and /v/).
async Task Forward(HttpContext c, Uri uri, long[] use)
{
    Interlocked.Increment(ref Program.Fwd);

    // Count the bytes as they flow in each direction (an open WebSocket included), not at the end.
    c.Request.Body = new CountingStream(c.Request.Body, n => Interlocked.Add(ref Program.C2U, n), null);
    c.Response.Body = new CountingStream(c.Response.Body, null, n => { Interlocked.Add(ref Program.U2C, n); Interlocked.Add(ref use[1], n); });
    var up = c.Features.Get<IHttpUpgradeFeature>();
    if (up is { IsUpgradableRequest: true }) c.Features.Set<IHttpUpgradeFeature>(new CountingUpgrade(up, n => Interlocked.Add(ref Program.C2U, n), n => { Interlocked.Add(ref Program.U2C, n); Interlocked.Add(ref use[1], n); }));
    var err = await forwarder.SendAsync(c, uri.GetLeftPart(UriPartial.Authority), invoker, cfg, new TargetTransformer(uri));   // errors answer 502/504 by themselves
    Program.CountStatus(c.Response.StatusCode, err != ForwarderError.None);
}

// /v/<host>/<path>[?<query>]: the verbatim route. Take the raw request target, cut "/v/" by substring, forward the rest byte for byte (https implied;
// an explicit http(s)://, ws(s):// scheme is accepted too). No unescape, no re-encode, no query parsing. The token is the Authorization: Bearer header,
// or relay_sig=<token> as the LAST query parameter, cut off by substring from the final "?relay_sig=" / "&relay_sig=" to the end. Nothing else is touched.
app.Map("/v/{**target}", async (HttpContext c) =>
{
    var rawTarget = c.Features.Get<IHttpRequestFeature>()?.RawTarget ?? "";
    var rest = rawTarget.StartsWith("/v/", StringComparison.Ordinal) ? rawTarget[3..] : "";
    string? tok = null;
    var cut = Math.Max(rest.LastIndexOf("?relay_sig=", StringComparison.Ordinal), rest.LastIndexOf("&relay_sig=", StringComparison.Ordinal));
    if (cut >= 0 && rest.IndexOf('&', cut + 1) < 0)                      // last parameter only
    {
        tok = rest[(cut + "?relay_sig=".Length)..];
        rest = rest[..cut];
    }
    var auth = c.Request.Headers.Authorization.ToString();
    if (auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) tok = auth[7..].Trim();
    var sub = CheckSub(tok, keys, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
    if (sub is null) { Interlocked.Increment(ref Program.Rej401); c.Response.StatusCode = 401; return; }
    var use = Usage.GetOrAdd(sub, _ => new long[2]);
    Interlocked.Increment(ref use[0]);
    string target;
    if (rest.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || rest.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) target = rest;
    else if (rest.StartsWith("wss://", StringComparison.OrdinalIgnoreCase)) target = "https://" + rest[6..];
    else if (rest.StartsWith("ws://", StringComparison.OrdinalIgnoreCase)) target = "http://" + rest[5..];
    else target = "https://" + rest;
    // The upstream Uri is built with path and query canonicalization off: no unescape, no dot-segment removal, no re-encode.
    if (rest.Length == 0 || rest[0] == '/' || rest[0] == '?' || !Uri.TryCreate(target, new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true }, out var uri) || (uri.Scheme != "http" && uri.Scheme != "https")) { Interlocked.Increment(ref Program.Rej400); c.Response.StatusCode = 400; return; }
    await Forward(c, uri, use);
});
var usageFile = Environment.GetEnvironmentVariable("USAGE_FILE");   // cumulative {sub:[requests,bytes]}, rewritten every 5 s; the heartbeat reads it (no HTTP endpoint: the tunnel forwards every path)
if (usageFile is not null) _ = Task.Run(async () => { while (true) { await Task.Delay(5000); try { File.WriteAllText(usageFile + ".tmp", JsonSerializer.Serialize(Usage.ToDictionary(k => k.Key, k => new[] { Interlocked.Read(ref k.Value[0]), Interlocked.Read(ref k.Value[1]) }))); File.Move(usageFile + ".tmp", usageFile, true); } catch { } } });
app.Run();

static Dictionary<string, byte[]> LoadKeys()
{
    // PROXY_KEYS: JSON {"kid":"<base64url 32-byte Ed25519 public key>"}, or PROXY_KEYS_FILE with the same
    var j = Environment.GetEnvironmentVariable("PROXY_KEYS") ?? File.ReadAllText(Environment.GetEnvironmentVariable("PROXY_KEYS_FILE") ?? "keys.json");
    return JsonSerializer.Deserialize<Dictionary<string, string>>(j)!.ToDictionary(k => k.Key, k => B64(k.Value));
}

public static partial class Program
{
    public static long Peak;   // highest in-flight since the last /_traffic read (the heartbeat's beat); each read starts the next interval at the current count
    public static void NoteInFlight(long now) { long p; while (now > (p = Interlocked.Read(ref Peak)) && Interlocked.CompareExchange(ref Peak, now, p) != p) { } }
    public static long TakePeak() => Interlocked.Exchange(ref Peak, Interlocked.Read(ref InFlight));
    public static long InFlight, Fwd, Rej401, Rej400, C2U, U2C, S2xx, S3xx, S4xx, S5xx, F502, F504;
    /// <summary>Counts one forwarded request's answer by class. fromForwarder: the forwarder itself answered (upstream unreachable, timeout) before any upstream response was relayed, so a 502/504 is ours and not the upstream's. 1xx (a WebSocket's 101) is not counted. Counts only.</summary>
    public static void CountStatus(int status, bool fromForwarder)
    {
        if (fromForwarder) { if (status == 504) Interlocked.Increment(ref F504); else if (status == 502) Interlocked.Increment(ref F502); return; }
        if (status >= 200 && status < 300) Interlocked.Increment(ref S2xx);
        else if (status >= 300 && status < 400) Interlocked.Increment(ref S3xx);
        else if (status >= 400 && status < 500) Interlocked.Increment(ref S4xx);
        else if (status >= 500 && status < 600) Interlocked.Increment(ref S5xx);
    }
    // Cumulative traffic counters since the proxy started (the heartbeat sends the difference since its last beat). Counts only: no paths, queries or targets.
    public static string TrafficJson() => $"{{\"fwd\":{Interlocked.Read(ref Fwd)},\"r401\":{Interlocked.Read(ref Rej401)},\"r400\":{Interlocked.Read(ref Rej400)},\"s2xx\":{Interlocked.Read(ref S2xx)},\"s3xx\":{Interlocked.Read(ref S3xx)},\"s4xx\":{Interlocked.Read(ref S4xx)},\"s5xx\":{Interlocked.Read(ref S5xx)},\"f502\":{Interlocked.Read(ref F502)},\"f504\":{Interlocked.Read(ref F504)},\"peak\":{Math.Max(TakePeak(), Interlocked.Read(ref InFlight))},\"c2u\":{Interlocked.Read(ref C2U)},\"u2c\":{Interlocked.Read(ref U2C)},\"inflight\":{Interlocked.Read(ref InFlight)}}}";
    public static byte[] B64(string s) { s = s.Replace('-', '+').Replace('_', '/'); return Convert.FromBase64String(s.PadRight((s.Length + 3) / 4 * 4, '=')); }

    static readonly System.Collections.Concurrent.ConcurrentDictionary<string, byte[]> pubCache = new();   // kid -> public key, parsed once
    public static readonly System.Collections.Concurrent.ConcurrentDictionary<string, long[]> Usage = new();   // sub -> [requests, response bytes]
    public static bool Check(string? tok, Dictionary<string, byte[]> keys, long now) => CheckSub(tok, keys, now) is not null;
    // The token's sub (a safe label, or "(none)") when the token verifies, else null. */
    public static string? CheckSub(string? tok, Dictionary<string, byte[]> keys, long now)
    {
        try
        {
            if (string.IsNullOrEmpty(tok)) return null;
            var parts = tok.Split('.'); if (parts.Length != 2) return null;
            var payload = B64(parts[0]); var sig = B64(parts[1]);
            using var doc = JsonDocument.Parse(payload);
            var kid = doc.RootElement.GetProperty("kid").GetString(); var exp = doc.RootElement.GetProperty("exp").GetInt64();
            if (exp + 60 < now) return null;                                    // ~60 s clock skew
            if (kid is null || !keys.TryGetValue(kid, out var pub)) return null;
            pub = pubCache.GetOrAdd(kid, pub);
            if (sig.Length != 64 || !Ed25519.Verify(sig, 0, pub, 0, payload, 0, payload.Length)) return null;
            var sub = doc.RootElement.TryGetProperty("sub", out var s) && s.ValueKind == JsonValueKind.String ? s.GetString() : null;
            return sub is not null && System.Text.RegularExpressions.Regex.IsMatch(sub, "^[A-Za-z0-9_.:-]{1,64}$") ? sub : "(none)";
        }
        catch { return null; }
    }
}

/// Sends the request to the target URI; Host and Authorization are dropped (the token is ours, the host is the target's).
sealed class TargetTransformer(Uri uri) : HttpTransformer
{
    public override async ValueTask TransformRequestAsync(HttpContext c, HttpRequestMessage req, string destinationPrefix, CancellationToken ct)
    {
        await base.TransformRequestAsync(c, req, destinationPrefix, ct);
        req.RequestUri = uri; req.Headers.Host = null; req.Headers.Remove("Authorization");
    }
}

/// Passes a stream through and reports the byte counts of each read (client to upstream) and write (upstream to client).
sealed class CountingStream(Stream inner, Action<long>? onRead, Action<long>? onWrite) : Stream
{
    public override bool CanRead => inner.CanRead; public override bool CanSeek => false; public override bool CanWrite => inner.CanWrite;
    public override long Length => throw new NotSupportedException(); public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() => inner.Flush(); public override Task FlushAsync(CancellationToken ct) => inner.FlushAsync(ct);
    public override int Read(byte[] buffer, int offset, int count) { var n = inner.Read(buffer, offset, count); if (n > 0) onRead?.Invoke(n); return n; }
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) { var n = await inner.ReadAsync(buffer, ct); if (n > 0) onRead?.Invoke(n); return n; }
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) => ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();
    public override void Write(byte[] buffer, int offset, int count) { inner.Write(buffer, offset, count); onWrite?.Invoke(count); }
    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) { await inner.WriteAsync(buffer, ct); onWrite?.Invoke(buffer.Length); }
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct) => WriteAsync(buffer.AsMemory(offset, count), ct).AsTask();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException(); public override void SetLength(long value) => throw new NotSupportedException();
}

/// Wraps the connection upgrade so the duplex stream of a WebSocket counts its bytes while it is open.
sealed class CountingUpgrade(IHttpUpgradeFeature inner, Action<long> onRead, Action<long> onWrite) : IHttpUpgradeFeature
{
    public bool IsUpgradableRequest => inner.IsUpgradableRequest;
    public async Task<Stream> UpgradeAsync() => new CountingStream(await inner.UpgradeAsync(), onRead, onWrite);
}
