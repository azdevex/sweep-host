using System.Text.Json;
using Org.BouncyCastle.Math.EC.Rfc8032;

// relay-proxy: forwards /p/<url-encoded target> to any address, authorised by a short-lived Ed25519-signed token
// (payload.sig, both base64url; payload = {"kid","exp",...}). Holds public keys only. Bodies stream both ways.
var keys = LoadKeys();
var statusPort = int.Parse(Environment.GetEnvironmentVariable("STATUS_PORT") ?? "8788");   // loopback only; cloudflared forwards to PROXY_PORT, so this port is not reachable through the tunnel
var b = WebApplication.CreateSlimBuilder(args);
b.WebHost.ConfigureKestrel(o => { o.Limits.MaxRequestBodySize = null; o.ListenLocalhost(int.Parse(Environment.GetEnvironmentVariable("PROXY_PORT") ?? "8787")); o.ListenLocalhost(statusPort); });
b.Logging.ClearProviders();   // never log paths or queries: they can carry the token
var app = b.Build();
var http = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, AutomaticDecompression = System.Net.DecompressionMethods.None, UseCookies = false, PooledConnectionLifetime = TimeSpan.FromMinutes(5) }) { Timeout = Timeout.InfiniteTimeSpan };
string[] hop = { "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te", "trailer", "host", "authorization" };

// In-flight requests (headers in, response not yet fully written): the drain waits for this to reach 0. Asked on the status port only; the same path on the tunnel port is a 404.
app.Use(async (c, next) =>
{
    if (c.Connection.LocalPort == statusPort) { if (c.Request.Path == "/_inflight") await c.Response.WriteAsync(Interlocked.Read(ref Program.InFlight).ToString()); else c.Response.StatusCode = 404; return; }
    Interlocked.Increment(ref Program.InFlight);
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
    if (sub is null) { c.Response.StatusCode = 401; return; }
    var use = Usage.GetOrAdd(sub, _ => new long[2]);
    Interlocked.Increment(ref use[0]);                                  // requests by caller: counts only, never a URL

    var raw = c.Request.Path.Value!.Substring(3);                       // after "/p/"
    var target = Uri.UnescapeDataString(raw.TrimStart('/'));
    var rest = string.Join("&", c.Request.QueryString.Value?.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries).Where(x => !x.StartsWith("relay_sig=")) ?? Array.Empty<string>());
    if (rest.Length > 0) target += (target.Contains('?') ? "&" : "?") + rest;
    if (!Uri.TryCreate(target, UriKind.Absolute, out var uri) || (uri.Scheme != "http" && uri.Scheme != "https")) { c.Response.StatusCode = 400; return; }

    using var req = new HttpRequestMessage(new HttpMethod(c.Request.Method), uri);
    if (c.Request.ContentLength > 0 || c.Request.Headers.ContainsKey("Transfer-Encoding")) req.Content = new StreamContent(c.Request.Body);
    foreach (var h in c.Request.Headers)
    {
        if (hop.Contains(h.Key.ToLowerInvariant())) continue;
        if (!req.Headers.TryAddWithoutValidation(h.Key, h.Value.ToArray())) req.Content?.Headers.TryAddWithoutValidation(h.Key, h.Value.ToArray());
    }
    HttpResponseMessage res;
    try { res = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, c.RequestAborted); }
    catch (Exception) when (!c.RequestAborted.IsCancellationRequested) { c.Response.StatusCode = 502; return; }
    using (res)
    {
        c.Response.StatusCode = (int)res.StatusCode;
        foreach (var h in res.Headers.Concat(res.Content.Headers)) if (!hop.Contains(h.Key.ToLowerInvariant())) c.Response.Headers[h.Key] = h.Value.ToArray();
        await using var src = await res.Content.ReadAsStreamAsync(c.RequestAborted);
        var buf = new byte[81920]; int n;
        try { while ((n = await src.ReadAsync(buf, c.RequestAborted)) > 0) { await c.Response.Body.WriteAsync(buf.AsMemory(0, n), c.RequestAborted); Interlocked.Add(ref use[1], n); } }
        catch (OperationCanceledException) { }                          // client left: the bytes already sent stay counted
    }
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
    public static long InFlight;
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
