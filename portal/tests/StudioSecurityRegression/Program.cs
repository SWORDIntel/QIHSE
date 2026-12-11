using System.Net;
using System.Reflection;
using Qihse.Studio.Server.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Qihse.Studio.Server.Middleware;

// No external test packages: this probes actual ASP.NET Core middleware on
// synthetic HTTP requests, including the AGENTS.md invariant-3 read gate.
const string token = "qihse-studio-test-token-32characters-1234567890";
Environment.SetEnvironmentVariable("QIHSE_STUDIO_API_TOKEN", token);
int assertions = 0;

async Task<(int Status, int NextCalls, string Body)> Probe(
    string path, string method, string source, bool https,
    string? auth = null, string? query = null)
{
    int nextCalls = 0;
    var middleware = new StudioAuthMiddleware(ctx =>
    {
        ++nextCalls;
        ctx.Response.StatusCode = StatusCodes.Status200OK;
        return Task.CompletedTask;
    });
    var http = new DefaultHttpContext();
    http.Connection.RemoteIpAddress = IPAddress.Parse(source);
    http.Request.Scheme = https ? "https" : "http";
    http.Request.Path = path;
    http.Request.Method = method;
    http.Response.Body = new MemoryStream();
    if (auth is not null) http.Request.Headers.Authorization = auth;
    if (query is not null) http.Request.QueryString = QueryString.Create("access_token", query);
    await middleware.InvokeAsync(http);
    http.Response.Body.Position = 0;
    using var reader = new StreamReader(http.Response.Body);
    return (http.Response.StatusCode, nextCalls, await reader.ReadToEndAsync());
}
void Check(bool ok, string name)
{
    if (!ok) throw new Exception($"FAIL {name}");
    ++assertions;
    Console.WriteLine($"PASS {name}");
}

var noTokenLan = await Probe("/api/telemetry/snapshot", "GET", "192.168.1.50", true);
Check(noTokenLan.Status == 401 && noTokenLan.NextCalls == 0 &&
      !noTokenLan.Body.Contains("protected-test-marker"), "LAN telemetry GET without bearer denied");

var noTokenLocal = await Probe("/api/cluster/slots", "GET", "127.0.0.1", false);
Check(noTokenLocal.Status == 401 && noTokenLocal.NextCalls == 0, "loopback GET without bearer denied");

var noTokenHub = await Probe("/hub/telemetry", "GET", "10.20.30.40", true);
Check(noTokenHub.Status == 401 && noTokenHub.NextCalls == 0, "hub GET without bearer denied");

var noTokenHubPost = await Probe("/hub/telemetry/negotiate", "POST", "127.0.0.1", false);
Check(noTokenHubPost.Status == 401 && noTokenHubPost.NextCalls == 0, "hub negotiate requires bearer");

var fakeQuery = await Probe("/api/telemetry/snapshot", "GET", "127.0.0.1", false, query: token);
Check(fakeQuery.Status == 401 && fakeQuery.NextCalls == 0, "API URL query token denied");

var hubQuery = await Probe("/hub/telemetry", "GET", "127.0.0.1", false, query: token);
Check(hubQuery.Status == 401 && hubQuery.NextCalls == 0, "non-WebSocket hub query token denied");

var wrong = await Probe("/api/telemetry/snapshot", "GET", "127.0.0.1", false,
    auth: "Bearer wrong");
Check(wrong.Status == 401 && wrong.NextCalls == 0, "invalid bearer denied");

var validLocal = await Probe("/api/telemetry/snapshot", "GET", "::1", false,
    auth: $"Bearer {token}");
Check(validLocal.Status == 200 && validLocal.NextCalls == 1, "loopback authenticated GET accepted");

var nonTls = await Probe("/api/telemetry/snapshot", "GET", "192.168.1.55", false,
    auth: $"Bearer {token}");
Check(nonTls.Status == 403 && nonTls.NextCalls == 0, "LAN plaintext bearer rejected");

var validTls = await Probe("/api/vector/search", "POST", "192.168.1.55", true,
    auth: $"Bearer {token}");
Check(validTls.Status == 200 && validTls.NextCalls == 1, "TLS authenticated request reaches controller");

var anonymousStatic = await Probe("/index.html", "GET", "127.0.0.1", false);
Check(anonymousStatic.Status == 200 && anonymousStatic.NextCalls == 1,
    "public static shell unchanged (no classified data)");

int lanForwarded = 0;
var config = new ConfigurationBuilder()
    .AddInMemoryCollection(new Dictionary<string, string?> {
        ["Studio:LanOnly"] = "true",
        ["Studio:InventoryDirectory"] = Path.Combine(Path.GetTempPath(),
            "qihse-studio-empty-" + Guid.NewGuid().ToString("N")),
    })
    .Build();
var lanOnly = new LanOnlyMiddleware(ctx =>
{
    ++lanForwarded;
    ctx.Response.StatusCode = 200;
    return Task.CompletedTask;
}, NullLogger<LanOnlyMiddleware>.Instance, config);
var remote = new DefaultHttpContext();
remote.Connection.RemoteIpAddress = IPAddress.Parse("8.8.8.8");
remote.Response.Body = new MemoryStream();
await lanOnly.InvokeAsync(remote);
Check(remote.Response.StatusCode == 403 && lanForwarded == 0,
    "public source rejected by outer LAN middleware");

bool missingSecretFails = false;
Environment.SetEnvironmentVariable("QIHSE_STUDIO_API_TOKEN", "short");
try { _ = new StudioAuthMiddleware(_ => Task.CompletedTask); }
catch (InvalidOperationException) { missingSecretFails = true; }
Check(missingSecretFails, "invalid bootstrap token fails closed");

// The C# RESP client is not a QKP/mTLS transport. Never send a bearer or
// cluster password to an arbitrary private-LAN host, and never downgrade
// to unauthenticated RESP just because an endpoint accepts PING.
var allowedMethod = typeof(QihseRespClient).GetMethod(
    "IsAllowedClusterNetwork", BindingFlags.NonPublic | BindingFlags.Static);
Check(allowedMethod is not null, "legacy RESP policy exists");
bool Allowed(string address) => (bool)allowedMethod!.Invoke(
    null, new object[] { IPAddress.Parse(address) })!;
Check(Allowed("127.0.0.1") && Allowed("::1"), "legacy RESP allows only true loopback");
Check(!Allowed("192.168.1.55") && !Allowed("10.0.0.2") &&
      !Allowed("172.16.0.2") && !Allowed("8.8.8.8"),
      "legacy RESP refuses every remote plaintext credential destination");
using (var noAuthClient = new QihseRespClient("127.0.0.1", 7100))
{
    Check(!await noAuthClient.ConnectAsync(), "no anonymous RESP connection on missing credential");
}

// Model/service cold-start telemetry must not synthesize values from hostnames
// or from a merely configured (possibly offline) cluster endpoint.
// Supply a private, nonexistent inventory root and dummy credentials so this
// fixture never reads the actual host's /etc/qihse/codex-export.env or fleet.
var oldClusterPassword = Environment.GetEnvironmentVariable("QIHSE_CLUSTER_PASSWORD");
var oldClusterHost = Environment.GetEnvironmentVariable("QIHSE_CLUSTER_HOST");
try
{
    Environment.SetEnvironmentVariable("QIHSE_CLUSTER_PASSWORD", "test-fixture-only-not-a-real-credential");
    Environment.SetEnvironmentVariable("QIHSE_CLUSTER_HOST", "127.0.0.1");
    using var mesh = new ClusterMeshService(
        null!, NullLogger<ClusterMeshService>.Instance, config);
    var snapshot = mesh.LatestFrame;
    Check(snapshot.Qps is null && snapshot.LatencyP50Us is null &&
          snapshot.LatencyP95Us is null && snapshot.LatencyP99Us is null &&
          snapshot.ActiveVectors is null && snapshot.TotalOperations is null &&
          snapshot.ActiveSlots is null, "cold-start fleet measurements are unknown, never fabricated");
    Check(snapshot.ClusterState == "UNAVAILABLE" &&
          snapshot.Nodes.All(n => n.MemoryBytes is null && n.Qps is null &&
                                  n.PingMs is null),
          "configured inventory never claims live QIHSE metrics");
}
finally
{
    Environment.SetEnvironmentVariable("QIHSE_CLUSTER_PASSWORD", oldClusterPassword);
    Environment.SetEnvironmentVariable("QIHSE_CLUSTER_HOST", oldClusterHost);
}

Console.WriteLine($"Studio auth regression passed: {assertions} assertions");
