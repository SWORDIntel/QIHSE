using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Qihse.Studio.Server.Middleware;

/// <summary>
/// Temporary legacy Studio bearer gate until the Rust/principal-backed v2 API
/// replaces this surface. Source network address is NEVER authorization.
/// </summary>
public sealed class StudioAuthMiddleware
{
    private readonly RequestDelegate _next;
    private readonly byte[] _expectedHash;

    public StudioAuthMiddleware(RequestDelegate next)
    {
        _next = next;
        var token = Environment.GetEnvironmentVariable("QIHSE_STUDIO_API_TOKEN");
        if (string.IsNullOrWhiteSpace(token) || token.Length < 32)
            throw new InvalidOperationException(
                "QIHSE_STUDIO_API_TOKEN must contain at least 32 characters.");

        _expectedHash = SHA256.HashData(Encoding.UTF8.GetBytes(token));
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var path = context.Request.Path;
        if (!path.StartsWithSegments("/api") && !path.StartsWithSegments("/hub"))
        {
            await _next(context);
            return;
        }

        context.Response.Headers.CacheControl = "no-store";

        // A private-source HTTP connection still exposes a bearer token on the
        // wire. Allow cleartext only for actual loopback traffic (e.g. behind a
        // separately configured TLS-terminating local proxy).
        var remoteIp = context.Connection.RemoteIpAddress;
        if (remoteIp is { IsIPv4MappedToIPv6: true })
            remoteIp = remoteIp.MapToIPv4();
        if (!context.Request.IsHttps &&
            (remoteIp is null || !IPAddress.IsLoopback(remoteIp)))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            context.Response.ContentType = "application/json";
            await context.Response.WriteAsync(
                "{\"error\":\"tls_required\",\"message\":\"Remote Studio API access requires HTTPS.\"}");
            return;
        }

        string? supplied = null;
        var header = context.Request.Headers.Authorization.ToString();

        // Explicit bearer headers for HTTP/SignalR negotiation.
        if (header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            supplied = header.Substring(7);
        }
        else if (HttpMethods.IsGet(context.Request.Method) &&
                 context.WebSockets.IsWebSocketRequest &&
                 string.Equals(path.Value, "/hub/telemetry", StringComparison.OrdinalIgnoreCase) &&
                 context.Request.Query.TryGetValue("access_token", out var query))
        {
            // Browser WebSocket clients cannot set arbitrary authorization
            // headers. Do NOT accept URL tokens on ordinary GET/API requests.
            // Rust v2 will replace this with short-lived scoped stream tickets.
            supplied = query.ToString();
        }

        if (!string.IsNullOrEmpty(supplied) &&
            supplied.Length <= 8192 &&
            CryptographicOperations.FixedTimeEquals(
                _expectedHash, SHA256.HashData(Encoding.UTF8.GetBytes(supplied))))
        {
            await _next(context);
            return;
        }

        // In particular: no LAN/loopback GET and no hub subscription bypass.
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        context.Response.Headers["WWW-Authenticate"] = "Bearer";
        context.Response.ContentType = "application/json";
        await context.Response.WriteAsync(
            "{\"error\":\"unauthorized\",\"message\":\"Valid QIHSE_STUDIO_API_TOKEN bearer token required.\"}");
    }
}
