using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.SignalR;
using Qihse.Studio.Server.Hubs;
using Qihse.Studio.Server.Models;

namespace Qihse.Studio.Server.Services;

public class ClusterMeshService : BackgroundService
{
    private readonly IHubContext<TelemetryHub> _hubContext;
    private readonly ILogger<ClusterMeshService> _logger;
    private readonly IConfiguration _configuration;
    private List<QihseNodeConfig> _configuredNodes = new();
    private readonly Dictionary<string, QihseRespClient> _clients = new();
    private readonly Dictionary<string, (string Status, double Ping, DateTime LastChecked)> _remoteProbeCache = new();
    private TelemetryFrame _latestFrame;
    private readonly object _stateLock = new();
    private string _clusterPassword = string.Empty;
    private string _seedHost = "127.0.0.1";
    private int _seedPort = 7100;
    private static readonly Dictionary<string, string> _ipHostCache = new();

    public TelemetryFrame LatestFrame
    {
        get
        {
            lock (_stateLock) return _latestFrame;
        }
    }

    public record QihseNodeConfig(
        string Id,
        string Name,
        string Cluster,
        string ClusterType,
        string ConnectHost,
        string DisplayHost,
        int Port,
        string Role,
        string Architecture,
        List<string> Capabilities,
        string ShardSlots,
        string NetworkTier
    );

    public ClusterMeshService(IHubContext<TelemetryHub> hubContext, ILogger<ClusterMeshService> logger, IConfiguration config)
    {
        _hubContext = hubContext;
        _logger = logger;
        _configuration = config;

        LoadClusterCredentials();
        InitializeBaselineNodes();
        _latestFrame = BuildInitialFrame();
    }

    private void LoadClusterCredentials()
    {
        // 1. Check environment variables
        _clusterPassword = Environment.GetEnvironmentVariable("QIHSE_CLUSTER_PASSWORD") ?? string.Empty;
        var envHost = Environment.GetEnvironmentVariable("QIHSE_CLUSTER_HOST");
        if (!string.IsNullOrEmpty(envHost)) _seedHost = envHost;

        var envPort = Environment.GetEnvironmentVariable("QIHSE_CLUSTER_PORT");
        if (!string.IsNullOrEmpty(envPort) && int.TryParse(envPort, out int p)) _seedPort = p;

        // 2. Fallback to /etc/qihse/codex-export.env if available
        if (string.IsNullOrEmpty(_clusterPassword) && File.Exists("/etc/qihse/codex-export.env"))
        {
            try
            {
                var lines = File.ReadAllLines("/etc/qihse/codex-export.env");
                foreach (var line in lines)
                {
                    var trimmed = line.Trim();
                    if (trimmed.StartsWith("QIHSE_AUTH_PASSWORD="))
                        _clusterPassword = trimmed.Substring("QIHSE_AUTH_PASSWORD=".Length).Trim('"', '\'');
                    else if (trimmed.StartsWith("QIHSE_RESP_HOST=") && string.IsNullOrEmpty(envHost))
                        _seedHost = trimmed.Substring("QIHSE_RESP_HOST=".Length).Trim('"', '\'');
                    else if (trimmed.StartsWith("QIHSE_RESP_PORT=") && string.IsNullOrEmpty(envPort) && int.TryParse(trimmed.Substring("QIHSE_RESP_PORT=".Length).Trim('"', '\''), out int filePort))
                        _seedPort = filePort;
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Could not read /etc/qihse/codex-export.env");
            }
        }

        // 3. No embedded fallback: an unassigned password stays empty and
        // cluster AUTH fails visibly rather than using a published default.
        if (string.IsNullOrEmpty(_clusterPassword))
        {
            _logger.LogWarning("No cluster password configured (QIHSE_CLUSTER_PASSWORD); cluster AUTH will fail");
        }
    }

    private static (string Architecture, List<string> Capabilities) DetectLocalHardware()
    {
        string arch = "x86_64 Sovereign Node";
        var caps = new List<string>();

        try
        {
            if (File.Exists("/proc/cpuinfo"))
            {
                var text = File.ReadAllText("/proc/cpuinfo");
                var matchModel = Regex.Match(text, @"model name\s*:\s*(.+)");
                if (matchModel.Success)
                {
                    arch = matchModel.Groups[1].Value.Trim();
                }

                var matchFlags = Regex.Match(text, @"flags\s*:\s*(.+)");
                if (matchFlags.Success)
                {
                    var flagSet = matchFlags.Groups[1].Value.Split(' ', StringSplitOptions.RemoveEmptyEntries).ToHashSet();
                    if (flagSet.Contains("avx512f") || flagSet.Contains("avx512_vnni")) caps.Add("AVX-512");
                    if (flagSet.Contains("avx2")) caps.Add("AVX2");
                    else if (flagSet.Contains("avx")) caps.Add("AVX");
                    if (flagSet.Contains("fma")) caps.Add("FMA3");
                    if (flagSet.Contains("f16c")) caps.Add("F16C");
                    if (flagSet.Contains("aes")) caps.Add("AES-NI");
                    if (flagSet.Contains("pclmulqdq")) caps.Add("PCLMUL (Hardware CRC16)");
                    if (flagSet.Contains("popcnt")) caps.Add("POPCNT");
                    if (flagSet.Contains("sha_ni")) caps.Add("SHA-NI");
                    if (flagSet.Contains("fsgsbase")) caps.Add("FSGSBASE");
                    if (flagSet.Contains("cx16")) caps.Add("CX16");
                    if (flagSet.Contains("rtm") || flagSet.Contains("hle")) caps.Add("TSX");
                    if (flagSet.Contains("rdseed")) caps.Add("RDSEED");
                    if (flagSet.Contains("adx")) caps.Add("ADX");
                }
            }
        }
        catch { }

        if (caps.Count == 0)
        {
            caps = new List<string> { "AVX", "AES-NI", "PCLMUL (Hardware CRC16)", "POPCNT", "FSGSBASE", "CX16" };
        }

        return (arch, caps);
    }

    private static async Task<string> ResolveMachineNameAsync(string host, bool isMyself)
    {
        if (isMyself || host == "127.0.0.1" || host == "localhost")
        {
            return Environment.MachineName.ToLowerInvariant();
        }

        if (_ipHostCache.TryGetValue(host, out var cached))
            return cached;

        // 1. Dynamic reverse DNS lookup
        try
        {
            if (IPAddress.TryParse(host, out var ip))
            {
                var entry = await Dns.GetHostEntryAsync(ip);
                if (!string.IsNullOrEmpty(entry.HostName) && entry.HostName != host)
                {
                    var clean = CleanHostName(entry.HostName);
                    if (!string.IsNullOrEmpty(clean))
                    {
                        _ipHostCache[host] = clean;
                        return clean;
                    }
                }
            }
        }
        catch { }

        // 2. Parse /etc/hosts for static LAN mappings
        try
        {
            if (File.Exists("/etc/hosts"))
            {
                var lines = await File.ReadAllLinesAsync("/etc/hosts");
                foreach (var line in lines)
                {
                    var trimmed = line.Trim();
                    if (trimmed.StartsWith("#") || string.IsNullOrWhiteSpace(trimmed)) continue;
                    var parts = trimmed.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length >= 2 && parts[0] == host)
                    {
                        var clean = CleanHostName(parts[1]);
                        if (!string.IsNullOrEmpty(clean))
                        {
                            _ipHostCache[host] = clean;
                            return clean;
                        }
                    }
                }
            }
        }
        catch { }

        // 3. Check public key files in /etc/qihse/keys/
        try
        {
            if (Directory.Exists("/etc/qihse/keys"))
            {
                var files = Directory.GetFiles("/etc/qihse/keys", "qihse_dsa_pub_*.pem");
                foreach (var file in files)
                {
                    var fname = Path.GetFileNameWithoutExtension(file);
                    var candidate = fname.Replace("qihse_dsa_pub_", "");
                    if (host.Contains(candidate, StringComparison.OrdinalIgnoreCase))
                    {
                        _ipHostCache[host] = candidate;
                        return candidate;
                    }
                }
            }
        }
        catch { }

        _ipHostCache[host] = host;
        return host;
    }

    private static string CleanHostName(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return raw;
        var name = raw.Split('.')[0].Split('-')[0];
        return name.ToLowerInvariant();
    }

    private List<QihseNodeConfig> DiscoverRemoteNodes()
    {
        // Only inventory-provided, RFC1918 overlay candidates. Never create
        // fallback machines, voting roles, hard-coded IPs, or hardware claims.
        // An inventory entry is *not* proof of QIHSE membership or health.
        // An operator-controlled inventory directory, not a hard-coded
        // personal path. Tests can supply a new empty directory instead of
        // accidentally reading a production host's inventory.
        string dir = _configuration["Studio:InventoryDirectory"] ?? "/etc/qihse";
        string[] paths = { Path.Combine(dir, "inventory.json"),
                           Path.Combine(dir, "cluster.json") };
        foreach (var path in paths)
        {
            if (!File.Exists(path)) continue;
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(path));
                if (!doc.RootElement.TryGetProperty("nodes", out var nodes) ||
                    nodes.ValueKind != JsonValueKind.Array)
                    continue;

                int rootPort = 0;
                if (doc.RootElement.TryGetProperty("resp_port", out var rp) &&
                    rp.ValueKind == JsonValueKind.Number)
                    rp.TryGetInt32(out rootPort);
                var candidates = new List<QihseNodeConfig>();
                foreach (var n in nodes.EnumerateArray())
                {
                    if (n.ValueKind != JsonValueKind.Object ||
                        !n.TryGetProperty("wireguard_ip", out var address) ||
                        address.ValueKind != JsonValueKind.String)
                        continue;

                    var host = address.GetString();
                    if (string.IsNullOrWhiteSpace(host) ||
                        !IPAddress.TryParse(host, out var ip) ||
                        ip.AddressFamily != AddressFamily.InterNetwork)
                        continue;
                    byte[] octets = ip.GetAddressBytes();
                    bool privateAddress = octets[0] == 10 ||
                        (octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31) ||
                        (octets[0] == 192 && octets[1] == 168);
                    if (!privateAddress) continue;

                    int port = rootPort;
                    if (n.TryGetProperty("resp_port", out var entryPort) &&
                        entryPort.ValueKind == JsonValueKind.Number)
                        entryPort.TryGetInt32(out port);
                    if (port < 1 || port > 65535) continue;

                    string role = n.TryGetProperty("role", out var r) &&
                        r.ValueKind == JsonValueKind.String
                            ? r.GetString() ?? "unknown" : "unknown";
                    string name = n.TryGetProperty("name", out var display) &&
                        display.ValueKind == JsonValueKind.String
                            ? display.GetString() ?? host : host;
                    candidates.Add(new QihseNodeConfig(
                        $"configured-{host}", name, "Remote Inventory", "remote",
                        host, host, port, $"reported:{role}", "Not attested",
                        new List<string>(), "unassigned",
                        $"Configured overlay endpoint ({host}:{port}); unverified"));
                }
                if (candidates.Count > 0) return candidates;
            }
            catch { /* Malformed inventory is absent evidence, not a fallback role. */ }
        }
        return new List<QihseNodeConfig>();
    }

    private static async Task<(string Status, double Ping)> ProbeRemoteNodeAsync(QihseNodeConfig cfg, CancellationToken ct)
    {
        // 1. Try TCP connect to RESP port 7101 first (in case WireGuard overlay or PQC port is reachable)
        try
        {
            using var tcp = new TcpClient();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromMilliseconds(300));
            var sw = Stopwatch.StartNew();
            await tcp.ConnectAsync(cfg.ConnectHost, cfg.Port, cts.Token);
            sw.Stop();
            if (tcp.Connected)
            {
                return ("tcp-reachable-unverified", Math.Round(sw.Elapsed.TotalMilliseconds, 1));
            }
        }
        catch { }

        // 2. Probe WireGuard management interface (SSH port 22)
        try
        {
            using var tcp = new TcpClient();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromMilliseconds(400));
            var sw = Stopwatch.StartNew();
            await tcp.ConnectAsync(cfg.ConnectHost, 22, cts.Token);
            sw.Stop();
            if (tcp.Connected)
            {
                return ("ssh-reachable-unverified", Math.Round(sw.Elapsed.TotalMilliseconds, 1));
            }
        }
        catch { }

        return ("unavailable", 0);
    }

    private void InitializeBaselineNodes()
    {
        string localName = Environment.MachineName.ToLowerInvariant();
        var (localArch, localCaps) = DetectLocalHardware();

        _configuredNodes = new List<QihseNodeConfig>
        {
            new("node-0", localName, "Local LAN Mesh", "lan", _seedHost, _seedHost, _seedPort, "unverified",
                $"{localArch} (Local hardware detected; QIHSE authority unverified)",
                localCaps, "unassigned", $"Configured local endpoint ({_seedHost}:{_seedPort})")
        };

        // Add remote nodes dynamically discovered from inventory
        _configuredNodes.AddRange(DiscoverRemoteNodes());

        SyncClients();
    }

    private void SyncClients()
    {
        lock (_stateLock)
        {
            var currentIds = _configuredNodes.Select(n => n.Id).ToHashSet();

            // Remove clients for nodes that no longer exist
            var toRemove = _clients.Keys.Where(k => !currentIds.Contains(k)).ToList();
            foreach (var k in toRemove)
            {
                _clients[k].Dispose();
                _clients.Remove(k);
            }

            // Reconnect when an existing node ID reports a changed endpoint.
            // Do not keep polling the former IP indefinitely under the same
            // hostname or allow two nodes to collide on a display-name key.
            foreach (var n in _configuredNodes)
            {
                if (n.ClusterType != "lan") continue;
                if (_clients.TryGetValue(n.Id, out var existing))
                {
                    if (existing.Port == n.Port &&
                        string.Equals(existing.Host, n.ConnectHost, StringComparison.OrdinalIgnoreCase))
                        continue;
                    existing.Dispose();
                    _clients.Remove(n.Id);
                }
                _clients[n.Id] = new QihseRespClient(n.ConnectHost, n.Port, _clusterPassword);
            }
        }
    }

    private async Task RefreshClusterNodesAsync(CancellationToken ct)
    {
        try
        {
            using var seedClient = new QihseRespClient(_seedHost, _seedPort, _clusterPassword);
            var rawNodes = await seedClient.SendCommandAsync(new[] { "CLUSTER", "NODES" }, ct);
            if (string.IsNullOrEmpty(rawNodes) || rawNodes.StartsWith("-")) return;

            var lines = rawNodes.Split('\n', StringSplitOptions.RemoveEmptyEntries);
            var discoveredLanNodes = new List<QihseNodeConfig>();

            foreach (var line in lines)
            {
                var parts = line.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 8) continue;

                var rawId = parts[0];
                // Keep the actual 40-digit cluster node ID as the view key.
                // Hostnames are mutable and multiple hosts can share a name.
                if (rawId.Length != 40 || !rawId.All(Uri.IsHexDigit)) continue;
                var endpoint = parts[1].Split('@')[0];
                var hostPort = endpoint.Split(':');
                if (hostPort.Length < 2) continue;
                var host = hostPort[0];
                if (!int.TryParse(hostPort[1], out int port)) continue;

                var flags = parts[2].Split(',');
                bool isMyself = flags.Contains("myself");
                bool isMaster = flags.Contains("master");
                bool isFail = flags.Contains("fail");
                string role = isMaster ? "reported-master" : "reported-replica";
                if (isFail) role = "reported-failed";

                // Dynamically resolve machine name (t420, 730xd, t320, etc.)
                string machineName = await ResolveMachineNameAsync(host, isMyself);

                string connectHost = host;
                string displayHost = host;
                string slots = parts.Length > 8 ? string.Join(" ", parts.Skip(8)) : (isFail ? "Standby / Offline" : "unassigned");
                string nodeId = rawId; // display index, NOT proof of enrolled identity

                string arch;
                List<string> caps;
                if (isMyself)
                {
                    var (localArch, localCaps) = DetectLocalHardware();
                    arch = $"{localArch} (observed on this process host)";
                    caps = localCaps;
                }
                else
                {
                    // Name/IP are mutable hints and cannot attest remote CPU ISA.
                    arch = "Unverified remote hardware";
                    caps = new List<string>();
                }
                string tier = $"Reported RESP endpoint ({displayHost}:{port}); not an authenticated CT receipt";

                discoveredLanNodes.Add(new QihseNodeConfig(
                    nodeId, machineName, "Local LAN Mesh", "lan", connectHost, displayHost, port, role, arch, caps, slots, tier
                ));
            }

            if (discoveredLanNodes.Count > 0)
            {
                // Put local node first
                var sortedLan = discoveredLanNodes
                    .OrderByDescending(n => n.ConnectHost == "127.0.0.1" || n.ConnectHost == "::1")
                    .ToList();

                var remoteNodes = DiscoverRemoteNodes();

                lock (_stateLock)
                {
                    _configuredNodes.Clear();
                    _configuredNodes.AddRange(sortedLan);
                    _configuredNodes.AddRange(remoteNodes);
                }

                SyncClients();
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Dynamic cluster node discovery notice");
        }
    }

    private TelemetryFrame BuildInitialFrame()
    {
        // Inventory and stale topology are not measured performance or durable
        // CT ownership proofs. Unknown readings must be null.
        var nodes = _configuredNodes.Select(n => new QihseNode(
            n.Id, n.Name, n.Cluster, n.ClusterType, n.DisplayHost, n.Port,
            n.Role, "unavailable", n.Architecture, n.Capabilities,
            n.ShardSlots, null, null, null, n.NetworkTier
        )).ToList();
        return new TelemetryFrame(
            DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            null, null, null, null, null, null, nodes, null, "UNAVAILABLE"
        );
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("QIHSE ClusterMeshService started polling telemetry with dynamic node discovery.");

        int discoveryTick = 0;

        // Perform initial discovery
        await RefreshClusterNodesAsync(stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                // Refresh dynamic node membership every 5 seconds (50 ticks @ 100ms)
                if (++discoveryTick >= 50)
                {
                    discoveryTick = 0;
                    await RefreshClusterNodesAsync(stoppingToken);
                }

                List<QihseNodeConfig> currentConfigs;
                lock (_stateLock)
                {
                    currentConfigs = _configuredNodes.ToList();
                }

                var tasks = currentConfigs.Select(async cfg =>
                {
                    double ping = 0;
                    string status = "unavailable";

                    if (cfg.ClusterType == "remote")
                    {
                        bool needProbe = false;
                        (string Status, double Ping, DateTime LastChecked) cached;
                        lock (_stateLock)
                        {
                            if (!_remoteProbeCache.TryGetValue(cfg.Id, out cached) ||
                                DateTime.UtcNow - cached.LastChecked > TimeSpan.FromSeconds(2))
                            {
                                needProbe = true;
                            }
                        }

                        if (needProbe)
                        {
                            var (pStatus, pPing) = await ProbeRemoteNodeAsync(cfg, stoppingToken);
                            cached = (pStatus, pPing, DateTime.UtcNow);
                            lock (_stateLock)
                            {
                                _remoteProbeCache[cfg.Id] = cached;
                            }
                        }

                        status = cached.Status;
                        ping = cached.Ping;
                    }
                    else
                    {
                        QihseRespClient? client;
                        lock (_stateLock)
                        {
                            _clients.TryGetValue(cfg.Id, out client);
                        }

                        if (client == null)
                        {
                            return new QihseNode(
                                cfg.Id, cfg.Name, cfg.Cluster, cfg.ClusterType, cfg.DisplayHost, cfg.Port,
                                cfg.Role, "unavailable", cfg.Architecture, cfg.Capabilities, cfg.ShardSlots,
                                null, null, null, cfg.NetworkTier
                            );
                        }

                        if (string.IsNullOrEmpty(_clusterPassword))
                        {
                            status = "unconfigured";
                        }
                        else
                        {
                            try
                            {
                                var pingSw = Stopwatch.StartNew();
                                var resp = await client.SendCommandAsync(new[] { "PING" }, stoppingToken);
                                pingSw.Stop();

                                if (resp == "PONG")
                                {
                                    ping = pingSw.Elapsed.TotalMilliseconds;
                                    status = "online";
                                }
                                else
                                {
                                    ping = 0;
                                    status = "unavailable";
                                }
                            }
                            catch
                            {
                                ping = 0;
                                status = "unavailable";
                            }
                        }
                    }

                    // This legacy Studio backend has no native authenticated
                    // memory/QPS measurement path. Never invent statistics
                    // from a host name or TCP reachability.
                    return new QihseNode(
                        cfg.Id, cfg.Name, cfg.Cluster, cfg.ClusterType,
                        cfg.DisplayHost, cfg.Port, cfg.Role, status,
                        cfg.Architecture, cfg.Capabilities, cfg.ShardSlots,
                        ping > 0 ? ping : (double?)null,
                        null, null, cfg.NetworkTier
                    );
                });

                var activeNodeStates = (await Task.WhenAll(tasks)).ToList();

                // Authenticated RESP PONG is proof only of a responding
                // endpoint, not of quorum, durability, data health or CT
                // slot ownership. Unmeasured statistics are explicitly null.
                int lanResponding = activeNodeStates.Count(n =>
                    n.ClusterType == "lan" && n.Status == "online");
                string clusterState = lanResponding > 0
                    ? "RESP_AUTHENTICATED_REACHABLE"
                    : "UNAVAILABLE";

                var frame = new TelemetryFrame(
                    DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                    null, null, null, null, null, null, activeNodeStates,
                    null, clusterState
                );

                lock (_stateLock)
                {
                    _latestFrame = frame;
                }

                // Push to SignalR clients
                await _hubContext.Clients.Group("TelemetrySubscribers")
                    .SendAsync("ReceiveTelemetry", frame, stoppingToken);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error during cluster telemetry broadcast");
            }

            // 10 Hz update frequency (100 ms interval)
            await Task.Delay(100, stoppingToken);
        }
    }

    public override void Dispose()
    {
        lock (_stateLock)
        {
            foreach (var c in _clients.Values) c.Dispose();
            _clients.Clear();
        }
        base.Dispose();
    }
}
