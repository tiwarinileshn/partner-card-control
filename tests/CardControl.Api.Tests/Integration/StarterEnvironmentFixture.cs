using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text.Json;
using Xunit;

namespace CardControl.Api.Tests.Integration;

public sealed class StarterEnvironmentFixture : IAsyncLifetime
{
    private readonly List<StubProcess> _processes = [];
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(2) };

    public string IdpBaseUrl { get; private set; } = string.Empty;
    public string TokenisationBaseUrl { get; private set; } = string.Empty;
    public string CardPlatformBaseUrl { get; private set; } = string.Empty;

    public async Task InitializeAsync()
    {
        var repoRoot = FindRepoRoot();

        var idpPort = GetFreePort();
        var tokPort = GetFreePort();
        var platformPort = GetFreePort();

        IdpBaseUrl = $"http://127.0.0.1:{idpPort}";
        TokenisationBaseUrl = $"http://127.0.0.1:{tokPort}";
        CardPlatformBaseUrl = $"http://127.0.0.1:{platformPort}";

        var idp = StartStub(
            "MockIdentityProvider",
            Path.Combine(repoRoot, "mock-identity-provider"),
            "MockIdentityProvider.dll",
            $"--urls {IdpBaseUrl} --Issuer {IdpBaseUrl}");
        var tok = StartStub(
            "TokenisationStub",
            Path.Combine(repoRoot, "tokenisation-stub"),
            "TokenisationStub.dll",
            $"--urls {TokenisationBaseUrl}");
        var plat = StartStub(
            "CardPlatformStub",
            Path.Combine(repoRoot, "card-platform-stub"),
            "CardPlatformStub.dll",
            $"--urls {CardPlatformBaseUrl}");

        _processes.AddRange([idp, tok, plat]);

        await Task.WhenAll(
            WaitForHealthyAsync(idp, $"{IdpBaseUrl}/healthz"),
            WaitForHealthyAsync(tok, $"{TokenisationBaseUrl}/healthz"),
            WaitForHealthyAsync(plat, $"{CardPlatformBaseUrl}/healthz"));
    }

    public async Task ResetStubsAsync()
    {
        using var tokResp = await _http.PostAsync($"{TokenisationBaseUrl}/admin/reset", content: null);
        tokResp.EnsureSuccessStatusCode();

        using var platResp = await _http.PostAsync($"{CardPlatformBaseUrl}/admin/reset", content: null);
        platResp.EnsureSuccessStatusCode();
    }

    public async Task SetCardPlatformFaultsAsync(int latencyMs, double errorRate)
    {
        using var resp = await _http.PutAsJsonAsync(
            $"{CardPlatformBaseUrl}/admin/faults",
            new { latencyMs, errorRate });
        resp.EnsureSuccessStatusCode();
    }

    public async Task<string> GetTokenAsync(
        string clientId = "partner-app",
        string clientSecret = "dev-only-partner-app-secret",
        string scope = "api://card-control/.default",
        int? lifetimeSeconds = null)
    {
        var fields = new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = clientId,
            ["client_secret"] = clientSecret,
            ["scope"] = scope
        };

        if (lifetimeSeconds is not null)
            fields["lifetime_seconds"] = lifetimeSeconds.Value.ToString();

        using var resp = await _http.PostAsync($"{IdpBaseUrl}/oauth2/token", new FormUrlEncodedContent(fields));
        resp.EnsureSuccessStatusCode();

        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        return doc.RootElement.GetProperty("access_token").GetString()!;
    }

    public async Task<JsonElement[]> GetAuditEntriesAsync(string cardToken)
    {
        using var resp = await _http.GetAsync($"{CardPlatformBaseUrl}/cards/{Uri.EscapeDataString(cardToken)}/audit");
        resp.EnsureSuccessStatusCode();

        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        return doc.RootElement.EnumerateArray().Select(e => e.Clone()).ToArray();
    }

    public async Task DisposeAsync()
    {
        foreach (var stub in _processes)
        {
            try
            {
                if (!stub.Process.HasExited)
                    stub.Process.Kill(entireProcessTree: true);
            }
            catch
            {
                // Best-effort cleanup.
            }
            finally
            {
                stub.Process.Dispose();
            }
        }

        _http.Dispose();
        await Task.CompletedTask;
    }

    private static StubProcess StartStub(string name, string projectDir, string dllName, string extraArgs)
    {
        var dllPath = Path.Combine(projectDir, "bin", "Debug", "net10.0", dllName);
        if (!File.Exists(dllPath))
            throw new FileNotFoundException($"Expected built stub assembly at '{dllPath}'. Build the solution before running integration tests.");

        var psi = new ProcessStartInfo("dotnet", $"\"{dllPath}\" {extraArgs}")
        {
            WorkingDirectory = projectDir,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        var logs = new ConcurrentQueue<string>();
        var process = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to start {dllName}.");
        process.OutputDataReceived += (_, e) => { if (e.Data is not null) logs.Enqueue($"[out] {e.Data}"); };
        process.ErrorDataReceived += (_, e) => { if (e.Data is not null) logs.Enqueue($"[err] {e.Data}"); };
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        return new StubProcess(name, process, logs);
    }

    private async Task WaitForHealthyAsync(StubProcess stub, string healthUrl)
    {
        var deadline = DateTime.UtcNow.AddSeconds(15);
        Exception? lastException = null;

        while (DateTime.UtcNow < deadline)
        {
            if (stub.Process.HasExited)
            {
                throw new InvalidOperationException(
                    $"Stub '{stub.Name}' exited prematurely with code {stub.Process.ExitCode}.\nLogs:\n{string.Join('\n', stub.Logs)}");
            }

            try
            {
                using var resp = await _http.GetAsync(healthUrl);
                if (resp.IsSuccessStatusCode)
                    return;
                lastException = new HttpRequestException($"Unexpected status {(int)resp.StatusCode}");
            }
            catch (Exception ex)
            {
                lastException = ex;
            }

            await Task.Delay(100);
        }

        throw new TimeoutException(
            $"Stub '{stub.Name}' at '{healthUrl}' did not become healthy within 15 seconds. Last error: {lastException?.Message}\nLogs:\n{string.Join('\n', stub.Logs)}");
    }

    private static int GetFreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "CardControl.slnx")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate repository root containing CardControl.slnx.");
    }

    private sealed record StubProcess(string Name, Process Process, ConcurrentQueue<string> Logs);
}

[CollectionDefinition(Name)]
public sealed class StarterEnvironmentCollection : ICollectionFixture<StarterEnvironmentFixture>
{
    public const string Name = "StarterEnvironment";
}
