using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using CardControl.Api.Tests.Helpers;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace CardControl.Api.Tests.Integration;

[Collection(StarterEnvironmentCollection.Name)]
public sealed class CardControlEndToEndTests : IAsyncLifetime, IDisposable
{
    private const string Endpoint = "/api/v1/cards/control";

    private readonly StarterEnvironmentFixture _env;
    private readonly RSA _testKey;
    private readonly WebApplicationFactory<Program> _factory;
    private readonly HttpClient _client;

    public CardControlEndToEndTests(StarterEnvironmentFixture env)
    {
        _env = env;
        var (rsa, privatePem, _) = TestCryptoHelper.CreateRsaKeyPair();
        _testKey = rsa;

        _factory = new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseEnvironment("Development");
                builder.ConfigureAppConfiguration((_, config) =>
                {
                    config.AddInMemoryCollection(new Dictionary<string, string?>
                    {
                        ["Jwt:Authority"] = _env.IdpBaseUrl,
                        ["Jwt:Audience"] = "api://card-control",
                        ["Jwt:RequireHttpsMetadata"] = "false",
                        ["Jwt:ClockSkewSeconds"] = "0",
                        ["Downstream:TokenisationBaseUrl"] = _env.TokenisationBaseUrl,
                        ["Downstream:CardPlatformBaseUrl"] = _env.CardPlatformBaseUrl,
                        ["Downstream:AttemptTimeoutSeconds"] = "3",
                        ["Downstream:TotalRequestTimeoutSeconds"] = "10",
                        ["Downstream:MaxRetryAttempts"] = "2",
                        ["Jwe:Keys:bank-dev-1"] = null,
                        ["Jwe:InlineKeys:bank-test-1"] = privatePem,
                        ["Entitlements:Partners:partner-app:0"] = "CORP-1001",
                        ["Entitlements:Partners:partner-app:1"] = "CORP-2002"
                    });
                });
            });

        _client = _factory.CreateClient();
    }

    public Task InitializeAsync() => _env.ResetStubsAsync();

    public Task DisposeAsync() => Task.CompletedTask;

    public void Dispose()
    {
        _client.Dispose();
        _factory.Dispose();
        _testKey.Dispose();
    }

    [Fact]
    public async Task ControlCard_MissingToken_Returns401Unauthorized()
    {
        var req = CreateRequest(token: null, initiatingUser: "alice@acme.test", corporateId: "CORP-1001", pan: "4111111111111111", action: "Lock");
        using var resp = await _client.SendAsync(req);

        Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
        var body = await ReadJsonAsync(resp);
        Assert.Equal("Unauthorized", body.GetProperty("code").GetString());
    }

    [Fact]
    public async Task ControlCard_ExpiredToken_Returns401Unauthorized()
    {
        var expiredToken = await _env.GetTokenAsync(lifetimeSeconds: -10);
        var req = CreateRequest(expiredToken, "alice@acme.test", "CORP-1001", "4111111111111111", "Lock");
        using var resp = await _client.SendAsync(req);

        Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
    }

    [Fact]
    public async Task ControlCard_WrongAudienceToken_Returns401Unauthorized()
    {
        var wrongAudToken = await _env.GetTokenAsync(scope: "api://other-api/.default");
        var req = CreateRequest(wrongAudToken, "alice@acme.test", "CORP-1001", "4111111111111111", "Lock");
        using var resp = await _client.SendAsync(req);

        Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
    }

    [Fact]
    public async Task ControlCard_TokenWithoutWriteRole_Returns403Forbidden()
    {
        var readOnlyToken = await _env.GetTokenAsync(
            clientId: "partner-readonly",
            clientSecret: "dev-only-partner-readonly-secret");
        var req = CreateRequest(readOnlyToken, "alice@acme.test", "CORP-1001", "4111111111111111", "Lock");
        using var resp = await _client.SendAsync(req);

        Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
        var body = await ReadJsonAsync(resp);
        Assert.Equal("Forbidden", body.GetProperty("code").GetString());
    }

    [Fact]
    public async Task ControlCard_MissingInitiatingUserHeader_Returns400InvalidRequest()
    {
        var token = await _env.GetTokenAsync();
        var req = CreateRequest(token, initiatingUser: null, "CORP-1001", "4111111111111111", "Lock");
        using var resp = await _client.SendAsync(req);

        Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
        var body = await ReadJsonAsync(resp);
        Assert.Equal("InvalidRequest", body.GetProperty("code").GetString());
    }

    [Fact]
    public async Task ControlCard_InvalidJwe_Returns400InvalidEncryptedPan()
    {
        var token = await _env.GetTokenAsync();
        using var req = new HttpRequestMessage(HttpMethod.Post, Endpoint);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        req.Headers.Add("X-Initiating-User", "alice@acme.test");
        req.Content = JsonContent.Create(new
        {
            corporateId = "CORP-1001",
            encryptedPan = "not.a.valid.jwe.token",
            action = "Lock"
        });

        using var resp = await _client.SendAsync(req);
        Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
        var body = await ReadJsonAsync(resp);
        Assert.Equal("InvalidEncryptedPan", body.GetProperty("code").GetString());
    }

    [Fact]
    public async Task ControlCard_ValidJweWithNonLuhnPan_Returns400InvalidPanWithoutEchoingPan()
    {
        const string badLuhnPan = "4111111111111112";
        var token = await _env.GetTokenAsync();
        var req = CreateRequest(token, "alice@acme.test", "CORP-1001", badLuhnPan, "Lock");

        using var resp = await _client.SendAsync(req);
        var rawBody = await resp.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
        Assert.DoesNotContain(badLuhnPan, rawBody);
        using var doc = JsonDocument.Parse(rawBody);
        Assert.Equal("InvalidPan", doc.RootElement.GetProperty("code").GetString());
    }

    [Fact]
    public async Task ControlCard_LockAndUnlockSeededCorp1001Card_SucceedsAndRecordsAuditWithAzpChannel()
    {
        var token = await _env.GetTokenAsync();

        // Lock Active card (4111111111111111 -> ctok_8f3a1c2e9b7d4a01)
        using (var lockResp = await _client.SendAsync(CreateRequest(token, "jane.smith@acme.example", "CORP-1001", "4111111111111111", "Lock")))
        {
            Assert.Equal(HttpStatusCode.OK, lockResp.StatusCode);
            var body = await ReadJsonAsync(lockResp);
            Assert.Equal("ctok_8f3a1c2e9b7d4a01", body.GetProperty("cardToken").GetString());
            Assert.Equal("CORP-1001", body.GetProperty("corporateId").GetString());
            Assert.Equal("Locked", body.GetProperty("status").GetString());
            Assert.Equal("Lock", body.GetProperty("action").GetString());
        }

        // Locking again returns 409 CardAlreadyLocked
        using (var duplicateLockResp = await _client.SendAsync(CreateRequest(token, "jane.smith@acme.example", "CORP-1001", "4111111111111111", "Lock")))
        {
            Assert.Equal(HttpStatusCode.Conflict, duplicateLockResp.StatusCode);
            var body = await ReadJsonAsync(duplicateLockResp);
            Assert.Equal("CardAlreadyLocked", body.GetProperty("code").GetString());
        }

        // Unlock returns 200 Active
        using (var unlockResp = await _client.SendAsync(CreateRequest(token, "bob.jones@acme.example", "CORP-1001", "4111111111111111", "Unlock")))
        {
            Assert.Equal(HttpStatusCode.OK, unlockResp.StatusCode);
            var body = await ReadJsonAsync(unlockResp);
            Assert.Equal("Active", body.GetProperty("status").GetString());
            Assert.Equal("Unlock", body.GetProperty("action").GetString());
        }

        // Verify audit trail recorded initiatingUser and channel derived from azp ('partner-app')
        var audit = await _env.GetAuditEntriesAsync("ctok_8f3a1c2e9b7d4a01");
        Assert.Equal(3, audit.Length);

        Assert.Equal("Lock", audit[0].GetProperty("action").GetString());
        Assert.Equal("Success", audit[0].GetProperty("outcome").GetString());
        Assert.Equal("jane.smith@acme.example", audit[0].GetProperty("initiatingUser").GetString());
        Assert.Equal("partner-app", audit[0].GetProperty("channel").GetString());

        Assert.Equal("CardAlreadyLocked", audit[1].GetProperty("outcome").GetString());
        Assert.Equal("Unlock", audit[2].GetProperty("action").GetString());
        Assert.Equal("Success", audit[2].GetProperty("outcome").GetString());
        Assert.Equal("bob.jones@acme.example", audit[2].GetProperty("initiatingUser").GetString());
        Assert.Equal("partner-app", audit[2].GetProperty("channel").GetString());
    }

    [Fact]
    public async Task ControlCard_UnentitledCorporate_Returns403()
    {
        var token = await _env.GetTokenAsync();
        using var resp = await _client.SendAsync(CreateRequest(token, "alice@acme.test", "CORP-3003", "4000002500003155", "Lock"));

        Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
        var body = await ReadJsonAsync(resp);
        Assert.Equal("CorporateNotEntitled", body.GetProperty("code").GetString());
    }

    [Fact]
    public async Task ControlCard_SpoofedEnabledCorporateForOtherCorporatesCard_Returns403WithoutAuditingTransition()
    {
        var token = await _env.GetTokenAsync();
        // Card 4000002500003155 belongs to CORP-3003, but partner claims CORP-1001
        using var resp = await _client.SendAsync(CreateRequest(token, "alice@acme.test", "CORP-1001", "4000002500003155", "Lock"));

        Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
        var body = await ReadJsonAsync(resp);
        Assert.Equal("CorporateNotEntitled", body.GetProperty("code").GetString());

        var audit = await _env.GetAuditEntriesAsync("ctok_3a7f9c1e5b2d8a05");
        Assert.Empty(audit);
    }

    [Fact]
    public async Task ControlCard_CardWithNullCorporateId_Returns403()
    {
        var token = await _env.GetTokenAsync();
        using var resp = await _client.SendAsync(CreateRequest(token, "alice@acme.test", "CORP-1001", "4000000000003220", "Lock"));

        Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
        var body = await ReadJsonAsync(resp);
        Assert.Equal("CorporateNotEntitled", body.GetProperty("code").GetString());
    }

    [Fact]
    public async Task ControlCard_CancelledCard_Returns422CardCancelled()
    {
        var token = await _env.GetTokenAsync();
        using var resp = await _client.SendAsync(CreateRequest(token, "alice@acme.test", "CORP-2002", "4000056655665556", "Lock"));

        Assert.Equal(HttpStatusCode.UnprocessableEntity, resp.StatusCode);
        var body = await ReadJsonAsync(resp);
        Assert.Equal("CardCancelled", body.GetProperty("code").GetString());
    }

    [Fact]
    public async Task ControlCard_UnseededValidLuhnPan_Returns404CardNotFound()
    {
        var token = await _env.GetTokenAsync();
        using var resp = await _client.SendAsync(CreateRequest(token, "alice@acme.test", "CORP-1001", "5500000000000004", "Lock"));

        Assert.Equal(HttpStatusCode.NotFound, resp.StatusCode);
        var body = await ReadJsonAsync(resp);
        Assert.Equal("CardNotFound", body.GetProperty("code").GetString());
    }

    [Fact]
    public async Task ControlCard_CardPlatformFaultInjection503_Returns503DownstreamUnavailable()
    {
        await _env.SetCardPlatformFaultsAsync(latencyMs: 0, errorRate: 1.0);
        var token = await _env.GetTokenAsync();

        using var resp = await _client.SendAsync(CreateRequest(token, "alice@acme.test", "CORP-1001", "4111111111111111", "Lock"));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, resp.StatusCode);
        var body = await ReadJsonAsync(resp);
        Assert.Equal("DownstreamUnavailable", body.GetProperty("code").GetString());
    }

    [Fact]
    public async Task ControlCard_Corp2002ActiveCard_LockSucceeds()
    {
        var token = await _env.GetTokenAsync();
        using var resp = await _client.SendAsync(CreateRequest(token, "priya.admin@corp2002.example", "CORP-2002", "4012888888881881", "Lock"));

        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var body = await ReadJsonAsync(resp);
        Assert.Equal("ctok_5d1c8a3f7e2b9c03", body.GetProperty("cardToken").GetString());
        Assert.Equal("CORP-2002", body.GetProperty("corporateId").GetString());
        Assert.Equal("Locked", body.GetProperty("status").GetString());
    }

    [Fact]
    public async Task ControlCard_SeededLockedCard_UnlockSucceeds()
    {
        var token = await _env.GetTokenAsync();
        using var resp = await _client.SendAsync(CreateRequest(token, "liam.admin@corp1001.example", "CORP-1001", "4242424242424242", "Unlock"));

        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var body = await ReadJsonAsync(resp);
        Assert.Equal("ctok_2b9e7f4c1a6d3e02", body.GetProperty("cardToken").GetString());
        Assert.Equal("Active", body.GetProperty("status").GetString());
    }

    [Fact]
    public async Task HealthAndReadinessEndpoints_Return200Ok()
    {
        using var healthResp = await _client.GetAsync("/healthz");
        using var readyResp = await _client.GetAsync("/readyz");

        Assert.Equal(HttpStatusCode.OK, healthResp.StatusCode);
        Assert.Equal(HttpStatusCode.OK, readyResp.StatusCode);
    }

    [Fact]
    public async Task OpenApiAndScalarUiEndpoints_Return200AndIncludeAuthAndHeaderMetadata()
    {
        using var openApiResp = await _client.GetAsync("/openapi/v1.json");
        Assert.Equal(HttpStatusCode.OK, openApiResp.StatusCode);

        var openApiJson = await openApiResp.Content.ReadAsStringAsync();
        Assert.Contains("Partner Card Control API", openApiJson);
        Assert.Contains("\"Bearer\"", openApiJson);
        Assert.Contains("X-Initiating-User", openApiJson);

        using var scalarResp = await _client.GetAsync("/scalar/v1");
        Assert.Equal(HttpStatusCode.OK, scalarResp.StatusCode);
        var scalarHtml = await scalarResp.Content.ReadAsStringAsync();
        Assert.Contains("Partner Card Control API", scalarHtml);
    }

    private HttpRequestMessage CreateRequest(
        string? token,
        string? initiatingUser,
        string corporateId,
        string pan,
        string action)
    {
        var jwe = TestCryptoHelper.EncryptPan(pan, _testKey, "bank-test-1");
        var req = new HttpRequestMessage(HttpMethod.Post, Endpoint);

        if (token is not null)
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        if (initiatingUser is not null)
            req.Headers.Add("X-Initiating-User", initiatingUser);

        req.Content = JsonContent.Create(new
        {
            corporateId,
            encryptedPan = jwe,
            action
        });

        return req;
    }

    private static async Task<JsonElement> ReadJsonAsync(HttpResponseMessage response)
    {
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return doc.RootElement.Clone();
    }
}
