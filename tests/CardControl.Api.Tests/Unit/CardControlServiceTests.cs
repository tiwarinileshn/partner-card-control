using CardControl.Api.Clients;
using CardControl.Api.Configuration;
using CardControl.Api.Contracts;
using CardControl.Api.Security;
using CardControl.Api.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Xunit;

namespace CardControl.Api.Tests.Unit;

public sealed class CardControlServiceTests
{
    [Fact]
    public async Task ExecuteAsync_UnentitledCorporate_FailsFastWithoutDecryptingOrCallingDownstream()
    {
        var decryptor = new SpyDecryptor("4111111111111111");
        var tokenisation = new SpyTokenisationClient("ctok_1");
        var platform = new SpyCardPlatformClient();
        var logger = new RecordingLogger<CardControlService>();
        var service = new CardControlService(CreateEntitlements(), decryptor, tokenisation, platform, logger);

        var result = await service.ExecuteAsync(
            new CardControlCommand("partner-app", "CORP-3003", "dummy-jwe", CardControlAction.Lock, "alice@acme.test"),
            CancellationToken.None);

        var failure = Assert.IsType<CardControlResult.Failure>(result);
        Assert.Equal(StatusCodes.Status403Forbidden, failure.Error.StatusCode);
        Assert.Equal("CorporateNotEntitled", failure.Error.Code);
        Assert.Equal(0, decryptor.Calls);
        Assert.Equal(0, tokenisation.Calls);
        Assert.Equal(0, platform.GetCalls);
        Assert.Equal(0, platform.TransitionCalls);
    }

    [Fact]
    public async Task ExecuteAsync_CardBelongsToDifferentCorporate_BlocksTransitionAndNeverLogsPan()
    {
        const string sensitivePan = "4000002500003155";
        var decryptor = new SpyDecryptor(sensitivePan);
        var tokenisation = new SpyTokenisationClient("ctok_3a7f9c1e5b2d8a05");
        var platform = new SpyCardPlatformClient
        {
            CardToReturn = new CardPlatformCardResponse(
                "ctok_3a7f9c1e5b2d8a05",
                "CORP-3003",
                "Mere Tane",
                "400000******3155",
                CardStatus.Active,
                DateTimeOffset.UtcNow)
        };
        var logger = new RecordingLogger<CardControlService>();
        var service = new CardControlService(CreateEntitlements(), decryptor, tokenisation, platform, logger);

        var result = await service.ExecuteAsync(
            new CardControlCommand("partner-app", "CORP-1001", "valid-jwe", CardControlAction.Lock, "alice@acme.test"),
            CancellationToken.None);

        var failure = Assert.IsType<CardControlResult.Failure>(result);
        Assert.Equal(StatusCodes.Status403Forbidden, failure.Error.StatusCode);
        Assert.Equal("CorporateNotEntitled", failure.Error.Code);
        Assert.Equal(1, platform.GetCalls);
        Assert.Equal(0, platform.TransitionCalls);
        Assert.All(logger.Messages, msg => Assert.DoesNotContain(sensitivePan, msg));
    }

    [Fact]
    public async Task ExecuteAsync_Success_NeverLogsRawPan()
    {
        const string sensitivePan = "4111111111111111";
        var decryptor = new SpyDecryptor(sensitivePan);
        var tokenisation = new SpyTokenisationClient("ctok_8f3a1c2e9b7d4a01");
        var platform = new SpyCardPlatformClient
        {
            CardToReturn = new CardPlatformCardResponse(
                "ctok_8f3a1c2e9b7d4a01",
                "CORP-1001",
                "Aroha Ngata",
                "411111******1111",
                CardStatus.Active,
                DateTimeOffset.UtcNow),
            TransitionResultToReturn = new CardPlatformCardResponse(
                "ctok_8f3a1c2e9b7d4a01",
                "CORP-1001",
                "Aroha Ngata",
                "411111******1111",
                CardStatus.Locked,
                DateTimeOffset.UtcNow)
        };
        var logger = new RecordingLogger<CardControlService>();
        var service = new CardControlService(CreateEntitlements(), decryptor, tokenisation, platform, logger);

        var result = await service.ExecuteAsync(
            new CardControlCommand("partner-app", "CORP-1001", "valid-jwe", CardControlAction.Lock, "alice@acme.test"),
            CancellationToken.None);

        var ok = Assert.IsType<CardControlResult.Success>(result);
        Assert.Equal(CardStatus.Locked, ok.Response.Status);
        Assert.All(logger.Messages, msg => Assert.DoesNotContain(sensitivePan, msg));
    }

    private static CorporateEntitlementService CreateEntitlements() =>
        new(Options.Create(new PartnerEntitlementOptions
        {
            Partners = new Dictionary<string, string[]>
            {
                ["partner-app"] = ["CORP-1001", "CORP-2002"]
            }
        }));

    private sealed class SpyDecryptor(string pan) : IJwePanDecryptor
    {
        public int Calls { get; private set; }
        public int LoadedKeyCount => 1;
        public string DecryptPan(string compactJwe)
        {
            Calls++;
            return pan;
        }
    }

    private sealed class SpyTokenisationClient(string token) : ITokenisationClient
    {
        public int Calls { get; private set; }
        public Task<string> TokeniseAsync(string pan, CancellationToken cancellationToken)
        {
            Calls++;
            return Task.FromResult(token);
        }
    }

    private sealed class SpyCardPlatformClient : ICardPlatformClient
    {
        public int GetCalls { get; private set; }
        public int TransitionCalls { get; private set; }
        public CardPlatformCardResponse? CardToReturn { get; init; }
        public CardPlatformCardResponse? TransitionResultToReturn { get; init; }

        public Task<CardPlatformCardResponse> GetCardAsync(string cardToken, CancellationToken cancellationToken)
        {
            GetCalls++;
            return Task.FromResult(CardToReturn!);
        }

        public Task<CardPlatformCardResponse> TransitionCardAsync(
            string cardToken,
            CardControlAction action,
            string initiatingUser,
            string channel,
            CancellationToken cancellationToken)
        {
            TransitionCalls++;
            return Task.FromResult(TransitionResultToReturn!);
        }
    }

    private sealed class RecordingLogger<T> : ILogger<T>
    {
        public List<string> Messages { get; } = [];
        public IDisposable BeginScope<TState>(TState state) where TState : notnull => NullScope.Instance;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            Messages.Add(formatter(state, exception));
        }

        private sealed class NullScope : IDisposable
        {
            public static readonly NullScope Instance = new();
            public void Dispose() { }
        }
    }
}
