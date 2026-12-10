using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using CardControl.Api.Contracts;

namespace CardControl.Api.Clients;

public interface ICardPlatformClient
{
    Task<CardPlatformCardResponse> GetCardAsync(string cardToken, CancellationToken cancellationToken);
    Task<CardPlatformCardResponse> TransitionCardAsync(
        string cardToken,
        CardControlAction action,
        string initiatingUser,
        string channel,
        CancellationToken cancellationToken);
}

public sealed class CardPlatformClient(HttpClient httpClient) : ICardPlatformClient
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    public async Task<CardPlatformCardResponse> GetCardAsync(string cardToken, CancellationToken cancellationToken)
    {
        try
        {
            var encodedToken = Uri.EscapeDataString(cardToken);
            using var response = await httpClient.GetAsync($"/cards/{encodedToken}", cancellationToken);

            if (!response.IsSuccessStatusCode)
            {
                throw await DownstreamProblemParser.ReadErrorAsync(
                    response,
                    fallbackCode: "CardPlatformError",
                    fallbackDetail: "Card platform failed to retrieve the card.",
                    cancellationToken);
            }

            var card = await response.Content.ReadFromJsonAsync<CardPlatformCardResponse>(JsonOptions, cancellationToken);
            return card ?? throw new DownstreamErrorException(
                StatusCodes.Status502BadGateway,
                "DownstreamInvalidResponse",
                "Card platform returned an empty card payload.");
        }
        catch (DownstreamErrorException)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException && !cancellationToken.IsCancellationRequested)
        {
            throw new DownstreamErrorException(
                StatusCodes.Status503ServiceUnavailable,
                "DownstreamUnavailable",
                "Card platform service is currently unavailable.",
                ex);
        }
    }

    public async Task<CardPlatformCardResponse> TransitionCardAsync(
        string cardToken,
        CardControlAction action,
        string initiatingUser,
        string channel,
        CancellationToken cancellationToken)
    {
        var verb = action == CardControlAction.Lock ? "lock" : "unlock";
        var encodedToken = Uri.EscapeDataString(cardToken);

        try
        {
            using var response = await httpClient.PostAsJsonAsync(
                $"/cards/{encodedToken}/{verb}",
                new CardPlatformChangePayload(initiatingUser, channel),
                JsonOptions,
                cancellationToken);

            if (!response.IsSuccessStatusCode)
            {
                throw await DownstreamProblemParser.ReadErrorAsync(
                    response,
                    fallbackCode: "CardPlatformError",
                    fallbackDetail: "Card platform failed to update card state.",
                    cancellationToken);
            }

            var updated = await response.Content.ReadFromJsonAsync<CardPlatformCardResponse>(JsonOptions, cancellationToken);
            return updated ?? throw new DownstreamErrorException(
                StatusCodes.Status502BadGateway,
                "DownstreamInvalidResponse",
                "Card platform returned an empty card payload.");
        }
        catch (DownstreamErrorException)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException && !cancellationToken.IsCancellationRequested)
        {
            throw new DownstreamErrorException(
                StatusCodes.Status503ServiceUnavailable,
                "DownstreamUnavailable",
                "Card platform service is currently unavailable.",
                ex);
        }
    }

    private sealed record CardPlatformChangePayload(string InitiatingUser, string Channel);
}
