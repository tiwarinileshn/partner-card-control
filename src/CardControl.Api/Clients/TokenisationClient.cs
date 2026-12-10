using System.Net.Http.Json;
using CardControl.Api.Contracts;

namespace CardControl.Api.Clients;

public interface ITokenisationClient
{
    Task<string> TokeniseAsync(string pan, CancellationToken cancellationToken);
}

public sealed class TokenisationClient(HttpClient httpClient) : ITokenisationClient
{
    public async Task<string> TokeniseAsync(string pan, CancellationToken cancellationToken)
    {
        try
        {
            using var response = await httpClient.PostAsJsonAsync(
                "/tokens",
                new TokenisePayload(pan),
                cancellationToken);

            if (!response.IsSuccessStatusCode)
            {
                throw await DownstreamProblemParser.ReadErrorAsync(
                    response,
                    fallbackCode: "TokenisationError",
                    fallbackDetail: "Tokenisation service rejected the request.",
                    cancellationToken);
            }

            var payload = await response.Content.ReadFromJsonAsync<TokeniseApiResponse>(cancellationToken);
            if (payload is null || string.IsNullOrWhiteSpace(payload.CardToken))
                throw new DownstreamErrorException(StatusCodes.Status502BadGateway, "DownstreamInvalidResponse", "Tokenisation service returned an empty token.");

            return payload.CardToken;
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
                "Tokenisation service is currently unavailable.",
                ex);
        }
    }

    private sealed record TokenisePayload(string Pan);
}
