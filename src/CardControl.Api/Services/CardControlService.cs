using System.Diagnostics;
using CardControl.Api.Clients;
using CardControl.Api.Contracts;
using CardControl.Api.Observability;
using CardControl.Api.Security;

namespace CardControl.Api.Services;

public interface ICardControlService
{
    Task<CardControlResult> ExecuteAsync(
        CardControlCommand command,
        CancellationToken cancellationToken);
}

public sealed record CardControlCommand(
    string ClientId,
    string CorporateId,
    string EncryptedPan,
    CardControlAction Action,
    string InitiatingUser);

public abstract record CardControlResult
{
    public sealed record Success(CardControlResponse Response) : CardControlResult;
    public sealed record Failure(ApiError Error) : CardControlResult;
}

public sealed class CardControlService(
    ICorporateEntitlementService entitlementService,
    IJwePanDecryptor panDecryptor,
    ITokenisationClient tokenisationClient,
    ICardPlatformClient cardPlatformClient,
    ILogger<CardControlService> logger) : ICardControlService
{
    public async Task<CardControlResult> ExecuteAsync(
        CardControlCommand command,
        CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();
        using var rootActivity = CardControlTelemetry.ActivitySource.StartActivity("card_control.execute");
        rootActivity?.SetTag("card_control.action", command.Action.ToString());
        rootActivity?.SetTag("card_control.corporate_id", command.CorporateId);
        rootActivity?.SetTag("card_control.channel", command.ClientId);

        var outcome = "Error";
        try
        {
            // 1. Fail-fast partner allowlist check before touching JWE decryption or downstream services.
            using (var precheckActivity = CardControlTelemetry.ActivitySource.StartActivity("entitlement.precheck"))
            {
                if (!entitlementService.IsPartnerEntitled(command.ClientId, command.CorporateId))
                {
                    logger.LogWarning(
                        "Partner {ClientId} is not entitled for corporate {CorporateId}",
                        command.ClientId,
                        command.CorporateId);

                    CardControlTelemetry.EntitlementDenials.Add(1,
                        new KeyValuePair<string, object?>("reason", "partner_not_enabled"),
                        new KeyValuePair<string, object?>("corporate_id", command.CorporateId));

                    outcome = "CorporateNotEntitled";
                    return Failure(
                        StatusCodes.Status403Forbidden,
                        "CorporateNotEntitled",
                        "Partner not entitled",
                        $"Partner is not enabled for corporate '{command.CorporateId}'.");
                }
            }

            // 2. Decrypt JWE PAN transiently in memory. Never log or include decrypted PAN in exceptions.
            string pan;
            using (CardControlTelemetry.ActivitySource.StartActivity("jwe.decrypt"))
            {
                try
                {
                    pan = panDecryptor.DecryptPan(command.EncryptedPan);
                }
                catch (JweDecryptionException ex)
                {
                    logger.LogWarning(
                        "Failed to decrypt or validate encrypted PAN. Code={ErrorCode}, CorporateId={CorporateId}",
                        ex.Code,
                        command.CorporateId);

                    CardControlTelemetry.JweDecryptFailures.Add(1,
                        new KeyValuePair<string, object?>("code", ex.Code));

                    outcome = ex.Code;
                    return Failure(
                        StatusCodes.Status400BadRequest,
                        ex.Code,
                        "Invalid encrypted PAN",
                        ex.Message);
                }
            }

            // 3. Exchange PAN for card token via tokenisation service.
            string cardToken;
            using (CardControlTelemetry.ActivitySource.StartActivity("tokenisation.exchange"))
            {
                try
                {
                    cardToken = await tokenisationClient.TokeniseAsync(pan, cancellationToken);
                }
                catch (DownstreamErrorException ex)
                {
                    logger.LogWarning(
                        "Tokenisation failed with status {StatusCode}, code {ErrorCode}",
                        ex.StatusCode,
                        ex.Code);
                    outcome = ex.Code;
                    return MapDownstreamError(ex);
                }
            }

            rootActivity?.SetTag("card_control.card_token", cardToken);

            // 4. Retrieve card from card platform and verify actual card corporate ownership.
            CardPlatformCardResponse existingCard;
            using (CardControlTelemetry.ActivitySource.StartActivity("card_platform.verify"))
            {
                try
                {
                    existingCard = await cardPlatformClient.GetCardAsync(cardToken, cancellationToken);
                }
                catch (DownstreamErrorException ex)
                {
                    logger.LogWarning(
                        "Card lookup failed for token {CardToken} with status {StatusCode}, code {ErrorCode}",
                        cardToken,
                        ex.StatusCode,
                        ex.Code);
                    outcome = ex.Code;
                    return MapDownstreamError(ex);
                }

                if (!entitlementService.DoesCardMatchCorporate(existingCard.CorporateId, command.CorporateId))
                {
                    logger.LogWarning(
                        "Card ownership mismatch for token {CardToken}: partner {ClientId} requested {RequestedCorporateId}",
                        cardToken,
                        command.ClientId,
                        command.CorporateId);

                    CardControlTelemetry.EntitlementDenials.Add(1,
                        new KeyValuePair<string, object?>("reason", "card_corporate_mismatch"),
                        new KeyValuePair<string, object?>("corporate_id", command.CorporateId));

                    outcome = "CorporateNotEntitled";
                    return Failure(
                        StatusCodes.Status403Forbidden,
                        "CorporateNotEntitled",
                        "Card not entitled",
                        "The card does not belong to the specified entitled corporate.");
                }
            }

            // 5. Execute lock or unlock on card platform, forwarding initiatingUser and azp-derived channel.
            CardPlatformCardResponse updatedCard;
            using (CardControlTelemetry.ActivitySource.StartActivity("card_platform.transition"))
            {
                try
                {
                    updatedCard = await cardPlatformClient.TransitionCardAsync(
                        cardToken,
                        command.Action,
                        command.InitiatingUser,
                        command.ClientId,
                        cancellationToken);
                }
                catch (DownstreamErrorException ex)
                {
                    logger.LogWarning(
                        "Card {Action} failed for token {CardToken} with status {StatusCode}, code {ErrorCode}",
                        command.Action,
                        cardToken,
                        ex.StatusCode,
                        ex.Code);
                    outcome = ex.Code;
                    return MapDownstreamError(ex);
                }
            }

            logger.LogInformation(
                "Card {Action} succeeded for token {CardToken}, corporate {CorporateId}, initiatingUser {InitiatingUser}, channel {Channel}",
                command.Action,
                updatedCard.CardToken,
                command.CorporateId,
                command.InitiatingUser,
                command.ClientId);

            outcome = "Success";
            return new CardControlResult.Success(new CardControlResponse(
                updatedCard.CardToken,
                command.CorporateId,
                updatedCard.CardholderName,
                updatedCard.MaskedPan,
                updatedCard.Status,
                command.Action,
                updatedCard.UpdatedAt));
        }
        finally
        {
            stopwatch.Stop();
            var tags = new TagList
            {
                { "action", command.Action.ToString() },
                { "outcome", outcome },
                { "corporate_id", command.CorporateId }
            };
            CardControlTelemetry.RequestsTotal.Add(1, tags);
            CardControlTelemetry.RequestDurationMs.Record(stopwatch.Elapsed.TotalMilliseconds, tags);
            rootActivity?.SetTag("card_control.outcome", outcome);
        }
    }

    private static CardControlResult.Failure MapDownstreamError(DownstreamErrorException ex) =>
        ex.StatusCode switch
        {
            StatusCodes.Status400BadRequest => Failure(StatusCodes.Status400BadRequest, ex.Code, "Invalid request", ex.Detail),
            StatusCodes.Status404NotFound => Failure(StatusCodes.Status404NotFound, ex.Code, "Card not found", ex.Detail),
            StatusCodes.Status409Conflict => Failure(StatusCodes.Status409Conflict, ex.Code, "Card state conflict", ex.Detail),
            StatusCodes.Status422UnprocessableEntity => Failure(StatusCodes.Status422UnprocessableEntity, ex.Code, "Card state prevents change", ex.Detail),
            _ => Failure(StatusCodes.Status503ServiceUnavailable, "DownstreamUnavailable", "Downstream service unavailable", ex.Detail),
        };

    private static CardControlResult.Failure Failure(int statusCode, string code, string title, string detail) =>
        new(new ApiError(statusCode, code, title, detail));
}
