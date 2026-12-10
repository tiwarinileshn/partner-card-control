using System.Text.Json.Serialization;

namespace CardControl.Api.Contracts;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum CardControlAction
{
    Lock,
    Unlock
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum CardStatus
{
    Active,
    Locked,
    Cancelled
}

public sealed record CardControlRequest(
    string? CorporateId,
    string? EncryptedPan,
    CardControlAction? Action);

public sealed record CardControlResponse(
    string CardToken,
    string CorporateId,
    string CardholderName,
    string MaskedPan,
    CardStatus Status,
    CardControlAction Action,
    DateTimeOffset UpdatedAt);

public sealed record TokeniseApiResponse(string CardToken);

public sealed record CardPlatformCardResponse(
    string CardToken,
    string? CorporateId,
    string CardholderName,
    string MaskedPan,
    CardStatus Status,
    DateTimeOffset UpdatedAt);

public sealed record ApiError(int StatusCode, string Code, string Title, string Detail);
