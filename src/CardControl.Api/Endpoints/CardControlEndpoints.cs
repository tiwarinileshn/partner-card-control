using System.Diagnostics;
using System.Security.Claims;
using CardControl.Api.Contracts;
using CardControl.Api.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.OpenApi;

namespace CardControl.Api.Endpoints;

public static class CardControlEndpoints
{
    private const string InitiatingUserHeader = "X-Initiating-User";
    private const int MaxInitiatingUserLength = 128;
    private const int MaxCorporateIdLength = 64;

    public static IEndpointRouteBuilder MapCardControlEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1/cards")
            .RequireAuthorization("CardControlWrite")
            .WithTags("Card Control");

        group.MapPost("/control", HandleControlAsync)
            .WithName("ControlCard")
            .WithSummary("Lock or unlock a corporate card")
            .WithDescription("Decrypts a JWE-protected PAN, verifies partner corporate entitlement, and locks or unlocks the card on the card platform.")
            .Produces<CardControlResponse>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict)
            .ProducesProblem(StatusCodes.Status422UnprocessableEntity)
            .ProducesProblem(StatusCodes.Status503ServiceUnavailable)
            .AddOpenApiOperationTransformer((operation, _, _) =>
            {
                var headerParam = operation.Parameters?.FirstOrDefault(p =>
                    string.Equals(p.Name, InitiatingUserHeader, StringComparison.OrdinalIgnoreCase) &&
                    p.In == ParameterLocation.Header);

                if (headerParam is OpenApiParameter concreteParam)
                {
                    concreteParam.Required = true;
                    concreteParam.Description = "Identifier of the partner user initiating the lock/unlock action (1-128 characters).";
                }

                return Task.CompletedTask;
            });

        return app;
    }

    private static async Task<IResult> HandleControlAsync(
        HttpContext httpContext,
        [FromHeader(Name = InitiatingUserHeader)] string? rawInitiatingUser,
        CardControlRequest? request,
        ICardControlService service,
        CancellationToken cancellationToken)
    {
        if (rawInitiatingUser is null)
        {
            return Problem(
                httpContext,
                StatusCodes.Status400BadRequest,
                "InvalidRequest",
                "Missing header",
                $"'{InitiatingUserHeader}' header is required.");
        }

        var initiatingUser = rawInitiatingUser.Trim();
        if (string.IsNullOrEmpty(initiatingUser) || initiatingUser.Length > MaxInitiatingUserLength)
        {
            return Problem(
                httpContext,
                StatusCodes.Status400BadRequest,
                "InvalidRequest",
                "Invalid initiating user",
                $"'{InitiatingUserHeader}' must be between 1 and {MaxInitiatingUserLength} characters.");
        }

        if (request is null)
        {
            return Problem(
                httpContext,
                StatusCodes.Status400BadRequest,
                "InvalidRequest",
                "Invalid request body",
                "Request body is required.");
        }

        var corporateId = request.CorporateId?.Trim();
        if (string.IsNullOrEmpty(corporateId) || corporateId.Length > MaxCorporateIdLength)
        {
            return Problem(
                httpContext,
                StatusCodes.Status400BadRequest,
                "InvalidRequest",
                "Invalid corporate ID",
                $"'corporateId' is required and must be at most {MaxCorporateIdLength} characters.");
        }

        if (string.IsNullOrWhiteSpace(request.EncryptedPan))
        {
            return Problem(
                httpContext,
                StatusCodes.Status400BadRequest,
                "InvalidRequest",
                "Missing encrypted PAN",
                "'encryptedPan' is required.");
        }

        if (request.Action is null || !Enum.IsDefined(request.Action.Value))
        {
            return Problem(
                httpContext,
                StatusCodes.Status400BadRequest,
                "InvalidRequest",
                "Invalid action",
                "'action' must be 'Lock' or 'Unlock'.");
        }

        // Derive partner channel exclusively from the authenticated token's azp claim.
        var clientId = ResolvePartnerClientId(httpContext.User);
        if (string.IsNullOrEmpty(clientId))
        {
            return Problem(
                httpContext,
                StatusCodes.Status403Forbidden,
                "Forbidden",
                "Missing client identifier",
                "Access token is missing the required 'azp' client identifier claim.");
        }

        var result = await service.ExecuteAsync(
            new CardControlCommand(
                clientId,
                corporateId,
                request.EncryptedPan.Trim(),
                request.Action.Value,
                initiatingUser),
            cancellationToken);

        return result switch
        {
            CardControlResult.Success ok => Results.Ok(ok.Response),
            CardControlResult.Failure fail => Problem(
                httpContext,
                fail.Error.StatusCode,
                fail.Error.Code,
                fail.Error.Title,
                fail.Error.Detail),
            _ => throw new InvalidOperationException("Unhandled card control result.")
        };
    }

    private static string? ResolvePartnerClientId(ClaimsPrincipal user) =>
        user.FindFirst("azp")?.Value?.Trim();

    internal static IResult Problem(
        HttpContext httpContext,
        int statusCode,
        string code,
        string title,
        string detail)
    {
        var extensions = new Dictionary<string, object?>
        {
            ["code"] = code,
            ["traceId"] = Activity.Current?.TraceId.ToString() ?? httpContext.TraceIdentifier
        };

        return Results.Problem(
            title: title,
            detail: detail,
            statusCode: statusCode,
            instance: httpContext.Request.Path,
            extensions: extensions);
    }
}
