using System.Net;
using System.Text.Json;

namespace CardControl.Api.Clients;

public sealed class DownstreamErrorException(
    int statusCode,
    string code,
    string detail,
    Exception? innerException = null) : Exception(detail, innerException)
{
    public int StatusCode { get; } = statusCode;
    public string Code { get; } = code;
    public string Detail { get; } = detail;
}

internal static class DownstreamProblemParser
{
    public static async Task<DownstreamErrorException> ReadErrorAsync(
        HttpResponseMessage response,
        string fallbackCode,
        string fallbackDetail,
        CancellationToken cancellationToken)
    {
        var statusCode = (int)response.StatusCode;
        var code = fallbackCode;
        var detail = fallbackDetail;

        try
        {
            var content = await response.Content.ReadAsStringAsync(cancellationToken);
            if (!string.IsNullOrWhiteSpace(content))
            {
                using var doc = JsonDocument.Parse(content);
                if (doc.RootElement.ValueKind == JsonValueKind.Object)
                {
                    if (doc.RootElement.TryGetProperty("code", out var codeProp) &&
                        codeProp.ValueKind == JsonValueKind.String &&
                        !string.IsNullOrWhiteSpace(codeProp.GetString()))
                    {
                        code = codeProp.GetString()!;
                    }

                    if (doc.RootElement.TryGetProperty("detail", out var detailProp) &&
                        detailProp.ValueKind == JsonValueKind.String &&
                        !string.IsNullOrWhiteSpace(detailProp.GetString()))
                    {
                        detail = detailProp.GetString()!;
                    }
                    else if (doc.RootElement.TryGetProperty("title", out var titleProp) &&
                             titleProp.ValueKind == JsonValueKind.String &&
                             !string.IsNullOrWhiteSpace(titleProp.GetString()))
                    {
                        detail = titleProp.GetString()!;
                    }
                }
            }
        }
        catch (JsonException)
        {
            // Keep safe fallback error code/detail when downstream payload is not JSON.
        }

        if (response.StatusCode == HttpStatusCode.ServiceUnavailable)
            code = "DownstreamUnavailable";

        return new DownstreamErrorException(statusCode, code, detail);
    }
}
