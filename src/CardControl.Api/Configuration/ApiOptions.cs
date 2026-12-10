using System.ComponentModel.DataAnnotations;

namespace CardControl.Api.Configuration;

public sealed class JwtOptions
{
    public const string SectionName = "Jwt";

    [Required, Url]
    public string Authority { get; set; } = string.Empty;

    [Required]
    public string Audience { get; set; } = string.Empty;

    [Required]
    public string RequiredRole { get; set; } = "CardControl.Write";

    public bool RequireHttpsMetadata { get; set; } = true;

    [Range(0, 300)]
    public int ClockSkewSeconds { get; set; } = 30;
}

public sealed class JweOptions
{
    public const string SectionName = "Jwe";

    /// <summary>
    /// Map of Key ID (kid) to a PKCS#8 private key PEM file path.
    /// </summary>
    public Dictionary<string, string> Keys { get; set; } = new(StringComparer.Ordinal);

    /// <summary>
    /// Optional inline PKCS#8 private key PEM contents keyed by kid (useful for tests or secret mounts).
    /// </summary>
    public Dictionary<string, string> InlineKeys { get; set; } = new(StringComparer.Ordinal);
}

public sealed class PartnerEntitlementOptions
{
    public const string SectionName = "Entitlements";

    /// <summary>
    /// Map of OAuth client_id (azp claim) to enabled corporate IDs.
    /// </summary>
    public Dictionary<string, string[]> Partners { get; set; } = new(StringComparer.Ordinal);
}

public sealed class DownstreamOptions
{
    public const string SectionName = "Downstream";

    [Required, Url]
    public string TokenisationBaseUrl { get; set; } = string.Empty;

    [Required, Url]
    public string CardPlatformBaseUrl { get; set; } = string.Empty;

    [Range(0.5, 30)]
    public double AttemptTimeoutSeconds { get; set; } = 3.0;

    [Range(1, 120)]
    public double TotalRequestTimeoutSeconds { get; set; } = 10.0;

    [Range(0, 5)]
    public int MaxRetryAttempts { get; set; } = 2;
}

public sealed class TelemetryOptions
{
    public const string SectionName = "Telemetry";

    public string ServiceName { get; set; } = "CardControl.Api";
    public bool EnableConsoleExporter { get; set; } = false;
    public string? OtlpEndpoint { get; set; }
}
