using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace CardControl.Api.Observability;

public static class CardControlTelemetry
{
    public const string ServiceName = "CardControl.Api";

    public static readonly ActivitySource ActivitySource = new(ServiceName);
    public static readonly Meter Meter = new(ServiceName);

    public static readonly Counter<long> RequestsTotal =
        Meter.CreateCounter<long>(
            "card_control.requests.total",
            unit: "{request}",
            description: "Total card control requests processed, tagged by action and outcome.");

    public static readonly Counter<long> JweDecryptFailures =
        Meter.CreateCounter<long>(
            "card_control.jwe_decrypt.failures",
            unit: "{failure}",
            description: "Total JWE PAN decryption or validation failures.");

    public static readonly Counter<long> EntitlementDenials =
        Meter.CreateCounter<long>(
            "card_control.entitlement.denials",
            unit: "{denial}",
            description: "Total requests denied due to corporate entitlement or ownership mismatch.");

    public static readonly Histogram<double> RequestDurationMs =
        Meter.CreateHistogram<double>(
            "card_control.request.duration",
            unit: "ms",
            description: "Duration of card control orchestration in milliseconds.");
}
