using CardControl.Api.Configuration;
using Microsoft.Extensions.Options;

namespace CardControl.Api.Security;

public interface ICorporateEntitlementService
{
    bool IsPartnerEntitled(string clientId, string corporateId);
    bool DoesCardMatchCorporate(string? cardCorporateId, string requestedCorporateId);
}

public sealed class CorporateEntitlementService : ICorporateEntitlementService
{
    private readonly Dictionary<string, HashSet<string>> _allowedCorporatesByClient;

    public CorporateEntitlementService(IOptions<PartnerEntitlementOptions> options)
    {
        _allowedCorporatesByClient = options.Value.Partners.ToDictionary(
            kvp => kvp.Key,
            kvp => new HashSet<string>(kvp.Value, StringComparer.Ordinal),
            StringComparer.Ordinal);
    }

    public bool IsPartnerEntitled(string clientId, string corporateId)
    {
        if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(corporateId))
            return false;

        return _allowedCorporatesByClient.TryGetValue(clientId, out var allowed) &&
               allowed.Contains(corporateId);
    }

    public bool DoesCardMatchCorporate(string? cardCorporateId, string requestedCorporateId) =>
        !string.IsNullOrWhiteSpace(cardCorporateId) &&
        string.Equals(cardCorporateId, requestedCorporateId, StringComparison.Ordinal);
}
