using CardControl.Api.Configuration;
using CardControl.Api.Security;
using Microsoft.Extensions.Options;
using Xunit;

namespace CardControl.Api.Tests.Unit;

public sealed class EntitlementServiceTests
{
    private static CorporateEntitlementService CreateService() =>
        new(Options.Create(new PartnerEntitlementOptions
        {
            Partners = new Dictionary<string, string[]>
            {
                ["partner-app"] = ["CORP-1001", "CORP-2002"]
            }
        }));

    [Theory]
    [InlineData("partner-app", "CORP-1001", true)]
    [InlineData("partner-app", "CORP-2002", true)]
    [InlineData("partner-app", "CORP-3003", false)]
    [InlineData("partner-app", "corp-1001", false)]
    [InlineData("other-partner", "CORP-1001", false)]
    [InlineData("", "CORP-1001", false)]
    public void IsPartnerEntitled_EnforcesAllowlistStrictly(string clientId, string corporateId, bool expected)
    {
        var service = CreateService();
        Assert.Equal(expected, service.IsPartnerEntitled(clientId, corporateId));
    }

    [Theory]
    [InlineData("CORP-1001", "CORP-1001", true)]
    [InlineData("CORP-2002", "CORP-1001", false)]
    [InlineData(null, "CORP-1001", false)]
    [InlineData("", "CORP-1001", false)]
    public void DoesCardMatchCorporate_RequiresExactNonNullMatch(string? cardCorp, string requestedCorp, bool expected)
    {
        var service = CreateService();
        Assert.Equal(expected, service.DoesCardMatchCorporate(cardCorp, requestedCorp));
    }
}
