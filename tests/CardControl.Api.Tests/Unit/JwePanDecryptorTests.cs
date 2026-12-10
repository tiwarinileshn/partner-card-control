using System.Buffers.Text;
using System.Text;
using CardControl.Api.Configuration;
using CardControl.Api.Security;
using CardControl.Api.Tests.Helpers;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Xunit;

namespace CardControl.Api.Tests.Unit;

public sealed class JwePanDecryptorTests
{
    private static JwePanDecryptor CreateDecryptor(string kid, string privatePem)
    {
        var options = Options.Create(new JweOptions
        {
            InlineKeys = new Dictionary<string, string> { [kid] = privatePem }
        });
        return new JwePanDecryptor(options, new StubHostEnvironment());
    }

    [Fact]
    public void DecryptPan_ValidCompactJwe_ReturnsOriginalPan()
    {
        var (rsa, privatePem, _) = TestCryptoHelper.CreateRsaKeyPair();
        using var _ = rsa;
        using var decryptor = CreateDecryptor("bank-test-1", privatePem);

        const string pan = "4111111111111111";
        var jwe = TestCryptoHelper.EncryptPan(pan, rsa, "bank-test-1");

        var decrypted = decryptor.DecryptPan(jwe);
        Assert.Equal(pan, decrypted);
    }

    [Fact]
    public void DecryptPan_SupportsKeyRotationAcrossMultipleKids()
    {
        var (rsa1, pem1, _) = TestCryptoHelper.CreateRsaKeyPair();
        var (rsa2, pem2, _) = TestCryptoHelper.CreateRsaKeyPair();
        using var _1 = rsa1;
        using var _2 = rsa2;

        var options = Options.Create(new JweOptions
        {
            InlineKeys = new Dictionary<string, string>
            {
                ["key-v1"] = pem1,
                ["key-v2"] = pem2
            }
        });
        using var decryptor = new JwePanDecryptor(options, new StubHostEnvironment());

        var jwe1 = TestCryptoHelper.EncryptPan("4111111111111111", rsa1, "key-v1");
        var jwe2 = TestCryptoHelper.EncryptPan("4242424242424242", rsa2, "key-v2");

        Assert.Equal("4111111111111111", decryptor.DecryptPan(jwe1));
        Assert.Equal("4242424242424242", decryptor.DecryptPan(jwe2));
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-a-jwe")]
    [InlineData("a.b.c.d")]
    [InlineData("a.b.c.d.e.f")]
    public void DecryptPan_MalformedStructure_ThrowsInvalidEncryptedPan(string badJwe)
    {
        var (rsa, privatePem, _) = TestCryptoHelper.CreateRsaKeyPair();
        using var _ = rsa;
        using var decryptor = CreateDecryptor("bank-test-1", privatePem);

        var ex = Assert.Throws<JweDecryptionException>(() => decryptor.DecryptPan(badJwe));
        Assert.Equal("InvalidEncryptedPan", ex.Code);
    }

    [Fact]
    public void DecryptPan_TamperedTag_ThrowsInvalidEncryptedPan()
    {
        var (rsa, privatePem, _) = TestCryptoHelper.CreateRsaKeyPair();
        using var _ = rsa;
        using var decryptor = CreateDecryptor("bank-test-1", privatePem);

        var jwe = TestCryptoHelper.EncryptPan("4111111111111111", rsa, "bank-test-1");
        var parts = jwe.Split('.');
        var tagBytes = Base64Url.DecodeFromChars(parts[4]);
        tagBytes[0] ^= 0xFF;
        parts[4] = Base64Url.EncodeToString(tagBytes);

        var ex = Assert.Throws<JweDecryptionException>(() => decryptor.DecryptPan(string.Join('.', parts)));
        Assert.Equal("InvalidEncryptedPan", ex.Code);
        Assert.DoesNotContain("4111111111111111", ex.Message);
    }

    [Fact]
    public void DecryptPan_UnsupportedAlgorithm_ThrowsInvalidEncryptedPan()
    {
        var (rsa, privatePem, _) = TestCryptoHelper.CreateRsaKeyPair();
        using var _ = rsa;
        using var decryptor = CreateDecryptor("bank-test-1", privatePem);

        var jwe = TestCryptoHelper.EncryptPan("4111111111111111", rsa, "bank-test-1", alg: "RSA1_5");

        var ex = Assert.Throws<JweDecryptionException>(() => decryptor.DecryptPan(jwe));
        Assert.Equal("InvalidEncryptedPan", ex.Code);
    }

    [Fact]
    public void DecryptPan_UnknownKid_ThrowsInvalidEncryptedPan()
    {
        var (rsa, privatePem, _) = TestCryptoHelper.CreateRsaKeyPair();
        using var _ = rsa;
        using var decryptor = CreateDecryptor("bank-test-1", privatePem);

        var jwe = TestCryptoHelper.EncryptPan("4111111111111111", rsa, "unknown-kid");

        var ex = Assert.Throws<JweDecryptionException>(() => decryptor.DecryptPan(jwe));
        Assert.Equal("InvalidEncryptedPan", ex.Code);
    }

    [Theory]
    [InlineData("12345")]
    [InlineData("41111111111111111111")]
    [InlineData("411111111111ABCD")]
    public void DecryptPan_InvalidPlaintextPan_ThrowsInvalidPanWithoutLeakingPlaintext(string badPan)
    {
        var (rsa, privatePem, _) = TestCryptoHelper.CreateRsaKeyPair();
        using var _ = rsa;
        using var decryptor = CreateDecryptor("bank-test-1", privatePem);

        var jwe = TestCryptoHelper.EncryptPan(badPan, rsa, "bank-test-1");

        var ex = Assert.Throws<JweDecryptionException>(() => decryptor.DecryptPan(jwe));
        Assert.Equal("InvalidPan", ex.Code);
        Assert.DoesNotContain(badPan, ex.Message);
    }

    private sealed class StubHostEnvironment : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Development;
        public string ApplicationName { get; set; } = "CardControl.Api.Tests";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
