using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace CardControl.Api.Tests.Helpers;

public static class TestCryptoHelper
{
    public static (RSA Key, string PrivatePem, string PublicPem) CreateRsaKeyPair()
    {
        var rsa = RSA.Create(3072);
        return (rsa, rsa.ExportPkcs8PrivateKeyPem(), rsa.ExportSubjectPublicKeyInfoPem());
    }

    public static string EncryptPan(
        string plaintext,
        RSA publicKey,
        string kid = "test-kid-1",
        string alg = "RSA-OAEP-256",
        string enc = "A256GCM")
    {
        var headerJson = $$"""{"alg":"{{alg}}","enc":"{{enc}}","kid":"{{kid}}"}""";
        var encodedHeader = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(headerJson));
        var plaintextBytes = Encoding.UTF8.GetBytes(plaintext);

        var cek = RandomNumberGenerator.GetBytes(32);
        try
        {
            var iv = RandomNumberGenerator.GetBytes(12);
            var ciphertext = new byte[plaintextBytes.Length];
            var tag = new byte[16];

            using (var aes = new AesGcm(cek, tagSizeInBytes: 16))
                aes.Encrypt(iv, plaintextBytes, ciphertext, tag, Encoding.ASCII.GetBytes(encodedHeader));

            var encryptedKey = publicKey.Encrypt(cek, RSAEncryptionPadding.OaepSHA256);

            return string.Join('.',
                encodedHeader,
                Base64Url.EncodeToString(encryptedKey),
                Base64Url.EncodeToString(iv),
                Base64Url.EncodeToString(ciphertext),
                Base64Url.EncodeToString(tag));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(cek);
        }
    }
}
