using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CardControl.Api.Configuration;
using Microsoft.Extensions.Options;

namespace CardControl.Api.Security;

public interface IJwePanDecryptor
{
    /// <summary>
    /// Decrypts a compact JWE (alg=RSA-OAEP-256, enc=A256GCM) and returns the validated PAN digits.
    /// Throws <see cref="JweDecryptionException"/> without ever including decrypted plaintext in the message.
    /// </summary>
    string DecryptPan(string compactJwe);

    int LoadedKeyCount { get; }
}

public sealed class JweDecryptionException(string code, string message, Exception? innerException = null)
    : Exception(message, innerException)
{
    public string Code { get; } = code;
}

public sealed class JwePanDecryptor : IJwePanDecryptor, IDisposable
{
    private const string ExpectedAlg = "RSA-OAEP-256";
    private const string ExpectedEnc = "A256GCM";
    private const int ExpectedCekLengthBytes = 32;
    private const int ExpectedIvLengthBytes = 12;
    private const int ExpectedTagLengthBytes = 16;

    private readonly Dictionary<string, RSA> _keysByKid = new(StringComparer.Ordinal);

    public JwePanDecryptor(IOptions<JweOptions> options, IHostEnvironment environment)
    {
        var cfg = options.Value;

        foreach (var (kid, pemPath) in cfg.Keys)
        {
            if (string.IsNullOrWhiteSpace(kid) || string.IsNullOrWhiteSpace(pemPath))
                continue;

            var resolvedPath = ResolvePath(pemPath, environment.ContentRootPath);
            if (!File.Exists(resolvedPath))
            {
                throw new InvalidOperationException(
                    $"JWE private key file for kid '{kid}' was not found at '{resolvedPath}'.");
            }

            var rsa = RSA.Create();
            try
            {
                rsa.ImportFromPem(File.ReadAllText(resolvedPath));
                _keysByKid[kid] = rsa;
            }
            catch
            {
                rsa.Dispose();
                throw;
            }
        }

        foreach (var (kid, pemContent) in cfg.InlineKeys)
        {
            if (string.IsNullOrWhiteSpace(kid) || string.IsNullOrWhiteSpace(pemContent))
                continue;

            var rsa = RSA.Create();
            try
            {
                rsa.ImportFromPem(pemContent);
                _keysByKid[kid] = rsa;
            }
            catch
            {
                rsa.Dispose();
                throw;
            }
        }

        if (_keysByKid.Count == 0)
        {
            throw new InvalidOperationException(
                "At least one JWE private key must be configured under 'Jwe:Keys' or 'Jwe:InlineKeys'.");
        }
    }

    public int LoadedKeyCount => _keysByKid.Count;

    public string DecryptPan(string compactJwe)
    {
        if (string.IsNullOrWhiteSpace(compactJwe))
            throw new JweDecryptionException("InvalidEncryptedPan", "Encrypted PAN must not be empty.");

        var parts = compactJwe.Split('.');
        if (parts.Length != 5 || parts.Any(string.IsNullOrEmpty))
            throw new JweDecryptionException("InvalidEncryptedPan", "Encrypted PAN must be a valid 5-part compact JWE.");

        var (encodedHeader, encodedKey, encodedIv, encodedCiphertext, encodedTag) =
            (parts[0], parts[1], parts[2], parts[3], parts[4]);

        var header = ParseAndValidateHeader(encodedHeader);

        if (header.Alg != ExpectedAlg || header.Enc != ExpectedEnc)
            throw new JweDecryptionException("InvalidEncryptedPan", "Unsupported JWE algorithm or encryption method.");

        if (string.IsNullOrWhiteSpace(header.Kid) || !_keysByKid.TryGetValue(header.Kid, out var rsaKey))
            throw new JweDecryptionException("InvalidEncryptedPan", "Unknown or missing JWE key identifier.");

        var encryptedKey = DecodeBase64Url(encodedKey, "encrypted key");
        var iv = DecodeBase64Url(encodedIv, "IV");
        var ciphertext = DecodeBase64Url(encodedCiphertext, "ciphertext");
        var tag = DecodeBase64Url(encodedTag, "authentication tag");

        if (iv.Length != ExpectedIvLengthBytes || tag.Length != ExpectedTagLengthBytes)
            throw new JweDecryptionException("InvalidEncryptedPan", "Invalid JWE IV or authentication tag length.");

        byte[]? cek = null;
        byte[]? plaintext = null;
        try
        {
            try
            {
                cek = rsaKey.Decrypt(encryptedKey, RSAEncryptionPadding.OaepSHA256);
            }
            catch (CryptographicException ex)
            {
                throw new JweDecryptionException("InvalidEncryptedPan", "Failed to decrypt JWE content encryption key.", ex);
            }

            if (cek.Length != ExpectedCekLengthBytes)
                throw new JweDecryptionException("InvalidEncryptedPan", "Invalid JWE content encryption key length.");

            plaintext = new byte[ciphertext.Length];
            var aad = Encoding.ASCII.GetBytes(encodedHeader);

            try
            {
                using var aes = new AesGcm(cek, ExpectedTagLengthBytes);
                aes.Decrypt(iv, ciphertext, tag, plaintext, aad);
            }
            catch (CryptographicException ex)
            {
                throw new JweDecryptionException("InvalidEncryptedPan", "Failed to decrypt or authenticate JWE payload.", ex);
            }

            return ExtractValidatedPan(plaintext);
        }
        finally
        {
            if (cek is not null)
                CryptographicOperations.ZeroMemory(cek);
            if (plaintext is not null)
                CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static JweHeader ParseAndValidateHeader(string encodedHeader)
    {
        var headerBytes = DecodeBase64Url(encodedHeader, "header");
        try
        {
            using var doc = JsonDocument.Parse(headerBytes);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                throw new JweDecryptionException("InvalidEncryptedPan", "JWE header must be a JSON object.");

            var alg = doc.RootElement.TryGetProperty("alg", out var algProp) ? algProp.GetString() : null;
            var enc = doc.RootElement.TryGetProperty("enc", out var encProp) ? encProp.GetString() : null;
            var kid = doc.RootElement.TryGetProperty("kid", out var kidProp) ? kidProp.GetString() : null;

            return new JweHeader(alg, enc, kid);
        }
        catch (JsonException ex)
        {
            throw new JweDecryptionException("InvalidEncryptedPan", "Malformed JWE protected header.", ex);
        }
    }

    private static byte[] DecodeBase64Url(string input, string partName)
    {
        try
        {
            return Base64Url.DecodeFromChars(input);
        }
        catch (FormatException ex)
        {
            throw new JweDecryptionException("InvalidEncryptedPan", $"Malformed base64url JWE {partName}.", ex);
        }
    }

    private static string ExtractValidatedPan(byte[] plaintext)
    {
        // Validate length and ASCII digits on bytes directly to avoid exposing invalid plaintext in errors.
        if (plaintext.Length is < 12 or > 19)
            throw new JweDecryptionException("InvalidPan", "Decrypted PAN must be 12-19 digits.");

        foreach (var b in plaintext)
        {
            if (b is < (byte)'0' or > (byte)'9')
                throw new JweDecryptionException("InvalidPan", "Decrypted PAN must contain digits only.");
        }

        return Encoding.ASCII.GetString(plaintext);
    }

    private static string ResolvePath(string configuredPath, string contentRootPath)
    {
        if (Path.IsPathRooted(configuredPath))
            return configuredPath;

        var fromContentRoot = Path.GetFullPath(Path.Combine(contentRootPath, configuredPath));
        if (File.Exists(fromContentRoot))
            return fromContentRoot;

        return Path.GetFullPath(configuredPath);
    }

    public void Dispose()
    {
        foreach (var rsa in _keysByKid.Values)
            rsa.Dispose();
        _keysByKid.Clear();
    }

    private sealed record JweHeader(string? Alg, string? Enc, string? Kid);
}
