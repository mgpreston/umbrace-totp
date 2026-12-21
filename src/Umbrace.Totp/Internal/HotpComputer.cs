using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Umbrace.Totp.Internal;

/// <summary>
/// Zero-allocation implementation of HOTP (RFC 4226) used as the foundation for TOTP.
/// All intermediate buffers are stack-allocated; the static <c>TryHashData</c> overloads
/// on the concrete HMAC types are used to avoid any heap allocation per call.
/// </summary>
internal static class HotpComputer
{
    // SHA-512 produces the largest output: 64 bytes.
    private const int MaxHmacLength = 64;

    /// <summary>
    /// Computes HOTP(<paramref name="secret"/>, <paramref name="counter"/>) using dynamic truncation per RFC 4226 §5.
    /// </summary>
    /// <param name="secret">The shared secret key.</param>
    /// <param name="counter">The 8-byte big-endian counter value (the TOTP time step).</param>
    /// <param name="algorithm">The HMAC algorithm to use.</param>
    /// <returns>
    /// The raw 31-bit truncated integer. The caller is responsible for applying
    /// <c>% 10^digits</c> to extract the OTP value.
    /// </returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="secret"/> is empty.</exception>
    internal static int Compute(ReadOnlySpan<byte> secret, long counter, OtpAlgorithm algorithm)
    {
        ThrowIfEmptySecret(secret);

        // Step 1 — 8-byte big-endian counter (RFC 4226 §5.2, Step 1)
        Span<byte> counterBytes = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counterBytes, counter);

        // Step 2 — HMAC into a stack buffer using zero-allocation static methods (RFC 4226 §5.2, Step 2).
        // TryHashData always succeeds when the destination is large enough (MaxHmacLength = 64 bytes),
        // so the bool return value is intentionally discarded.
        Span<byte> hmac = stackalloc byte[MaxHmacLength];
        int bytesWritten;

        _ = algorithm switch
        {
            OtpAlgorithm.Sha1 => HMACSHA1.TryHashData(secret, counterBytes, hmac, out bytesWritten),
            OtpAlgorithm.Sha256 => HMACSHA256.TryHashData(secret, counterBytes, hmac, out bytesWritten),
            OtpAlgorithm.Sha512 => HMACSHA512.TryHashData(secret, counterBytes, hmac, out bytesWritten),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
        };

        hmac = hmac[..bytesWritten];

        // Step 3 — dynamic truncation (RFC 4226 §5.3)
        // offset = low 4 bits of the last HMAC byte
        int offset = hmac[^1] & 0x0F;
        // read 4 bytes at offset as big-endian uint32, mask off the sign bit
        uint truncated = BinaryPrimitives.ReadUInt32BigEndian(hmac[offset..]) & 0x7FFF_FFFF;

        return (int)truncated;
    }

    /// <summary>
    /// Parses a submitted OTP code. Only exactly <paramref name="digits"/> ASCII digits
    /// (<c>0</c>–<c>9</c>) are accepted: no whitespace, signs, or culture-specific characters.
    /// </summary>
    /// <remarks>
    /// Deliberately not <c>int.TryParse(code, NumberStyles.None, …)</c>: .NET number parsing
    /// still accepts trailing <c>'\0'</c> characters, so <c>"1234567\0"</c> would parse.
    /// </remarks>
    /// <param name="code">The submitted code.</param>
    /// <param name="digits">The required number of digits (6–8, so the value always fits in an <see cref="int"/>).</param>
    /// <param name="value">The numeric value of the code when parsing succeeds; otherwise zero.</param>
    /// <returns><see langword="true"/> if <paramref name="code"/> is well-formed; otherwise <see langword="false"/>.</returns>
    internal static bool TryParseCode(ReadOnlySpan<char> code, int digits, out int value)
    {
        value = 0;
        if (code.Length != digits)
            return false;

        foreach (char c in code)
        {
            if (!char.IsAsciiDigit(c))
            {
                value = 0;
                return false;
            }
            value = value * 10 + (c - '0');
        }

        return true;
    }

    /// <summary>
    /// Throws when <paramref name="secret"/> is empty. An empty HMAC key is publicly known,
    /// so codes derived from it provide no security.
    /// </summary>
    /// <exception cref="ArgumentException">Thrown when <paramref name="secret"/> is empty.</exception>
    internal static void ThrowIfEmptySecret(ReadOnlySpan<byte> secret)
    {
        if (secret.IsEmpty)
            throw new ArgumentException("Secret must not be empty.", nameof(secret));
    }
}