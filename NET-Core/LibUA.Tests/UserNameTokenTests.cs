using System.Reflection;
using LibUA.Core;
using LibUA.Server;

namespace LibUA.Tests
{
    /// <summary>
    /// The decrypted user-name token ends with the server nonce issued for
    /// this session. Verifying it prevents replaying a captured password
    /// blob in a new session. Both encodings exist in the wild: the length
    /// prefix includes the nonce (LibUA client) or excludes it (Part 4).
    /// </summary>
    public class UserNameTokenTests
    {
        private const int LengthPrefixSize = 4;
        private const int TrailingPaddingSize = 8;

        private static readonly MethodInfo? Extract = typeof(NetDispatcher)
            .GetMethod("TryExtractPassword", BindingFlags.NonPublic | BindingFlags.Static);

        [Fact]
        public void LegacyEncoding_MatchingNonce_ExtractsPassword()
        {
            var password = new byte[] { 0x41, 0x42, 0x43 };
            var nonce = new byte[] { 0x10, 0x11 };
            var decrypted = BuildToken(password, nonce, includeNonceInLength: true);

            Assert.True(TryExtract(decrypted, nonce, out var extracted));
            Assert.Equal(password, extracted);
        }

        [Fact]
        public void SpecEncoding_MatchingNonce_ExtractsPassword()
        {
            var password = new byte[] { 0x41, 0x42, 0x43 };
            var nonce = new byte[] { 0x10, 0x11 };
            var decrypted = BuildToken(password, nonce, includeNonceInLength: false);

            Assert.True(TryExtract(decrypted, nonce, out var extracted));
            Assert.Equal(password, extracted);
        }

        [Fact]
        public void ReplayedBlob_WithDifferentNonce_IsRejected()
        {
            var password = new byte[] { 0x41, 0x42, 0x43 };
            var issuedNonce = new byte[] { 0x10, 0x11 };
            var decrypted = BuildToken(password, issuedNonce, includeNonceInLength: true);

            var replayNonce = new byte[] { 0x20, 0x21 };
            Assert.False(TryExtract(decrypted, replayNonce, out _));
        }

        [Fact]
        public void DeclaredLengthBeyondPayload_IsRejected()
        {
            var decrypted = new byte[LengthPrefixSize + 4];
            BitConverter.GetBytes(1000).CopyTo(decrypted, 0);

            Assert.False(TryExtract(decrypted, new byte[] { 0x10 }, out _));
        }

        private static bool TryExtract(byte[] decrypted, byte[] nonce, out byte[] password)
        {
            Assert.NotNull(Extract);

            var args = new object?[] { decrypted, nonce, null };
            bool result = (bool)Extract!.Invoke(null, args)!;
            password = (byte[])args[2]!;
            return result;
        }

        private static byte[] BuildToken(byte[] password, byte[] nonce, bool includeNonceInLength)
        {
            int declared = includeNonceInLength ? password.Length + nonce.Length : password.Length;
            var decrypted = new byte[LengthPrefixSize + password.Length + nonce.Length + TrailingPaddingSize];

            BitConverter.GetBytes(declared).CopyTo(decrypted, 0);
            password.CopyTo(decrypted, LengthPrefixSize);
            nonce.CopyTo(decrypted, LengthPrefixSize + password.Length);

            return decrypted;
        }
    }
}
